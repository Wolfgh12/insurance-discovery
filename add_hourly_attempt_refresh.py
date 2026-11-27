import os
import re
import subprocess
import sys


def read_norm(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return f.read().replace("\r\n", "\n")


def write_utf8(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def patch_models():
    path = os.path.join("vault", "models.py")
    content = read_norm(path)

    if "last_failed_attempt_at" not in content:
        old_user_anchor = "    last_failed_ip = models.GenericIPAddressField(blank=True, null=True)"
        new_user_block = old_user_anchor + '''
    last_failed_attempt_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="Timestamp of the last failed attempt (used for 1-hour auto-refresh on attempts 1-4)."
    )'''
        if old_user_anchor not in content:
            raise RuntimeError("Could not locate last_failed_ip in vault/models.py")
        content = content.replace(old_user_anchor, new_user_block, 1)

        old_dev_anchor = "    failed_attempts = models.PositiveSmallIntegerField(default=0)"
        new_dev_block = old_dev_anchor + "\n    last_failed_attempt_at = models.DateTimeField(blank=True, null=True)"
        if old_dev_anchor not in content:
            raise RuntimeError("Could not locate DeviceLockout.failed_attempts in vault/models.py")
        content = content.replace(old_dev_anchor, new_dev_block, 1)

        write_utf8(path, content)
        print("✅ Patched vault/models.py: added last_failed_attempt_at to CustomUser & DeviceLockout.")
    else:
        print("✅ vault/models.py already has last_failed_attempt_at.")


def patch_security_engine():
    path = os.path.join("vault", "security_engine.py")
    content = read_norm(path)

    if "ATTEMPT_REFRESH_WINDOW" in content:
        print("✅ vault/security_engine.py already has 1-hour auto-refresh.")
        return

    new_tail = '''ATTEMPT_REFRESH_WINDOW = timedelta(hours=1)


def _auto_refresh_user_partial_attempts(user, now):
    """Resets partial attempts (1-4) back to 0 once 1 full hour has elapsed without locking."""
    if not user or user.is_superuser or user.is_staff:
        return
    if user.lockout_strikes == 0 and not user.is_permanently_locked and user.failed_login_attempts > 0:
        if user.last_failed_attempt_at and user.last_failed_attempt_at <= now - ATTEMPT_REFRESH_WINDOW:
            user.failed_login_attempts = 0
            user.last_failed_attempt_at = None
            user.save(update_fields=["failed_login_attempts", "last_failed_attempt_at"])


def _auto_refresh_device_partial_attempts(dev, now):
    """Resets device partial attempts (1-4) back to 0 once 1 full hour has elapsed."""
    if not dev:
        return
    if dev.lockout_strikes == 0 and not dev.is_permanently_locked and dev.failed_attempts > 0:
        ref_ts = dev.last_failed_attempt_at or dev.updated_at
        if ref_ts and ref_ts <= now - ATTEMPT_REFRESH_WINDOW:
            dev.failed_attempts = 0
            dev.last_failed_attempt_at = None
            dev.save(update_fields=["failed_attempts", "last_failed_attempt_at"])


def evaluate_lockout_state(user=None, device_hash=None, ip_address=None):
    """
    Checks persistent PostgreSQL lockouts for both the Policyholder account (if provided)
    and the visiting Device/IP. Auto-refreshes partial attempts (1-4) after 1 hour.
    Supports Strike 1 (24h timer), Zero-Grace Probation, and Strike 2 (Permanent Lock).
    """
    now = timezone.now()
    in_probation = False
    active_fails = 0
    latest_fail_ts = None

    # 1. Check Policyholder Account Lock (Superusers/Staff are exempt)
    if user and not (user.is_superuser or user.is_staff):
        _auto_refresh_user_partial_attempts(user, now)
        if user.is_permanently_locked or user.lockout_strikes >= 2:
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
                "failed_attempts": user.failed_login_attempts,
                "remaining_attempts": 0,
                "refresh_minutes_remaining": 0,
                "reason": user.lockout_reason
                or "Your ibox was permanently locked after an unsuccessful sign-in attempt following your 24-hour security cooldown.",
            }
        if user.login_locked_until and user.login_locked_until > now:
            secs = max(1, int((user.login_locked_until - now).total_seconds()))
            return {
                "locked": True,
                "permanent": False,
                "strike": 1,
                "seconds_remaining": secs,
                "in_probation": False,
                "failed_attempts": user.failed_login_attempts,
                "remaining_attempts": 0,
                "refresh_minutes_remaining": 0,
                "reason": user.lockout_reason
                or "Your ibox has been locked for 24 hours following 5 unsuccessful sign-in attempts within the same hour.",
            }
        if user.lockout_strikes == 1 and user.login_locked_until and user.login_locked_until <= now:
            in_probation = True
        elif user.failed_login_attempts > 0:
            active_fails = max(active_fails, user.failed_login_attempts)
            if user.last_failed_attempt_at:
                latest_fail_ts = user.last_failed_attempt_at

    # 2. Check Device / IP Lock
    dev = _get_device_record(device_hash, ip_address)
    if dev:
        _auto_refresh_device_partial_attempts(dev, now)
        if dev.is_permanently_locked or dev.lockout_strikes >= 2:
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
                "failed_attempts": dev.failed_attempts,
                "remaining_attempts": 0,
                "refresh_minutes_remaining": 0,
                "reason": "This device has been permanently locked following repeated unsuccessful sign-in attempts after a 24-hour security cooldown.",
            }
        if dev.locked_until and dev.locked_until > now:
            secs = max(1, int((dev.locked_until - now).total_seconds()))
            return {
                "locked": True,
                "permanent": False,
                "strike": 1,
                "seconds_remaining": secs,
                "in_probation": False,
                "failed_attempts": dev.failed_attempts,
                "remaining_attempts": 0,
                "refresh_minutes_remaining": 0,
                "reason": "Sign-in from this device has been locked for 24 hours after 5 unsuccessful attempts within the same hour.",
            }
        if dev.lockout_strikes == 1 and dev.locked_until and dev.locked_until <= now:
            in_probation = True
        elif dev.failed_attempts > 0:
            active_fails = max(active_fails, dev.failed_attempts)
            ref_ts = dev.last_failed_attempt_at or dev.updated_at
            if ref_ts and (latest_fail_ts is None or ref_ts > latest_fail_ts):
                latest_fail_ts = ref_ts

    refresh_minutes = 0
    if not in_probation and 0 < active_fails < 5 and latest_fail_ts:
        secs_to_refresh = max(60, int(((latest_fail_ts + ATTEMPT_REFRESH_WINDOW) - now).total_seconds()))
        refresh_minutes = max(1, (secs_to_refresh + 59) // 60)

    return {
        "locked": False,
        "permanent": False,
        "strike": 1 if in_probation else 0,
        "seconds_remaining": 0,
        "in_probation": in_probation,
        "failed_attempts": active_fails,
        "remaining_attempts": max(0, 5 - active_fails),
        "refresh_minutes_remaining": refresh_minutes,
        "reason": "",
    }


def record_failed_attempt(request, user, identifier_entered, failure_stage, device_hash, ip_address):
    """
    Records a failed login attempt in PostgreSQL:
    - Auto-refreshes partial attempts (1-4) if 1 full hour has elapsed since the previous failed attempt.
    - If real policyholder matched: updates BOTH CustomUser and DeviceLockout, and emails policyholder on Strike 1 or Strike 2.
    - If random gibberish (user is None): updates DeviceLockout ONLY (never touches any real policyholder).
    - Zero-Grace Probation: if Strike 1's 24h window already passed, 1 single typo immediately triggers Strike 2 (Permanent Lock).
    """
    now = timezone.now()
    user_agent = (request.META.get("HTTP_USER_AGENT") or "Unknown")[:500]
    stage_label = "Security Question" if failure_stage == "SECURITY_QUESTION" else "Password / Credentials"

    is_known_device = bool(user and user.last_known_device_hash and user.last_known_device_hash == device_hash)
    resulting_action = "ATTEMPT_FAILED"
    remaining = 5
    lock_response = None

    # 1. Update DeviceLockout record
    dev, _ = DeviceLockout.objects.get_or_create(
        device_hash=device_hash,
        defaults={"ip_address": ip_address, "user_agent": user_agent},
    )
    _auto_refresh_device_partial_attempts(dev, now)
    dev.ip_address = ip_address
    dev.user_agent = user_agent
    dev.last_target_identifier = (identifier_entered or "")[:150]
    dev.last_failed_attempt_at = now

    dev_in_probation = bool(dev.lockout_strikes == 1 and dev.locked_until and dev.locked_until <= now)
    if dev_in_probation or dev.is_permanently_locked:
        dev.lockout_strikes = 2
        dev.is_permanently_locked = True
        dev.locked_until = None
        dev.failed_attempts += 1
        resulting_action = "LOCKED_PERMANENT"
        lock_response = {
            "locked": True,
            "permanent": True,
            "strike": 2,
            "seconds_remaining": 0,
            "remaining": 0,
            "refresh_minutes_remaining": 0,
            "reason": "Permanent security lock triggered: an unsuccessful sign-in attempt occurred immediately after your 24-hour security cooldown.",
        }
    else:
        dev.failed_attempts += 1
        if dev.failed_attempts >= 5:
            dev.lockout_strikes = 1
            dev.locked_until = now + timedelta(hours=24)
            resulting_action = "LOCKED_24H"
            lock_response = {
                "locked": True,
                "permanent": False,
                "strike": 1,
                "seconds_remaining": 24 * 3600,
                "remaining": 0,
                "refresh_minutes_remaining": 0,
                "reason": "Access has been locked for 24 hours following 5 unsuccessful sign-in attempts within the same hour.",
            }
        else:
            remaining = max(0, 5 - dev.failed_attempts)
    dev.save()

    # 2. Update Real Policyholder Account (only if a real non-admin policyholder matched)
    if user and not (user.is_superuser or user.is_staff):
        _auto_refresh_user_partial_attempts(user, now)
        user.last_failed_device_hash = device_hash
        user.last_failed_ip = ip_address
        user.last_failed_attempt_at = now

        user_in_probation = bool(user.lockout_strikes == 1 and user.login_locked_until and user.login_locked_until <= now)
        if user_in_probation or user.is_permanently_locked:
            user.lockout_strikes = 2
            user.is_permanently_locked = True
            user.login_locked_until = None
            user.failed_login_attempts += 1
            user.lockout_reason = (
                "Permanent security lock: an unsuccessful sign-in attempt occurred after your 24-hour cooldown. "
                "This protects your estate until verified and released strictly by our Lead Developer."
            )
            user.save(update_fields=[
                "failed_login_attempts", "lockout_strikes", "login_locked_until",
                "is_permanently_locked", "lockout_reason", "last_failed_device_hash",
                "last_failed_ip", "last_failed_attempt_at"
            ])
            resulting_action = "LOCKED_PERMANENT"
            send_lockout_email_permanent(user, ip_address, user_agent, stage_label)
            lock_response = {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "remaining": 0,
                "refresh_minutes_remaining": 0,
                "reason": user.lockout_reason,
            }
        else:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= 5:
                user.lockout_strikes = 1
                user.login_locked_until = now + timedelta(hours=24)
                user.lockout_reason = (
                    "Your ibox has been locked for 24 hours after 5 consecutive unsuccessful sign-in attempts "
                    "within the same hour to protect your estate records."
                )
                user.save(update_fields=[
                    "failed_login_attempts", "lockout_strikes", "login_locked_until",
                    "lockout_reason", "last_failed_device_hash", "last_failed_ip", "last_failed_attempt_at"
                ])
                resulting_action = "LOCKED_24H"
                send_lockout_email_24h(user, ip_address, user_agent, stage_label)
                lock_response = {
                    "locked": True,
                    "permanent": False,
                    "strike": 1,
                    "seconds_remaining": 24 * 3600,
                    "remaining": 0,
                    "refresh_minutes_remaining": 0,
                    "reason": user.lockout_reason,
                }
            else:
                user.save(update_fields=[
                    "failed_login_attempts", "last_failed_device_hash",
                    "last_failed_ip", "last_failed_attempt_at"
                ])
                remaining = min(remaining, max(0, 5 - user.failed_login_attempts))

    # 3. Record Forensic Login Security Log
    LoginSecurityLog.objects.create(
        user=user,
        identifier_entered=(identifier_entered or "")[:150],
        ip_address=ip_address,
        device_hash=device_hash,
        user_agent=user_agent,
        failure_stage=failure_stage,
        is_known_device=is_known_device,
        resulting_action=resulting_action,
    )

    if lock_response:
        return lock_response

    return {
        "locked": False,
        "permanent": False,
        "strike": 0,
        "seconds_remaining": 0,
        "remaining": remaining,
        "refresh_minutes_remaining": 60,
        "reason": "",
    }


def record_successful_login(request, user, device_hash, ip_address):
    """Clears all strikes/probation to a fresh slate and stamps the verified device profile."""
    user.failed_login_attempts = 0
    user.lockout_strikes = 0
    user.login_locked_until = None
    user.is_permanently_locked = False
    user.lockout_reason = None
    user.last_failed_attempt_at = None
    user.last_known_device_hash = device_hash
    user.last_known_ip = ip_address
    user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
        "last_failed_attempt_at",
        "last_known_device_hash",
        "last_known_ip",
    ])

    DeviceLockout.objects.filter(device_hash=device_hash, is_permanently_locked=False).update(
        failed_attempts=0,
        last_failed_attempt_at=None,
        lockout_strikes=0,
        locked_until=None,
    )


def developer_release_account_lockout(target_user):
    """
    Strictly Superuser action: resets policyholder lockout counters to a fresh slate,
    unblocks their last failed device if it belonged to them, and sends restoration email.
    """
    failed_dev_hash = target_user.last_failed_device_hash

    target_user.failed_login_attempts = 0
    target_user.lockout_strikes = 0
    target_user.login_locked_until = None
    target_user.is_permanently_locked = False
    target_user.lockout_reason = None
    target_user.last_failed_attempt_at = None
    target_user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
        "last_failed_attempt_at",
    ])

    # Clear matching device lock if it was the user's known device or their only failed device
    if failed_dev_hash:
        DeviceLockout.objects.filter(device_hash=failed_dev_hash).update(
            failed_attempts=0,
            last_failed_attempt_at=None,
            lockout_strikes=0,
            locked_until=None,
            is_permanently_locked=False,
        )

    send_unlock_restored_email(target_user)
'''

    pattern = re.compile(r"def evaluate_lockout_state\(.*$", re.DOTALL)
    content, count = pattern.subn(lambda _: new_tail, content, count=1)
    if count == 0:
        raise RuntimeError("Could not locate evaluate_lockout_state in vault/security_engine.py")
    write_utf8(path, content)
    print("✅ Patched vault/security_engine.py: added 1-hour auto-refresh for attempts 1-4.")


def patch_views():
    path = os.path.join("vault", "views.py")
    content = read_norm(path)

    if "'attempt_warning':" in content:
        print("✅ vault/views.py already passes attempt_warning & 1-hour guidance.")
        return

    # 1. GET render context
    old_get = '''    if request.method == 'GET':
        request.session.pop('login_security_challenge', None)
        request.session.pop('login_pending_user_id', None)
        return render(request, 'registration/login.html', {
            'next': next_url,
            'probation_warning': device_lock_state.get('in_probation', False),
        })'''

    new_get = '''    attempt_warning = None
    if not device_lock_state.get('in_probation') and 0 < device_lock_state.get('failed_attempts', 0) < 5:
        attempt_warning = {
            'failed': device_lock_state['failed_attempts'],
            'remaining': device_lock_state['remaining_attempts'],
            'refresh_minutes': device_lock_state.get('refresh_minutes_remaining', 60),
        }

    if request.method == 'GET':
        request.session.pop('login_security_challenge', None)
        request.session.pop('login_pending_user_id', None)
        return render(request, 'registration/login.html', {
            'next': next_url,
            'probation_warning': device_lock_state.get('in_probation', False),
            'attempt_warning': attempt_warning,
        })'''

    if old_get not in content:
        raise RuntimeError("Could not locate GET render block in login_view (vault/views.py)")
    content = content.replace(old_get, new_get, 1)

    # 2. Security question failure message + context
    old_sq_err = '''            rem = outcome['remaining']
            messages.error(
                request,
                f"Incorrect security answer. {rem} attempt{'s' if rem != 1 else ''} remaining before 24-hour security lockout."
            )
            return render(request, 'registration/login.html', {
                'challenge_required': True,
                'challenge_question': question_prompt,
                'next': next_destination,
            })'''

    new_sq_err = '''            rem = outcome['remaining']
            messages.error(
                request,
                f"Incorrect security answer. {rem} attempt{'s' if rem != 1 else ''} remaining. Please wait at least 1 hour before trying again so your attempts refresh — 5 failed tries within the same hour will lock your ibox for 24 hours."
            )
            return render(request, 'registration/login.html', {
                'challenge_required': True,
                'challenge_question': question_prompt,
                'attempt_warning': {
                    'failed': 5 - rem,
                    'remaining': rem,
                    'refresh_minutes': outcome.get('refresh_minutes_remaining', 60),
                },
                'next': next_destination,
            })'''

    if old_sq_err not in content:
        raise RuntimeError("Could not locate security question error block in vault/views.py")
    content = content.replace(old_sq_err, new_sq_err, 1)

    # 3. Password failure message
    old_pw_err = '''    remaining = outcome['remaining']
    messages.error(
        request,
        f"Invalid username or password. {remaining} attempt{'s' if remaining != 1 else ''} remaining before 24-hour security lockout."
    )'''

    new_pw_err = '''    remaining = outcome['remaining']
    messages.error(
        request,
        f"Invalid username or password. {remaining} attempt{'s' if remaining != 1 else ''} remaining. Please wait at least 1 hour before trying again so your attempts refresh — continuous failed tries (5 within the same hour) will lock your ibox for 24 hours."
    )'''

    if old_pw_err not in content:
        raise RuntimeError("Could not locate password error block in vault/views.py")
    content = content.replace(old_pw_err, new_pw_err, 1)

    write_utf8(path, content)
    print("✅ Patched vault/views.py: updated 1-hour refresh messages & attempt_warning context.")


def patch_login_html():
    path = os.path.join("templates", "registration", "login.html")
    content = read_norm(path)

    if "attempt_warning.refresh_minutes" in content:
        print("✅ templates/registration/login.html already has 1-hour refresh advisory.")
        return

    # 1. Stage 3 (challenge_required) advisory
    stage3_replacement = '''      {% elif attempt_warning %}
        <div class="auth-error-banner" style="background: #FFFBEB; border: 1.5px solid #F59E0B; color: #92400E; flex-direction: column; align-items: flex-start; gap: 4px;">
          <div style="font-weight: 900; display: flex; align-items: center; gap: 6px;">
            <span>⏳</span>
            <span>{{ attempt_warning.remaining }} Attempt{{ attempt_warning.remaining|pluralize }} Remaining (Refreshes in ~{{ attempt_warning.refresh_minutes }} min)</span>
          </div>
          <div style="font-size: 0.78rem; line-height: 1.45;">
            We recommend waiting at least <strong>1 hour</strong> before trying again so your attempts refresh automatically. Continuous failed attempts (<strong>5 tries within the same hour</strong>) will lock your ibox for 24 hours.
          </div>
        </div>
      {% endif %}
      <!-- Stage 3: Single Random Security Question Challenge -->'''

    content, c1 = re.subn(
        r"      \{% endif %\}\s*<!-- Stage 3: Single Random Security Question Challenge -->",
        lambda _: stage3_replacement,
        content,
        count=1,
    )
    if c1 == 0:
        raise RuntimeError("Could not locate Stage 3 probation_warning closing tag in templates/registration/login.html")

    # 2. Stage 1 (credentials) advisory
    stage1_replacement = '''      {% elif attempt_warning %}
        <div class="auth-error-banner" style="background: #FFFBEB; border: 1.5px solid #F59E0B; color: #92400E; flex-direction: column; align-items: flex-start; gap: 4px;">
          <div style="font-weight: 900; display: flex; align-items: center; gap: 6px;">
            <span>⏳</span>
            <span>{{ attempt_warning.remaining }} Attempt{{ attempt_warning.remaining|pluralize }} Remaining (Refreshes in ~{{ attempt_warning.refresh_minutes }} min)</span>
          </div>
          <div style="font-size: 0.78rem; line-height: 1.45;">
            Please wait at least <strong>1 hour</strong> before trying again so your sign-in attempts refresh automatically. Continuous trying and failing (<strong>5 failed tries within the same hour</strong>) will lock your ibox for 24 hours.
          </div>
        </div>
      {% endif %}
      <!-- Stage 1: Standard Username & Password Entry -->'''

    content, c2 = re.subn(
        r"      \{% endif %\}\s*<!-- Stage 1: Standard Username & Password Entry -->",
        lambda _: stage1_replacement,
        content,
        count=1,
    )
    if c2 == 0:
        raise RuntimeError("Could not locate Stage 1 probation_warning closing tag in templates/registration/login.html")

    # 3. Security rule note right below the submit button
    footer_note = '''        <button type="submit" class="btn-auth-submit">Unlock My Vault ⚡</button>

        <div style="margin-top: 0.85rem; padding: 0.65rem 0.85rem; background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 10px; font-size: 0.74rem; color: #475569; line-height: 1.45; text-align: center;">
          🛡️ <strong>Security Rule:</strong> 5 failed attempts within 1 hour locks your ibox for 24 hours. After any failed try, wait at least <strong>1 hour</strong> for your attempts to refresh.
        </div>
      </form>'''

    content, c3 = re.subn(
        r'        <button type="submit" class="btn-auth-submit">Unlock My Vault[^<]*</button>\s*</form>',
        lambda _: footer_note,
        content,
        count=1,
    )
    if c3 == 0:
        raise RuntimeError("Could not locate Unlock My Vault submit button in templates/registration/login.html")

    write_utf8(path, content)
    print("✅ Patched templates/registration/login.html: added persistent 1-hour refresh advisory & security rule note.")


def migrate_check_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🚀 Running makemigrations, migrate & check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "makemigrations", "vault"], check=True)
    subprocess.run([py_exe, "manage.py", "migrate"], check=True)
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing 1-hour attempt refresh update...")
    subprocess.run(["git", "add", "."], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Add 1-hour auto-refresh for partial login attempts (1-4) and clear wait advisory on login page"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Coolify is deploying your 1-hour attempt refresh update now.")


if __name__ == "__main__":
    patch_models()
    patch_security_engine()
    patch_views()
    patch_login_html()
    migrate_check_and_push()