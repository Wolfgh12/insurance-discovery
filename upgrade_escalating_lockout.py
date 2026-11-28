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


def patch_security_engine():
    path = os.path.join("vault", "security_engine.py")
    content = read_norm(path)

    new_tail = r'''# Escalating Lockout Ladder:
# Fail 1 -> Warning only (1 typo grace)
# Fail 2 -> 1 Hour lock  | Fail 3 -> 2 Hours | Fail 4 -> 4 Hours | Fail 5 -> 8 Hours
# Fail 6 -> 24 Hours (Strike 1) | Fail 7 -> Permanent Lock (Strike 2, strictly Developer-only release)
COOLDOWN_LADDER_HOURS = {
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 24,
}


def _hour_label(hours):
    return "1 Hour" if hours == 1 else f"{hours} Hours"


def _next_penalty_text(failed_count):
    next_fail = failed_count + 1
    if next_fail >= 7:
        return "Once this 24-hour timer ends, a single wrong password or security answer triggers a permanent lock with no timer."
    next_hours = COOLDOWN_LADDER_HOURS.get(next_fail)
    if next_hours == 24:
        return "Once this timer ends, another wrong attempt will trigger a 24-hour hard security lock."
    if next_hours:
        return f"Once this timer ends, another wrong attempt will lock sign-in for {_hour_label(next_hours).lower()}."
    return "Please verify your credentials carefully before trying again."


def _tier_meta(failed_count, is_permanent=False):
    if is_permanent or failed_count >= 7:
        return {
            "badge_label": "Strike 2 • Permanent Security Lock",
            "headline": "Vault Permanently Locked For Your Protection",
            "next_penalty_warning": "",
            "cooldown_hours": 0,
        }
    hours = COOLDOWN_LADDER_HOURS.get(failed_count, 24)
    if hours == 24:
        badge = "Strike 1 • 24-Hour Security Lock"
    else:
        tier_num = max(1, failed_count - 1)
        badge = f"Cooldown Tier {tier_num} • {_hour_label(hours)} Security Lock"
    return {
        "badge_label": badge,
        "headline": f"Vault Locked For {_hour_label(hours)} For Your Protection",
        "next_penalty_warning": _next_penalty_text(failed_count),
        "cooldown_hours": hours,
    }


def resolve_login_identifier(raw_identifier):
    """
    Resolves a citizen account by:
      1. Exact Username, Email, or Ghana Card ID
      2. Exact First Name + Last Name (only when unambiguous; flags duplicates so
         we never lock or email the wrong policyholder).
    Returns: (matched_user, ambiguity_error_message)
    """
    cleaned = (raw_identifier or "").strip()
    if not cleaned:
        return None, None

    clean_card = cleaned.replace("-", "").replace(" ", "")
    direct_match = CustomUser.objects.filter(
        Q(username__iexact=cleaned)
        | Q(email__iexact=cleaned)
        | Q(ghana_card_number__iexact=cleaned)
        | Q(ghana_card_number__iexact=clean_card)
    ).first()
    if direct_match:
        return direct_match, None

    parts = cleaned.split()
    if len(parts) >= 2:
        first_a, last_a = parts[0], " ".join(parts[1:])
        first_b, last_b = " ".join(parts[:-1]), parts[-1]
        name_qs = CustomUser.objects.filter(
            user_type="POLICYHOLDER",
            is_staff=False,
            is_superuser=False,
        ).filter(
            Q(first_name__iexact=first_a, last_name__iexact=last_a)
            | Q(first_name__iexact=first_b, last_name__iexact=last_b)
        ).distinct()

        matches = list(name_qs[:2])
        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            return None, (
                "Multiple registered accounts share that exact full name. "
                "For your security, please sign in using your unique Username or Ghana Card ID."
            )

    return None, None


def send_lockout_email_cooldown(user, hours, failed_count, ip_address, user_agent, stage_label):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    dur_label = _hour_label(hours)
    next_rule = _next_penalty_text(failed_count)
    subject = f"InheritanceBox Security Alert | Your ibox Has Been Locked for {dur_label}"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"For your security, access to your InheritanceBox ibox has been automatically locked for {dur_label.lower()} "
        f"following failed sign-in attempt #{failed_count} ({stage_label}).\n\n"
        f"Event Details:\n"
        f"- Time: {now_str}\n"
        f"- Lock Duration: {dur_label}\n"
        f"- Network IP: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"Important Security Rules:\n"
        f"1. Sign-in is strictly disabled during this {dur_label.lower()} cooldown to protect your estate.\n"
        f"2. {next_rule}\n"
        f"3. Need early access or did not make these attempts? Contact our Administrators via the Support Desk "
        f"(https://inheritancebox.com/contact/) so your request can be verified and escalated to our Lead Developer.\n\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    _send_security_email(user, subject, body)


def send_lockout_email_permanent(user, ip_address, user_agent, stage_label):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    subject = "InheritanceBox URGENT Security Alert | Permanent Vault Lock Activated"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Your InheritanceBox ibox has been placed under a PERMANENT SECURITY LOCK (no automatic timer) "
        f"because an unsuccessful sign-in attempt ({stage_label}) occurred immediately after your 24-hour security cooldown.\n\n"
        f"Event Details:\n"
        f"- Time: {now_str}\n"
        f"- Network IP: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"How to Restore Access:\n"
        f"To protect your estate from unauthorized intrusion, this lock can strictly be released by our Lead Developer "
        f"after identity verification through our Administrators. Please reach out at https://inheritancebox.com/contact/ "
        f"and quote your registered username and Ghana Card details.\n\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    _send_security_email(user, subject, body)


def send_unlock_restored_email(user):
    subject = "InheritanceBox | Your Vault Access Has Been Restored"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Following verification by our Administrators and Lead Developer, the security lock on your "
        f"InheritanceBox ibox has been cleared and your login attempt counter has been reset to a fresh slate.\n\n"
        f"You may now sign in normally at https://inheritancebox.com/login/ .\n\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    _send_security_email(user, subject, body)


def _get_device_record(device_hash, ip_address):
    if device_hash:
        rec = DeviceLockout.objects.filter(device_hash=device_hash).first()
        if rec:
            return rec
    if ip_address and not _is_private_or_local_ip(ip_address):
        return DeviceLockout.objects.filter(ip_address=ip_address).order_by("-updated_at").first()
    return None


def evaluate_lockout_state(user=None, device_hash=None, ip_address=None):
    """
    Evaluates persistent PostgreSQL lockouts across the escalating ladder
    (1h -> 2h -> 4h -> 8h -> 24h Strike 1 -> Permanent Strike 2).
    """
    now = timezone.now()
    active_fails = 0
    in_probation = False

    # 1. Check Policyholder Account Lock (Superusers/Staff are exempt)
    if user and not (user.is_superuser or user.is_staff):
        if user.is_permanently_locked or user.lockout_strikes >= 2 or user.failed_login_attempts >= 7:
            meta = _tier_meta(7, is_permanent=True)
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
                "failed_attempts": user.failed_login_attempts,
                "email_sent": bool(user.email),
                "reason": user.lockout_reason
                or "Your ibox was permanently locked after an unsuccessful sign-in attempt following your 24-hour security cooldown.",
                **meta,
            }
        if user.login_locked_until and user.login_locked_until > now:
            secs = max(1, int((user.login_locked_until - now).total_seconds()))
            tier_fails = max(2, min(6, user.failed_login_attempts or 2))
            meta = _tier_meta(tier_fails, is_permanent=False)
            return {
                "locked": True,
                "permanent": False,
                "strike": 1 if tier_fails >= 6 else 0,
                "seconds_remaining": secs,
                "in_probation": False,
                "failed_attempts": tier_fails,
                "email_sent": bool(user.email),
                "reason": user.lockout_reason
                or f"Your ibox has been locked for {_hour_label(meta['cooldown_hours']).lower()} following repeated unsuccessful sign-in attempts.",
                **meta,
            }
        active_fails = max(active_fails, user.failed_login_attempts)
        if user.lockout_strikes == 1 or user.failed_login_attempts >= 6:
            in_probation = True

    # 2. Check Device / IP Lock
    dev = _get_device_record(device_hash, ip_address)
    if dev:
        if dev.is_permanently_locked or dev.lockout_strikes >= 2 or dev.failed_attempts >= 7:
            meta = _tier_meta(7, is_permanent=True)
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
                "failed_attempts": dev.failed_attempts,
                "email_sent": bool(user and user.email),
                "reason": "This device has been permanently locked following repeated unsuccessful sign-in attempts after a 24-hour security cooldown.",
                **meta,
            }
        if dev.locked_until and dev.locked_until > now:
            secs = max(1, int((dev.locked_until - now).total_seconds()))
            tier_fails = max(2, min(6, dev.failed_attempts or 2))
            meta = _tier_meta(tier_fails, is_permanent=False)
            return {
                "locked": True,
                "permanent": False,
                "strike": 1 if tier_fails >= 6 else 0,
                "seconds_remaining": secs,
                "in_probation": False,
                "failed_attempts": tier_fails,
                "email_sent": bool(user and user.email),
                "reason": f"Sign-in from this device has been locked for {_hour_label(meta['cooldown_hours']).lower()} following repeated unsuccessful sign-in attempts.",
                **meta,
            }
        active_fails = max(active_fails, dev.failed_attempts)
        if dev.lockout_strikes == 1 or dev.failed_attempts >= 6:
            in_probation = True

    escalation_warning = ""
    if in_probation:
        escalation_warning = (
            "Your 24-hour security lock has ended. Enter your details carefully — "
            "even 1 wrong password or security answer will permanently lock access with no timer."
        )
    elif active_fails >= 2:
        next_hours = COOLDOWN_LADDER_HOURS.get(active_fails + 1, 24)
        escalation_warning = (
            f"Your previous security cooldown has ended. Enter your details carefully — "
            f"another wrong attempt will lock sign-in for {_hour_label(next_hours).lower()}."
        )

    return {
        "locked": False,
        "permanent": False,
        "strike": 1 if in_probation else 0,
        "seconds_remaining": 0,
        "in_probation": in_probation,
        "failed_attempts": active_fails,
        "escalation_warning": escalation_warning,
        "reason": "",
    }


def record_failed_attempt(request, user, identifier_entered, failure_stage, device_hash, ip_address):
    """
    Applies the strict escalating lockout ladder in PostgreSQL:
      - Fail 1: Warning only (1 typo grace)
      - Fail 2 -> 1h | Fail 3 -> 2h | Fail 4 -> 4h | Fail 5 -> 8h | Fail 6 -> 24h (Strike 1)
      - Fail 7 -> Permanent Lock (Strike 2, strictly Developer-only release)
    Emails the matched policyholder on EVERY cooldown lock (1h through Permanent).
    Gibberish usernames lock only DeviceLockout without touching any real policyholder.
    """
    now = timezone.now()
    user_agent = (request.META.get("HTTP_USER_AGENT") or "Unknown")[:500]
    stage_label = "Security Question" if failure_stage == "SECURITY_QUESTION" else "Password / Credentials"

    is_known_device = bool(user and user.last_known_device_hash and user.last_known_device_hash == device_hash)
    resulting_action = "ATTEMPT_FAILED"
    lock_response = None

    # 1. Update DeviceLockout record
    dev, _ = DeviceLockout.objects.get_or_create(
        device_hash=device_hash,
        defaults={"ip_address": ip_address, "user_agent": user_agent},
    )
    dev.ip_address = ip_address
    dev.user_agent = user_agent
    dev.last_target_identifier = (identifier_entered or "")[:150]
    dev.last_failed_attempt_at = now

    dev_post_24h = bool(dev.lockout_strikes == 1 and dev.locked_until and dev.locked_until <= now)
    dev.failed_attempts += 1

    if dev.is_permanently_locked or dev_post_24h or dev.failed_attempts >= 7:
        dev.failed_attempts = max(dev.failed_attempts, 7)
        dev.lockout_strikes = 2
        dev.is_permanently_locked = True
        dev.locked_until = None
        resulting_action = "LOCKED_PERMANENT"
        meta = _tier_meta(7, is_permanent=True)
        lock_response = {
            "locked": True,
            "permanent": True,
            "strike": 2,
            "seconds_remaining": 0,
            "failed_attempts": dev.failed_attempts,
            "email_sent": bool(user and user.email),
            "reason": "Permanent security lock triggered: an unsuccessful sign-in attempt occurred after your 24-hour security cooldown.",
            **meta,
        }
    elif dev.failed_attempts in COOLDOWN_LADDER_HOURS:
        hours = COOLDOWN_LADDER_HOURS[dev.failed_attempts]
        dev.locked_until = now + timedelta(hours=hours)
        if hours == 24:
            dev.lockout_strikes = 1
        resulting_action = f"LOCKED_{hours}H"
        meta = _tier_meta(dev.failed_attempts, is_permanent=False)
        lock_response = {
            "locked": True,
            "permanent": False,
            "strike": 1 if hours == 24 else 0,
            "seconds_remaining": hours * 3600,
            "failed_attempts": dev.failed_attempts,
            "email_sent": bool(user and user.email),
            "reason": f"Access has been locked for {_hour_label(hours).lower()} following failed sign-in attempt #{dev.failed_attempts}.",
            **meta,
        }
    dev.save()

    # 2. Update Real Policyholder Account (only if a real non-admin policyholder matched)
    if user and not (user.is_superuser or user.is_staff):
        user.last_failed_device_hash = device_hash
        user.last_failed_ip = ip_address
        user.last_failed_attempt_at = now

        user_post_24h = bool(user.lockout_strikes == 1 and user.login_locked_until and user.login_locked_until <= now)
        user.failed_login_attempts += 1

        if user.is_permanently_locked or user_post_24h or user.failed_login_attempts >= 7:
            user.failed_login_attempts = max(user.failed_login_attempts, 7)
            user.lockout_strikes = 2
            user.is_permanently_locked = True
            user.login_locked_until = None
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
            meta = _tier_meta(7, is_permanent=True)
            lock_response = {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "failed_attempts": user.failed_login_attempts,
                "email_sent": bool(user.email),
                "reason": user.lockout_reason,
                **meta,
            }
        elif user.failed_login_attempts in COOLDOWN_LADDER_HOURS:
            hours = COOLDOWN_LADDER_HOURS[user.failed_login_attempts]
            user.login_locked_until = now + timedelta(hours=hours)
            if hours == 24:
                user.lockout_strikes = 1
            user.lockout_reason = (
                f"Your ibox has been locked for {_hour_label(hours).lower()} following failed sign-in attempt "
                f"#{user.failed_login_attempts} to protect your estate records."
            )
            user.save(update_fields=[
                "failed_login_attempts", "lockout_strikes", "login_locked_until",
                "lockout_reason", "last_failed_device_hash", "last_failed_ip", "last_failed_attempt_at"
            ])
            resulting_action = f"LOCKED_{hours}H"
            send_lockout_email_cooldown(user, hours, user.failed_login_attempts, ip_address, user_agent, stage_label)
            meta = _tier_meta(user.failed_login_attempts, is_permanent=False)
            lock_response = {
                "locked": True,
                "permanent": False,
                "strike": 1 if hours == 24 else 0,
                "seconds_remaining": hours * 3600,
                "failed_attempts": user.failed_login_attempts,
                "email_sent": bool(user.email),
                "reason": user.lockout_reason,
                **meta,
            }
        else:
            user.save(update_fields=[
                "failed_login_attempts", "last_failed_device_hash",
                "last_failed_ip", "last_failed_attempt_at"
            ])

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
        "failed_attempts": max(dev.failed_attempts, user.failed_login_attempts if user else 0),
        "reason": "",
    }


def record_successful_login(request, user, device_hash, ip_address):
    """Clears all strikes/cooldowns to a fresh slate and stamps the verified device profile."""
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

    pattern = re.compile(r"(?:# Escalating Lockout Ladder:|def send_lockout_email_24h\().*$", re.DOTALL)
    content, count = pattern.subn(lambda _: new_tail, content, count=1)
    if count == 0:
        raise RuntimeError("Could not locate lockout section in vault/security_engine.py")
    write_utf8(path, content)
    print("✅ Patched vault/security_engine.py")


def patch_views():
    path = os.path.join("vault", "views.py")
    content = read_norm(path)

    if "resolve_login_identifier" not in content:
        content = content.replace(
            "    record_successful_login,\n)",
            "    record_successful_login,\n    resolve_login_identifier,\n)",
            1,
        )

    new_login_view = r'''def login_view(request):
    if request.user.is_authenticated:
        if request.user.is_superuser:
            return redirect('vault:lead_admin_dashboard')
        elif request.user.is_staff or getattr(request.user, 'user_type', None) in ['STAFF', 'INSURER_ADMIN']:
            return redirect('vault:staff_admin_dashboard')
        return redirect('vault:dashboard')

    next_url = request.POST.get('next') or request.GET.get('next') or '/dashboard/'
    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)

    # 1. VPN / Proxy / Tor Interception
    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return render(request, 'registration/login.html', {
            'vpn_blocked': True,
            'vpn_message': vpn_msg,
            'next': next_url,
        })

    # 2. Device / IP Persistent Lockout Check (Blocks typing during 1h/2h/4h/8h/24h/Permanent lock)
    device_lock_state = evaluate_lockout_state(user=None, device_hash=device_hash, ip_address=client_ip)
    if device_lock_state['locked']:
        return render(request, 'registration/login.html', {
            'lockout_state': device_lock_state,
            'next': next_url,
        })

    def prompt_single_saved_question(target_user):
        """Fetches 1 random question exclusively from the questions answered during registration."""
        saved_answers = list(target_user.security_answers.select_related('question').filter(question__is_active=True))
        user_state = evaluate_lockout_state(user=target_user, device_hash=device_hash, ip_address=client_ip)
        esc_warning = user_state.get('escalation_warning') or device_lock_state.get('escalation_warning', '')

        if saved_answers:
            chosen = random.choice(saved_answers)
            request.session['login_security_challenge'] = {
                'user_id': target_user.id,
                'question_key': str(chosen.question_id),
                'question_prompt': chosen.question.question_text,
                'next_url': next_url,
            }
            return render(request, 'registration/login.html', {
                'challenge_required': True,
                'challenge_question': chosen.question.question_text,
                'escalation_warning': esc_warning,
                'next': next_url,
            })

        legacy_questions = []
        if target_user.security_birth_city:
            legacy_questions.append(('birth_city', 'Where were you born?'))
        if target_user.security_mother_maiden_name:
            legacy_questions.append(('mother_maiden_name', "What is your mother's maiden name?"))
        if target_user.security_high_school_crush:
            legacy_questions.append(('high_school_crush', 'Who was your first high school crush?'))

        if legacy_questions:
            chosen_key, chosen_prompt = random.choice(legacy_questions)
            request.session['login_security_challenge'] = {
                'user_id': target_user.id,
                'question_key': chosen_key,
                'question_prompt': chosen_prompt,
                'next_url': next_url,
            }
            return render(request, 'registration/login.html', {
                'challenge_required': True,
                'challenge_question': chosen_prompt,
                'escalation_warning': esc_warning,
                'next': next_url,
            })

        record_successful_login(request, target_user, device_hash, client_ip)
        login(request, target_user)
        messages.success(request, f"Welcome back, {target_user.first_name or target_user.username}!")
        return redirect(next_url)

    if request.method == 'GET':
        request.session.pop('login_security_challenge', None)
        request.session.pop('login_pending_user_id', None)
        return render(request, 'registration/login.html', {
            'next': next_url,
            'escalation_warning': device_lock_state.get('escalation_warning', ''),
        })

    action = request.POST.get('action')

    if action == 'verify_security_challenge':
        challenge_data = request.session.get('login_security_challenge')
        if not challenge_data:
            messages.error(request, "Session expired or invalid. Please sign in again.")
            return redirect('vault:login')

        user = get_object_or_404(CustomUser, id=challenge_data.get('user_id'))
        acc_lock = evaluate_lockout_state(user=user, device_hash=device_hash, ip_address=client_ip)
        if acc_lock['locked']:
            request.session.pop('login_security_challenge', None)
            return render(request, 'registration/login.html', {
                'lockout_state': acc_lock,
                'next': next_url,
            })

        question_key = challenge_data.get('question_key')
        question_prompt = challenge_data.get('question_prompt', 'Security Question')
        next_destination = challenge_data.get('next_url', next_url)
        answer = request.POST.get('security_answer', '').strip()

        if user.verify_security_answer(question_key, answer):
            record_successful_login(request, user, device_hash, client_ip)
            request.session.pop('login_security_challenge', None)
            request.session.pop('login_pending_user_id', None)
            login(request, user)
            messages.success(request, f"Identity confirmed. Welcome back, {user.first_name or user.username}!")
            return redirect(next_destination)
        else:
            outcome = record_failed_attempt(
                request=request,
                user=user,
                identifier_entered=user.username,
                failure_stage='SECURITY_QUESTION',
                device_hash=device_hash,
                ip_address=client_ip,
            )
            if outcome['locked']:
                request.session.pop('login_security_challenge', None)
                return render(request, 'registration/login.html', {
                    'lockout_state': outcome,
                    'next': next_destination,
                })

            messages.error(
                request,
                "Incorrect security answer (Warning 1 of 1). Check your answer carefully — your next failed attempt will immediately lock access for 1 hour."
            )
            return render(request, 'registration/login.html', {
                'challenge_required': True,
                'challenge_question': question_prompt,
                'next': next_destination,
            })

    if action == 'confirm_registration_fee':
        user_id = request.session.get('login_pending_user_id')
        if not user_id:
            messages.error(request, "Session expired. Please enter your credentials again.")
            return redirect('vault:login')

        user = get_object_or_404(CustomUser, id=user_id)
        reference = request.POST.get('reference', '').strip()

        if not reference:
            messages.error(request, "Payment reference required.")
            return redirect('vault:login')

        paystack_url = f"https://api.paystack.co/transaction/verify/{reference}"
        headers = {
            "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
            "Content-Type": "application/json",
        }

        verified = False
        platform_config = PlatformConfiguration.get_solo()
        try:
            resp = requests.get(paystack_url, headers=headers, timeout=10)
            resp_data = resp.json()
            data_payload = resp_data.get('data', {})
            paid_pesewas = data_payload.get('amount', 0)
            if resp_data.get('status') and data_payload.get('status') == 'success' and int(paid_pesewas) >= platform_config.registration_fee_pesewas:
                verified = True
        except Exception:
            if settings.DEBUG and reference.startswith('REG-'):
                verified = True
            else:
                verified = False

        if not verified:
            messages.error(request, "Statutory registration fee could not be verified. Please try again.")
            platform_config = PlatformConfiguration.get_solo()
            return render(request, 'registration/login.html', {
                'fee_required': True,
                'pending_user': user,
                'next': next_url,
                'paystack_public_key': getattr(settings, 'PAYSTACK_PUBLIC_KEY', 'pk_test_f74c99ee13063ecc39fd9af4be16f23de21a11b3'),
                'platform_config': platform_config,
            })

        user.has_paid_registration_fee = True
        user.registration_payment_reference = reference
        user.save(update_fields=['has_paid_registration_fee', 'registration_payment_reference'])
        messages.success(request, "Statutory onboarding fee confirmed! Answer your security question to open your vault.")

        return prompt_single_saved_question(user)

    username_or_card = request.POST.get('username', '').strip()
    password = request.POST.get('password', '').strip()

    login_fail_url = reverse('vault:login')
    if next_url and next_url != '/dashboard/':
        login_fail_url += f'?next={next_url}'

    # Resolve by Ghana Card, Username, Email, OR Exact First + Last Name (with duplicate-name safeguard)
    matched_user, ambiguity_error = resolve_login_identifier(username_or_card)
    if ambiguity_error:
        messages.warning(request, ambiguity_error)
        return redirect(login_fail_url)

    # Check persistent PostgreSQL Account Lock BEFORE authenticating (unbypassable via VPN/cache clear)
    if matched_user and not (matched_user.is_superuser or matched_user.is_staff):
        acc_lock = evaluate_lockout_state(user=matched_user, device_hash=device_hash, ip_address=client_ip)
        if acc_lock['locked']:
            return render(request, 'registration/login.html', {
                'lockout_state': acc_lock,
                'next': next_url,
            })

    if matched_user and not matched_user.is_active:
        messages.error(
            request,
            "This account is pending email activation or suspended. Please check your email or contact support."
        )
        return redirect(login_fail_url)

    target_username = matched_user.username if matched_user else username_or_card
    user = authenticate(request, username=target_username, password=password)

    if user is not None:
        if user.is_superuser:
            return redirect('vault:admin_login')
        elif user.is_staff or user.user_type in ['STAFF', 'INSURER_ADMIN']:
            return redirect('vault:admin_login')

        if not user.has_paid_registration_fee:
            request.session['login_pending_user_id'] = user.id
            platform_config = PlatformConfiguration.get_solo()
            return render(request, 'registration/login.html', {
                'fee_required': True,
                'pending_user': user,
                'next': next_url,
                'paystack_public_key': getattr(settings, 'PAYSTACK_PUBLIC_KEY', 'pk_test_f74c99ee13063ecc39fd9af4be16f23de21a11b3'),
                'platform_config': platform_config,
            })

        return prompt_single_saved_question(user)

    # Record failure against matched policyholder (if real) AND this device/IP
    outcome = record_failed_attempt(
        request=request,
        user=matched_user if (matched_user and not (matched_user.is_superuser or matched_user.is_staff)) else None,
        identifier_entered=username_or_card,
        failure_stage='PASSWORD',
        device_hash=device_hash,
        ip_address=client_ip,
    )

    if outcome['locked']:
        return render(request, 'registration/login.html', {
            'lockout_state': outcome,
            'next': next_url,
        })

    messages.error(
        request,
        "Invalid credentials (Warning 1 of 1). Check your Caps Lock and details carefully — your next failed attempt will lock sign-in for 1 hour (escalating 1h → 2h → 4h → 8h → 24h → Permanent)."
    )
    return redirect(login_fail_url)


'''

    pattern = re.compile(r"def login_view\(request\):.*?(?=def forgot_password_view\(request\):)", re.DOTALL)
    content, count = pattern.subn(lambda _: new_login_view, content, count=1)
    if count == 0:
        raise RuntimeError("Could not locate login_view in vault/views.py")
    write_utf8(path, content)
    print("✅ Patched vault/views.py")


def patch_login_html():
    path = os.path.join("templates", "registration", "login.html")
    content = read_norm(path)

    new_lockout_card = r'''    {% elif lockout_state and lockout_state.locked %}
      <!-- Persistent Escalating Lockout Card (1h -> 2h -> 4h -> 8h -> 24h -> Permanent — Zero Typing Allowed) -->
      <div class="challenge-card-box" style="border-color: {% if lockout_state.permanent %}#DC2626{% else %}#F59E0B{% endif %}; background: linear-gradient(135deg, {% if lockout_state.permanent %}#24080C{% else %}#1C1507{% endif %} 0%, #0B192C 100%); text-align: center;">
        <div style="font-size: 2.3rem; margin-bottom: 0.4rem;">{% if lockout_state.permanent %}⛔{% else %}🔒{% endif %}</div>
        <div style="display: inline-block; background: {% if lockout_state.permanent %}rgba(220, 38, 38, 0.22); border: 1px solid #EF4444; color: #FCA5A5;{% else %}rgba(245, 158, 11, 0.22); border: 1px solid #F59E0B; color: #FCD34D;{% endif %} font-size: 0.72rem; font-weight: 900; padding: 4px 12px; border-radius: 6px; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 0.65rem;">
          {{ lockout_state.badge_label|default:"Security Cooldown Lock" }}
        </div>

        <h3 style="margin: 0 0 0.5rem; font-size: 1.18rem; font-weight: 900; color: #FFFFFF;">
          {{ lockout_state.headline|default:"Vault Locked For Your Protection" }}
        </h3>

        <p style="margin: 0 0 1rem; font-size: 0.83rem; color: #CBD5E1; line-height: 1.55;">
          {{ lockout_state.reason }}
        </p>

        {% if not lockout_state.permanent and lockout_state.seconds_remaining %}
          <div style="background: rgba(15, 23, 42, 0.85); border: 1.5px solid rgba(245, 158, 11, 0.5); border-radius: 12px; padding: 0.9rem 1rem; margin-bottom: 1rem;">
            <div style="font-size: 0.7rem; font-weight: 800; color: #FCD34D; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 4px;">
              Time Remaining Before Sign-In Reopens
            </div>
            <div id="lockout-countdown-timer" data-seconds="{{ lockout_state.seconds_remaining }}" style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 1.55rem; font-weight: 900; color: #FFFFFF; letter-spacing: 1.5px;">
              00:00:00
            </div>
            {% if lockout_state.next_penalty_warning %}
              <div style="font-size: 0.72rem; color: #FCA5A5; margin-top: 5px; font-weight: 700;">
                ⚠️ {{ lockout_state.next_penalty_warning }}
              </div>
            {% endif %}
          </div>
        {% else %}
          <div style="background: rgba(220, 38, 38, 0.14); border: 1.5px solid rgba(239, 68, 68, 0.5); border-radius: 12px; padding: 0.85rem 1rem; margin-bottom: 1rem; font-size: 0.8rem; color: #FECACA; font-weight: 700; line-height: 1.5;">
            Sign-in is permanently disabled on this account/device (no countdown timer). Access can strictly be restored by our Lead Developer after identity verification through Administrators.
          </div>
        {% endif %}

        <div style="background: rgba(6, 182, 212, 0.1); border: 1px dashed rgba(6, 182, 212, 0.45); border-radius: 10px; padding: 0.75rem 0.9rem; margin-bottom: 1.15rem; font-size: 0.78rem; color: #BAE6FD; text-align: left; line-height: 1.5;">
          <strong>📧 Security Alert:</strong> {% if lockout_state.email_sent %}A security notice has been sent to the policyholder's registered email address.{% else %}If this belongs to a registered ibox, the policyholder has been notified by email.{% endif %} Need early verification and a fresh-slate release? Contact our Administrators for Developer escalation.
        </div>

        <a href="{% url 'vault:contact' %}" class="btn-auth-submit" style="display: block; text-decoration: none; text-align: center; box-sizing: border-box; background: linear-gradient(135deg, #0284c7 0%, #06b6d4 100%); margin-top: 0;">
          📞 Contact Team (Escalate to Developer) ➔
        </a>
      </div>

'''

    lock_pattern = re.compile(
        r"    \{% elif lockout_state and lockout_state\.locked %\}.*?(?=    \{% elif fee_required %\})",
        re.DOTALL,
    )
    content, c1 = lock_pattern.subn(lambda _: new_lockout_card, content, count=1)
    if c1 == 0:
        raise RuntimeError("Could not locate lockout_state card in templates/registration/login.html")

    esc_banner = r'''      {% if escalation_warning %}
        <div class="auth-error-banner" style="background: #FEF3C7; border: 1.5px solid #F59E0B; color: #92400E;">
          <span>⚠️</span>
          <span><strong>Security Cooldown Active:</strong> {{ escalation_warning }}</span>
        </div>
      {% endif %}'''

    content, c2 = re.subn(
        r"      \{% if probation_warning %\}.*?      \{% endif %\}",
        lambda _: esc_banner,
        content,
        flags=re.DOTALL,
    )
    print(f"✅ Updated {c2} post-cooldown banner(s) in templates/registration/login.html")

    content = content.replace(
        '<label class="form-label" for="id_username">Username / Ghana Card</label>',
        '<label class="form-label" for="id_username">Username / Ghana Card / Exact Full Name</label>',
        1,
    )
    content = content.replace(
        'placeholder="Enter username"',
        'placeholder="Username, Ghana Card, or First & Last Name"',
        1,
    )

    new_rule_box = r'''        <div style="margin-top: 0.85rem; padding: 0.65rem 0.85rem; background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 10px; font-size: 0.74rem; color: #475569; line-height: 1.45; text-align: center;">
          🛡️ <strong>Escalating Security Shield:</strong> 1st wrong try triggers a warning; repeated failures lock sign-in for <strong>1h → 2h → 4h → 8h → 24h → Permanent Lock</strong> with email alerts on every lock.
        </div>'''

    content, c3 = re.subn(
        r'        <div style="margin-top: 0\.85rem; padding: 0\.65rem 0\.85rem; background: #F8FAFC;.*?</div>',
        lambda _: new_rule_box,
        content,
        count=1,
        flags=re.DOTALL,
    )
    if c3 == 0:
        raise RuntimeError("Could not locate Security Rule box in templates/registration/login.html")

    write_utf8(path, content)
    print("✅ Patched templates/registration/login.html")


def check_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🚀 Running Django check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing Escalating Lockout Shield...")
    subprocess.run(
        ["git", "add", "vault/security_engine.py", "vault/views.py", "templates/registration/login.html", "upgrade_escalating_lockout.py"],
        check=True,
    )
    commit = subprocess.run(
        ["git", "commit", "-m", "Upgrade login security to escalating cooldown ladder (1h->2h->4h->8h->24h->Permanent), exact full-name lookup with duplicate safeguard, and email alerts on every lock"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Coolify is deploying your escalating security shield now.")


if __name__ == "__main__":
    patch_security_engine()
    patch_views()
    patch_login_html()
    check_and_push()