import hashlib
import ipaddress
import os
from datetime import timedelta

import requests
from django.conf import settings
from django.core.mail import send_mail
from django.db.models import Q
from django.utils import timezone

from .models import (
    CustomUser,
    DeviceLockout,
    IPReputationCache,
    LoginSecurityLog,
    PlatformConfiguration,
)


def get_real_client_ip(request):
    """Resolves real client IP cleanly behind Cloudflare and Coolify reverse proxies."""
    cf_ip = (request.META.get("HTTP_CF_CONNECTING_IP") or "").strip()
    if cf_ip:
        return cf_ip
    xff = (request.META.get("HTTP_X_FORWARDED_FOR") or "").strip()
    if xff and not settings.DEBUG:
        return xff.split(",")[0].strip()
    return (request.META.get("REMOTE_ADDR") or "127.0.0.1").strip()


def get_device_fingerprint_hash(request):
    """
    Produces a consistent SHA-256 device fingerprint hash from client-submitted
    hardware/browser telemetry (POST field or ibox_dfp cookie), with a UA fallback.
    """
    raw_fp = (
        request.POST.get("device_fingerprint")
        or request.COOKIES.get("ibox_dfp")
        or ""
    ).strip()
    if raw_fp:
        return hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()

    ua = (request.META.get("HTTP_USER_AGENT") or "unknown").strip()
    lang = (request.META.get("HTTP_ACCEPT_LANGUAGE") or "").strip()
    return hashlib.sha256(f"ua:{ua}|lang:{lang}".encode("utf-8")).hexdigest()


def _is_private_or_local_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
    except ValueError:
        return True


def check_vpn_or_proxy(request):
    """
    Detects commercial VPNs, Tor exit nodes, and anonymous proxies while
    allowing private/local dev IPs and legitimate Ghanaian mobile carriers.
    Caches each IP verdict in PostgreSQL for 24 hours.
    """
    config = PlatformConfiguration.get_solo()
    if not getattr(config, "security_block_vpn_enabled", True):
        return False, None

    ip_str = get_real_client_ip(request)
    if _is_private_or_local_ip(ip_str):
        return False, None

    cutoff = timezone.now() - timedelta(hours=24)
    cached = IPReputationCache.objects.filter(ip_address=ip_str, checked_at__gte=cutoff).first()
    if cached:
        if cached.is_vpn_or_proxy:
            return True, (
                f"VPN or Proxy Detected ({cached.provider_type or 'VPN/Proxy'}). "
                "For estate security, please disable your VPN or proxy service and try again."
            )
        return False, None

    api_key = (
        getattr(settings, "PROXYCHECK_API_KEY", None)
        or os.environ.get("PROXYCHECK_API_KEY", "")
        or ""
    ).strip()

    url = f"https://proxycheck.io/v2/{ip_str}?vpn=1&asn=1"
    if api_key:
        url += f"&key={api_key}"

    is_vpn = False
    provider_type = "Residential"
    country_code = ""

    try:
        resp = requests.get(url, timeout=3.5)
        if resp.status_code == 200:
            payload = resp.json()
            ip_info = payload.get(ip_str) or {}
            proxy_flag = str(ip_info.get("proxy", "no")).lower()
            p_type = str(ip_info.get("type", "") or "").strip()
            country_code = str(ip_info.get("isocode", "") or "")[:10]

            # Block commercial VPNs, Tor, proxies, and datacenter relays (avoid blocking normal mobile carriers)
            blocked_types = {"vpn", "tor", "socks", "http", "https", "open proxy", "compromised server", "shadowsocks", "hosting"}
            if proxy_flag == "yes" and (p_type.lower() in blocked_types or p_type == ""):
                is_vpn = True
                provider_type = p_type or "VPN/Proxy"
            else:
                provider_type = p_type or "Clean"

            IPReputationCache.objects.update_or_create(
                ip_address=ip_str,
                defaults={
                    "is_vpn_or_proxy": is_vpn,
                    "provider_type": provider_type[:60],
                    "country_code": country_code,
                    "checked_at": timezone.now(),
                },
            )
    except Exception:
        # Fail-open if external reputation service times out so real citizens aren't stranded
        return False, None

    if is_vpn:
        return True, (
            f"VPN or Proxy Detected ({provider_type}). "
            "For estate security, please disable your VPN or proxy service and try again."
        )
    return False, None


def _send_security_email(user, subject, body):
    if not user or not user.email:
        return
    try:
        send_mail(
            subject=subject,
            message=body,
            from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "support@inheritancebox.com"),
            recipient_list=[user.email],
            fail_silently=True,
        )
    except Exception:
        pass


def send_lockout_email_24h(user, ip_address, user_agent, stage_label):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    subject = "InheritanceBox Security Alert | Your ibox Has Been Locked for 24 Hours"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"For your security, access to your InheritanceBox ibox has been automatically locked for 24 hours "
        f"following 5 consecutive unsuccessful sign-in attempts ({stage_label}).\n\n"
        f"Event Details:\n"
        f"- Time: {now_str}\n"
        f"- Network IP: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"Important Security Rules:\n"
        f"1. During this 24-hour window, sign-in is disabled to protect your estate records.\n"
        f"2. Once the 24-hour timer ends, please enter your credentials carefully: any single incorrect attempt "
        f"will immediately place your vault under a permanent security lock with no timer.\n"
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


ATTEMPT_REFRESH_WINDOW = timedelta(hours=1)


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
