import hashlib
import ipaddress
import logging
import os
from datetime import timedelta
from urllib.parse import unquote

logger = logging.getLogger(__name__)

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
    hardware/browser telemetry (POST field or URL-decoded ibox_dfp cookie),
    with a UA fallback so GET and POST requests always match identically.
    """
    raw_post = (request.POST.get("device_fingerprint") or "").strip()
    raw_cookie = unquote((request.COOKIES.get("ibox_dfp") or "").strip())
    raw_fp = raw_post or raw_cookie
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
        return False
    try:
        sent_count = send_mail(
            subject=subject,
            message=body,
            from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "support@inheritancebox.com"),
            recipient_list=[user.email],
            fail_silently=False,
        )
        return bool(sent_count)
    except Exception as exc:
        logger.exception("Security email delivery failed for %s: %s", user.email, exc)
        print(f"⚠️ [SECURITY EMAIL FAILED] to={user.email} error={exc}")
        return False


# Escalating Lockout Ladder:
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
    return _send_security_email(user, subject, body)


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
    return _send_security_email(user, subject, body)


def send_unlock_restored_email(user):
    subject = "InheritanceBox | Your Vault Access Has Been Restored"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Following verification by our Administrators and Lead Developer, the security lock on your "
        f"InheritanceBox ibox has been cleared and your login attempt counter has been reset to a fresh slate.\n\n"
        f"You may now sign in normally at https://inheritancebox.com/login/ .\n\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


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
            email_ok = send_lockout_email_permanent(user, ip_address, user_agent, stage_label)
            meta = _tier_meta(7, is_permanent=True)
            lock_response = {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "failed_attempts": user.failed_login_attempts,
                "email_sent": email_ok,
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
            email_ok = send_lockout_email_cooldown(user, hours, user.failed_login_attempts, ip_address, user_agent, stage_label)
            meta = _tier_meta(user.failed_login_attempts, is_permanent=False)
            lock_response = {
                "locked": True,
                "permanent": False,
                "strike": 1 if hours == 24 else 0,
                "seconds_remaining": hours * 3600,
                "failed_attempts": user.failed_login_attempts,
                "email_sent": email_ok,
                "reason": user.lockout_reason,
                **meta,
            }
        else:
            user.save(update_fields=[
                "failed_login_attempts", "last_failed_device_hash",
                "last_failed_ip", "last_failed_attempt_at"
            ])
            if lock_response and lock_response.get("locked"):
                if lock_response.get("permanent"):
                    email_ok = send_lockout_email_permanent(user, ip_address, user_agent, stage_label)
                else:
                    email_ok = send_lockout_email_cooldown(
                        user,
                        lock_response.get("cooldown_hours", 1),
                        dev.failed_attempts,
                        ip_address,
                        user_agent,
                        stage_label,
                    )
                lock_response["email_sent"] = email_ok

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
