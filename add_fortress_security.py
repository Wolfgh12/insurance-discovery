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


def create_security_engine():
    path = os.path.join("vault", "security_engine.py")
    code = '''import hashlib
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
        f"Hello {user.first_name or user.username},\\n\\n"
        f"For your security, access to your InheritanceBox ibox has been automatically locked for 24 hours "
        f"following 5 consecutive unsuccessful sign-in attempts ({stage_label}).\\n\\n"
        f"Event Details:\\n"
        f"- Time: {now_str}\\n"
        f"- Network IP: {ip_address}\\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\\n\\n"
        f"Important Security Rules:\\n"
        f"1. During this 24-hour window, sign-in is disabled to protect your estate records.\\n"
        f"2. Once the 24-hour timer ends, please enter your credentials carefully: any single incorrect attempt "
        f"will immediately place your vault under a permanent security lock with no timer.\\n"
        f"3. Need early access or did not make these attempts? Contact our Administrators via the Support Desk "
        f"(https://inheritancebox.com/contact/) so your request can be verified and escalated to our Lead Developer.\\n\\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    _send_security_email(user, subject, body)


def send_lockout_email_permanent(user, ip_address, user_agent, stage_label):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    subject = "InheritanceBox URGENT Security Alert | Permanent Vault Lock Activated"
    body = (
        f"Hello {user.first_name or user.username},\\n\\n"
        f"Your InheritanceBox ibox has been placed under a PERMANENT SECURITY LOCK (no automatic timer) "
        f"because an unsuccessful sign-in attempt ({stage_label}) occurred immediately after your 24-hour security cooldown.\\n\\n"
        f"Event Details:\\n"
        f"- Time: {now_str}\\n"
        f"- Network IP: {ip_address}\\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\\n\\n"
        f"How to Restore Access:\\n"
        f"To protect your estate from unauthorized intrusion, this lock can strictly be released by our Lead Developer "
        f"after identity verification through our Administrators. Please reach out at https://inheritancebox.com/contact/ "
        f"and quote your registered username and Ghana Card details.\\n\\n"
        f"InheritanceBox Security & Compliance Desk"
    )
    _send_security_email(user, subject, body)


def send_unlock_restored_email(user):
    subject = "InheritanceBox | Your Vault Access Has Been Restored"
    body = (
        f"Hello {user.first_name or user.username},\\n\\n"
        f"Following verification by our Administrators and Lead Developer, the security lock on your "
        f"InheritanceBox ibox has been cleared and your login attempt counter has been reset to a fresh slate.\\n\\n"
        f"You may now sign in normally at https://inheritancebox.com/login/ .\\n\\n"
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
    Checks persistent PostgreSQL lockouts for both the Policyholder account (if provided)
    and the visiting Device/IP. Supports Strike 1 (24h timer), Zero-Grace Probation,
    and Strike 2 (Permanent Developer-Only Lock).
    """
    now = timezone.now()
    in_probation = False

    # 1. Check Policyholder Account Lock (Superusers/Staff are exempt)
    if user and not (user.is_superuser or user.is_staff):
        if user.is_permanently_locked or user.lockout_strikes >= 2:
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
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
                "reason": user.lockout_reason
                or "Your ibox has been locked for 24 hours following 5 unsuccessful sign-in attempts.",
            }
        if user.lockout_strikes == 1 and user.login_locked_until and user.login_locked_until <= now:
            in_probation = True

    # 2. Check Device / IP Lock
    dev = _get_device_record(device_hash, ip_address)
    if dev:
        if dev.is_permanently_locked or dev.lockout_strikes >= 2:
            return {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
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
                "reason": "Sign-in from this device has been locked for 24 hours after 5 unsuccessful attempts.",
            }
        if dev.lockout_strikes == 1 and dev.locked_until and dev.locked_until <= now:
            in_probation = True

    return {
        "locked": False,
        "permanent": False,
        "strike": 1 if in_probation else 0,
        "seconds_remaining": 0,
        "in_probation": in_probation,
        "reason": "",
    }


def record_failed_attempt(request, user, identifier_entered, failure_stage, device_hash, ip_address):
    """
    Records a failed login attempt in PostgreSQL:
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
    dev.ip_address = ip_address
    dev.user_agent = user_agent
    dev.last_target_identifier = (identifier_entered or "")[:150]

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
                "reason": "Access has been locked for 24 hours following 5 unsuccessful sign-in attempts.",
            }
        else:
            remaining = max(0, 5 - dev.failed_attempts)
    dev.save()

    # 2. Update Real Policyholder Account (only if a real non-admin policyholder matched)
    if user and not (user.is_superuser or user.is_staff):
        user.last_failed_device_hash = device_hash
        user.last_failed_ip = ip_address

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
                "is_permanently_locked", "lockout_reason", "last_failed_device_hash", "last_failed_ip"
            ])
            resulting_action = "LOCKED_PERMANENT"
            send_lockout_email_permanent(user, ip_address, user_agent, stage_label)
            lock_response = {
                "locked": True,
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "remaining": 0,
                "reason": user.lockout_reason,
            }
        else:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= 5:
                user.lockout_strikes = 1
                user.login_locked_until = now + timedelta(hours=24)
                user.lockout_reason = (
                    "Your ibox has been locked for 24 hours after 5 consecutive unsuccessful sign-in attempts "
                    "to protect your estate records."
                )
                user.save(update_fields=[
                    "failed_login_attempts", "lockout_strikes", "login_locked_until",
                    "lockout_reason", "last_failed_device_hash", "last_failed_ip"
                ])
                resulting_action = "LOCKED_24H"
                send_lockout_email_24h(user, ip_address, user_agent, stage_label)
                lock_response = {
                    "locked": True,
                    "permanent": False,
                    "strike": 1,
                    "seconds_remaining": 24 * 3600,
                    "remaining": 0,
                    "reason": user.lockout_reason,
                }
            else:
                user.save(update_fields=["failed_login_attempts", "last_failed_device_hash", "last_failed_ip"])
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
        "reason": "",
    }


def record_successful_login(request, user, device_hash, ip_address):
    """Clears all strikes/probation to a fresh slate and stamps the verified device profile."""
    user.failed_login_attempts = 0
    user.lockout_strikes = 0
    user.login_locked_until = None
    user.is_permanently_locked = False
    user.lockout_reason = None
    user.last_known_device_hash = device_hash
    user.last_known_ip = ip_address
    user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
        "last_known_device_hash",
        "last_known_ip",
    ])

    DeviceLockout.objects.filter(device_hash=device_hash, is_permanently_locked=False).update(
        failed_attempts=0,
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
    target_user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
    ])

    # Clear matching device lock if it was the user's known device or their only failed device
    if failed_dev_hash:
        DeviceLockout.objects.filter(device_hash=failed_dev_hash).update(
            failed_attempts=0,
            lockout_strikes=0,
            locked_until=None,
            is_permanently_locked=False,
        )

    send_unlock_restored_email(target_user)
'''
    write_utf8(path, code)
    print("✅ Created vault/security_engine.py")


def patch_models():
    path = os.path.join("vault", "models.py")
    content = read_norm(path)

    # 1. Add CustomUser lockout fields
    if "is_permanently_locked" not in content:
        old_user_block = '''    security_high_school_crush = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Who was your first high school crush?"
    )

    created_at = models.DateTimeField(auto_now_add=True)'''

        new_user_block = '''    security_high_school_crush = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Who was your first high school crush?"
    )

    # 2-Strike Persistent Login Lockout & Known-Device Telemetry
    failed_login_attempts = models.PositiveSmallIntegerField(
        default=0,
        help_text="Consecutive failed password or security-question attempts."
    )
    lockout_strikes = models.PositiveSmallIntegerField(
        default=0,
        help_text="0 = Clean, 1 = 24-Hour Strike (Probation after expiry), 2 = Permanent Developer-Only Lock."
    )
    login_locked_until = models.DateTimeField(
        blank=True,
        null=True,
        help_text="Expiry timestamp for Strike 1 (24-hour lockout)."
    )
    is_permanently_locked = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Strike 2 permanent lock. Strictly requires Lead Developer (Superuser) release."
    )
    lockout_reason = models.TextField(
        blank=True,
        null=True,
        help_text="Plain-language security reason displayed to the policyholder when locked."
    )
    last_known_device_hash = models.CharField(max_length=64, blank=True, null=True)
    last_known_ip = models.GenericIPAddressField(blank=True, null=True)
    last_failed_device_hash = models.CharField(max_length=64, blank=True, null=True)
    last_failed_ip = models.GenericIPAddressField(blank=True, null=True)

    created_at = models.DateTimeField(auto_now_add=True)'''

        if old_user_block not in content:
            raise RuntimeError("Could not locate CustomUser anchor in vault/models.py")
        content = content.replace(old_user_block, new_user_block, 1)

    # 2. Add security_block_vpn_enabled to PlatformConfiguration
    if "security_block_vpn_enabled" not in content:
        old_cfg_block = '''    security_poison_density = models.PositiveIntegerField(
        default=30,
        verbose_name="Poison Decoy Density",
        help_text="Number of simulated hex memory sectors, register dumps, and audit traps to inject."
    )'''
        new_cfg_block = old_cfg_block + '''
    security_block_vpn_enabled = models.BooleanField(
        default=True,
        verbose_name="Block VPNs, Proxies & Tor (Signup, Login & Discovery)",
        help_text="When enabled, blocks commercial VPNs, Tor exit nodes, and anonymous proxies on Signup, Login, and Claimant Discovery."
    )'''
        if old_cfg_block not in content:
            raise RuntimeError("Could not locate PlatformConfiguration anchor in vault/models.py")
        content = content.replace(old_cfg_block, new_cfg_block, 1)
        content = content.replace(
            "'security_poison_density': 30,",
            "'security_poison_density': 30,\n                'security_block_vpn_enabled': True,",
            1,
        )

    # 3. Append DeviceLockout, LoginSecurityLog, and IPReputationCache models
    if "class DeviceLockout(" not in content:
        extra_models = '''

# 20. Persistent Device & IP Lockout Table (Blocks Random / Gibberish Brute-Force & Cache Clears)
class DeviceLockout(models.Model):
    device_hash = models.CharField(max_length=64, unique=True, db_index=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True, db_index=True)
    user_agent = models.TextField(blank=True, null=True)
    last_target_identifier = models.CharField(max_length=150, blank=True, null=True)
    failed_attempts = models.PositiveSmallIntegerField(default=0)
    lockout_strikes = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(blank=True, null=True)
    is_permanently_locked = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-updated_at']
        verbose_name = "Device / IP Lockout"
        verbose_name_plural = "Device / IP Lockouts"

    def __str__(self):
        state = "PERMANENT" if self.is_permanently_locked else f"Strike {self.lockout_strikes} ({self.failed_attempts} fails)"
        return f"{self.ip_address or 'Unknown IP'} [{self.device_hash[:10]}] - {state}"


# 21. Forensic Login Failure Audit Log (Known-Device vs. Intruder Intelligence)
class LoginSecurityLog(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="login_security_logs"
    )
    identifier_entered = models.CharField(max_length=150, blank=True, null=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    device_hash = models.CharField(max_length=64, blank=True, null=True)
    user_agent = models.TextField(blank=True, null=True)
    failure_stage = models.CharField(max_length=30, default="PASSWORD")
    is_known_device = models.BooleanField(default=False)
    resulting_action = models.CharField(max_length=30, default="ATTEMPT_FAILED")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Login Security Log"
        verbose_name_plural = "Login Security Logs"

    def __str__(self):
        target = self.user.username if self.user else (self.identifier_entered or "Unknown")
        return f"[{self.resulting_action}] {target} ({self.ip_address}) - {self.failure_stage}"


# 22. Cached IP Reputation Lookup (24h PostgreSQL Cache for VPN / Proxy / Tor Blocking)
class IPReputationCache(models.Model):
    ip_address = models.GenericIPAddressField(unique=True, db_index=True)
    is_vpn_or_proxy = models.BooleanField(default=False)
    provider_type = models.CharField(max_length=60, blank=True, null=True)
    country_code = models.CharField(max_length=10, blank=True, null=True)
    checked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-checked_at']
        verbose_name = "IP Reputation Cache"
        verbose_name_plural = "IP Reputation Caches"

    def __str__(self):
        flag = "VPN/PROXY" if self.is_vpn_or_proxy else "CLEAN"
        return f"{self.ip_address} [{flag} - {self.provider_type}]"
'''
        content = content.rstrip() + "\n" + extra_models

    write_utf8(path, content)
    print("✅ Patched vault/models.py")


def patch_urls():
    path = os.path.join("vault", "urls.py")
    content = read_norm(path)
    if "developer_unlock_account" in content:
        print("✅ vault/urls.py already has security unlock routes.")
        return

    anchor = "path('portal/inquiries/<int:inquiry_id>/update-status/', views.update_inquiry_status_view, name='update_inquiry_status'),"
    if anchor not in content:
        raise RuntimeError("Could not locate inquiries URL anchor in vault/urls.py")

    addition = (
        anchor
        + "\n    path('portal/security/unlock-user/<int:user_id>/', views.developer_unlock_account_view, name='developer_unlock_account'),"
        + "\n    path('portal/security/unlock-device/<int:lock_id>/', views.developer_unlock_device_view, name='developer_unlock_device'),"
        + "\n    path('portal/security/toggle-vpn/', views.toggle_vpn_blocker_view, name='toggle_vpn_blocker'),"
    )
    content = content.replace(anchor, addition, 1)
    write_utf8(path, content)
    print("✅ Patched vault/urls.py")


def patch_views():
    path = os.path.join("vault", "views.py")
    content = read_norm(path)

    # 1. Add model & security_engine imports
    if "DeviceLockout" not in content:
        content = content.replace(
            "    CustomUser,\n",
            "    CustomUser,\n    DeviceLockout,\n",
            1,
        )
    if "LoginSecurityLog" not in content:
        content = content.replace(
            "    InvestmentHolding,\n",
            "    InvestmentHolding,\n    LoginSecurityLog,\n",
            1,
        )
    if "from .security_engine import" not in content:
        content = content.replace(
            "PAYSTACK_SECRET_KEY = getattr(settings, 'PAYSTACK_SECRET_KEY', None)",
            """from .security_engine import (
    check_vpn_or_proxy,
    developer_release_account_lockout,
    evaluate_lockout_state,
    get_device_fingerprint_hash,
    get_real_client_ip,
    record_failed_attempt,
    record_successful_login,
)

PAYSTACK_SECRET_KEY = getattr(settings, 'PAYSTACK_SECRET_KEY', None)""",
            1,
        )

    # 2. VPN Gate on home_search_view
    if "is_vpn, vpn_msg = check_vpn_or_proxy(request)" not in content:
        old_home_search = '''    if first_name or last_name:
        has_searched = True
        if not first_name or not last_name:
            name_error = "Both First Name and Last Name are required to query the national clearinghouse."
        else:'''
        new_home_search = '''    if first_name or last_name:
        has_searched = True
        is_vpn, vpn_msg = check_vpn_or_proxy(request)
        if is_vpn:
            name_error = vpn_msg
            has_searched = False
        elif not first_name or not last_name:
            name_error = "Both First Name and Last Name are required to query the national clearinghouse."
        else:'''
        if old_home_search not in content:
            raise RuntimeError("Could not locate home_search_view search block in vault/views.py")
        content = content.replace(old_home_search, new_home_search, 1)

    # 3. VPN Gate on check_claimant_match_view
    old_match_anchor = '''    # ====================================================
    # Path B: Terminal Evaluation Gate (All-or-Nothing)
    # ====================================================
    if not record_id or not claimant_name or not claimant_phone or not claimant_ghana_card:'''
    new_match_anchor = '''    # ====================================================
    # Path B: Terminal Evaluation Gate (All-or-Nothing)
    # ====================================================
    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return JsonResponse({'status': 'error', 'message': vpn_msg}, status=403)

    if not record_id or not claimant_name or not claimant_phone or not claimant_ghana_card:'''
    if "status=403)\n\n    if not record_id" not in content and old_match_anchor in content:
        content = content.replace(old_match_anchor, new_match_anchor, 1)

    # 4. VPN Gate on signup_view
    if "'vpn_blocked': True" not in content:
        old_signup_anchor = '''    signup_errors = []
    preserved_sec_keys = {}

    if request.method == 'POST':'''
        new_signup_anchor = '''    signup_errors = []
    preserved_sec_keys = {}
    is_vpn, vpn_msg = check_vpn_or_proxy(request)

    if is_vpn:
        signup_errors.append(vpn_msg)
        form = SignUpForm()
        platform_config = PlatformConfiguration.get_solo()
        return render(request, 'registration/signup.html', {
            'form': form,
            'signup_errors': signup_errors,
            'vpn_blocked': True,
            'preserved_sec_keys': preserved_sec_keys,
            'platform_config': platform_config,
            'tiered_pool': tiered_pool,
            'tiers': ['TIER_1', 'TIER_2', 'TIER_3', 'TIER_4'],
            'slots': list(range(1, 6)),
        })

    if request.method == 'POST':'''
        if old_signup_anchor not in content:
            raise RuntimeError("Could not locate signup_view anchor in vault/views.py")
        content = content.replace(old_signup_anchor, new_signup_anchor, 1)

    # 5. Replace login_view with 2-Strike Persistent Lockout + VPN Gate
    new_login_view = '''def login_view(request):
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

    # 2. Device / IP Persistent Lockout Check (Blocks typing immediately even after cache clear)
    device_lock_state = evaluate_lockout_state(user=None, device_hash=device_hash, ip_address=client_ip)
    if device_lock_state['locked']:
        return render(request, 'registration/login.html', {
            'lockout_state': device_lock_state,
            'next': next_url,
        })

    def prompt_single_saved_question(target_user):
        """Fetches 1 random question exclusively from the questions answered during registration."""
        saved_answers = list(target_user.security_answers.select_related('question').filter(question__is_active=True))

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
                'probation_warning': device_lock_state.get('in_probation') or (target_user.lockout_strikes == 1),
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
                'probation_warning': device_lock_state.get('in_probation') or (target_user.lockout_strikes == 1),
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
            'probation_warning': device_lock_state.get('in_probation', False),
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

            rem = outcome['remaining']
            messages.error(
                request,
                f"Incorrect security answer. {rem} attempt{'s' if rem != 1 else ''} remaining before 24-hour security lockout."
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
    clean_card = username_or_card.replace('-', '').replace(' ', '')

    matched_user = CustomUser.objects.filter(
        Q(username__iexact=username_or_card)
        | Q(email__iexact=username_or_card)
        | Q(ghana_card_number__iexact=username_or_card)
        | Q(ghana_card_number__iexact=clean_card)
    ).first()

    # Check persistent PostgreSQL Account Lock BEFORE authenticating (unbypassable via VPN/cache clear)
    if matched_user and not (matched_user.is_superuser or matched_user.is_staff):
        acc_lock = evaluate_lockout_state(user=matched_user, device_hash=device_hash, ip_address=client_ip)
        if acc_lock['locked']:
            return render(request, 'registration/login.html', {
                'lockout_state': acc_lock,
                'next': next_url,
            })

    login_fail_url = reverse('vault:login')
    if next_url and next_url != '/dashboard/':
        login_fail_url += f'?next={next_url}'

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

    remaining = outcome['remaining']
    messages.error(
        request,
        f"Invalid username or password. {remaining} attempt{'s' if remaining != 1 else ''} remaining before 24-hour security lockout."
    )
    return redirect(login_fail_url)


'''

    login_pattern = re.compile(
        r"def login_view\(request\):.*?(?=def forgot_password_view\(request\):)",
        re.DOTALL,
    )
    content, c_login = login_pattern.subn(lambda _: new_login_view, content, count=1)
    if c_login == 0:
        raise RuntimeError("Could not locate login_view in vault/views.py")

    # 6. Pass lockout telemetry into lead_admin_dashboard_view & add Superuser-only release views
    if "'locked_users':" not in content:
        old_lead_ctx = '''        'conflict_target': conflict_param,
        'platform_config': platform_config,
    }
    return render(request, 'admin/lead_dashboard.html', context)'''

        new_lead_ctx = '''        'conflict_target': conflict_param,
        'platform_config': platform_config,
        'locked_users': CustomUser.objects.filter(
            Q(is_permanently_locked=True) | Q(login_locked_until__gt=timezone.now()) | Q(lockout_strikes__gte=1)
        ).exclude(is_superuser=True).exclude(is_staff=True).order_by('-is_permanently_locked', '-login_locked_until'),
        'locked_users_count': CustomUser.objects.filter(
            Q(is_permanently_locked=True) | Q(login_locked_until__gt=timezone.now())
        ).exclude(is_superuser=True).exclude(is_staff=True).count(),
        'locked_devices': DeviceLockout.objects.filter(
            Q(is_permanently_locked=True) | Q(locked_until__gt=timezone.now()) | Q(lockout_strikes__gte=1)
        ).order_by('-updated_at')[:40],
        'locked_devices_count': DeviceLockout.objects.filter(
            Q(is_permanently_locked=True) | Q(locked_until__gt=timezone.now())
        ).count(),
        'recent_login_logs': LoginSecurityLog.objects.select_related('user').order_by('-created_at')[:50],
    }
    return render(request, 'admin/lead_dashboard.html', context)


@login_required
@lead_admin_required
def developer_unlock_account_view(request, user_id):
    """Strictly Superuser (Lead Developer) endpoint to clear a policyholder lockout and start fresh."""
    if not request.user.is_superuser:
        return JsonResponse({'status': 'error', 'message': 'Strictly Lead Developer (Superuser) clearance required.'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    target_user = get_object_or_404(CustomUser, id=user_id)
    developer_release_account_lockout(target_user)
    messages.success(
        request,
        f"Security lock cleared (fresh slate): {target_user.get_full_name() or target_user.username} can now sign in normally."
    )
    return redirect('vault:lead_admin_dashboard')


@login_required
@lead_admin_required
def developer_unlock_device_view(request, lock_id):
    """Strictly Superuser (Lead Developer) endpoint to clear a locked browser/IP device record."""
    if not request.user.is_superuser:
        return JsonResponse({'status': 'error', 'message': 'Strictly Lead Developer (Superuser) clearance required.'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    dev = get_object_or_404(DeviceLockout, id=lock_id)
    ip_label = dev.ip_address or dev.device_hash[:10]
    dev.delete()
    messages.success(request, f"Device/IP lockout for {ip_label} cleared completely.")
    return redirect('vault:lead_admin_dashboard')


@login_required
@lead_admin_required
def toggle_vpn_blocker_view(request):
    """Strictly Superuser toggle for site-wide VPN/Proxy/Tor blocking."""
    if not request.user.is_superuser:
        return JsonResponse({'status': 'error', 'message': 'Strictly Lead Developer (Superuser) clearance required.'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    cfg = PlatformConfiguration.get_solo()
    cfg.security_block_vpn_enabled = not cfg.security_block_vpn_enabled
    cfg.save(update_fields=['security_block_vpn_enabled'])
    state_label = "ENABLED" if cfg.security_block_vpn_enabled else "DISABLED"
    messages.success(request, f"VPN / Proxy Blocker is now {state_label} across Signup, Login & Discovery.")
    return redirect('vault:lead_admin_dashboard')'''

        if old_lead_ctx not in content:
            raise RuntimeError("Could not locate lead_admin_dashboard_view context return in vault/views.py")
        content = content.replace(old_lead_ctx, new_lead_ctx, 1)

    write_utf8(path, content)
    print("✅ Patched vault/views.py")


def patch_login_html():
    path = os.path.join("templates", "registration", "login.html")
    content = read_norm(path)
    if "lockout-countdown-timer" in content:
        print("✅ templates/registration/login.html already patched.")
        return

    new_forms_section = '''    {% if vpn_blocked %}
      <!-- Hard VPN / Proxy Block (Inputs Disabled) -->
      <div class="challenge-card-box" style="border-color: #EF4444; background: linear-gradient(135deg, #1F0910 0%, #0F172A 100%); text-align: center;">
        <div style="font-size: 2.2rem; margin-bottom: 0.4rem;">🛡️</div>
        <div style="display: inline-block; background: rgba(239, 68, 68, 0.22); border: 1px solid #EF4444; color: #FCA5A5; font-size: 0.72rem; font-weight: 900; padding: 4px 10px; border-radius: 6px; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 0.6rem;">
          VPN / Proxy Connection Blocked
        </div>
        <h3 style="margin: 0 0 0.5rem; font-size: 1.15rem; font-weight: 900; color: #FFFFFF;">Sign-In Disabled on VPN Networks</h3>
        <p style="margin: 0 0 1rem; font-size: 0.83rem; color: #CBD5E1; line-height: 1.55;">
          {{ vpn_message|default:"For your estate security, InheritanceBox does not permit sign-ins through VPNs, anonymous proxies, or Tor networks. Please disable your VPN and refresh this page." }}
        </p>
        <button type="button" onclick="window.location.reload()" class="btn-auth-submit" style="margin-top: 0;">
          🔄 I Disabled My VPN — Retry
        </button>
      </div>

    {% elif lockout_state and lockout_state.locked %}
      <!-- Persistent Security Lockout Card (Strike 1: 24h Timer | Strike 2: Permanent — Zero Typing Allowed) -->
      <div class="challenge-card-box" style="border-color: {% if lockout_state.permanent %}#DC2626{% else %}#F59E0B{% endif %}; background: linear-gradient(135deg, {% if lockout_state.permanent %}#24080C{% else %}#1C1507{% endif %} 0%, #0B192C 100%); text-align: center;">
        <div style="font-size: 2.3rem; margin-bottom: 0.4rem;">{% if lockout_state.permanent %}⛔{% else %}🔒{% endif %}</div>
        <div style="display: inline-block; background: {% if lockout_state.permanent %}rgba(220, 38, 38, 0.22); border: 1px solid #EF4444; color: #FCA5A5;{% else %}rgba(245, 158, 11, 0.22); border: 1px solid #F59E0B; color: #FCD34D;{% endif %} font-size: 0.72rem; font-weight: 900; padding: 4px 12px; border-radius: 6px; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 0.65rem;">
          {% if lockout_state.permanent %}
            Strike 2 • Permanent Security Lock
          {% else %}
            Strike 1 • 24-Hour Security Lock
          {% endif %}
        </div>

        <h3 style="margin: 0 0 0.5rem; font-size: 1.18rem; font-weight: 900; color: #FFFFFF;">
          {% if lockout_state.permanent %}
            Vault Permanently Locked For Your Protection
          {% else %}
            Vault Locked For 24 Hours For Your Protection
          {% endif %}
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
              24:00:00
            </div>
            <div style="font-size: 0.72rem; color: #FCA5A5; margin-top: 5px; font-weight: 700;">
              ⚠️ Warning: Once this timer ends, a single wrong password or security answer triggers a permanent lock with no timer.
            </div>
          </div>
        {% else %}
          <div style="background: rgba(220, 38, 38, 0.14); border: 1.5px solid rgba(239, 68, 68, 0.5); border-radius: 12px; padding: 0.85rem 1rem; margin-bottom: 1rem; font-size: 0.8rem; color: #FECACA; font-weight: 700; line-height: 1.5;">
            Sign-in is permanently disabled on this account/device (no countdown timer). Access can strictly be restored by our Lead Developer after identity verification through Administrators.
          </div>
        {% endif %}

        <div style="background: rgba(6, 182, 212, 0.1); border: 1px dashed rgba(6, 182, 212, 0.45); border-radius: 10px; padding: 0.75rem 0.9rem; margin-bottom: 1.15rem; font-size: 0.78rem; color: #BAE6FD; text-align: left; line-height: 1.5;">
          <strong>📧 Security Alert Sent:</strong> A notification explaining this security lock has been sent to the policyholder's registered email address. To verify your identity and request a fresh-slate release, contact our Administrators for Developer escalation.
        </div>

        <a href="{% url 'vault:contact' %}" class="btn-auth-submit" style="display: block; text-decoration: none; text-align: center; box-sizing: border-box; background: linear-gradient(135deg, #0284c7 0%, #06b6d4 100%); margin-top: 0;">
          📞 Contact Team (Escalate to Developer) ➔
        </a>
      </div>

    {% elif fee_required %}
      <!-- Stage 2: Statutory GHS 10.00 Registration Fee Payment Gate -->
      <div class="challenge-card-box" style="border-color: #F59E0B; background: linear-gradient(135deg, #0A192F 0%, #1E1B4B 100%);">
        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px;">
          <span style="font-size: 1.1rem;">💳</span>
          <span style="font-size: 0.72rem; font-weight: 800; color: #FCD34D; text-transform: uppercase; letter-spacing: 0.5px;">Statutory Onboarding Gate</span>
        </div>
        <p style="margin: 0 0 0.75rem; font-size: 0.82rem; color: #E2E8F0; line-height: 1.45;">
          Credentials verified for <strong>{{ pending_user.first_name|default:pending_user.username }}</strong>. Settle the statutory onboarding fee to unlock your 2FA security challenge.
        </p>
        <div style="background: rgba(15, 23, 42, 0.75); border: 1.5px solid rgba(245, 158, 11, 0.4); border-radius: 12px; padding: 0.9rem 1rem; margin-bottom: 0.5rem; display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: 0.82rem; color: #94A3B8; font-weight: 600;">Statutory Registration Fee:</span>
          <span style="font-size: 1.15rem; font-weight: 900; color: #FCD34D;">GHS 10.00</span>
        </div>
      </div>

      <form id="fee-confirm-form" method="POST" action="{% url 'vault:login' %}">
        {% csrf_token %}
        <input type="hidden" name="action" value="confirm_registration_fee">
        <input type="hidden" name="reference" id="id_fee_payment_reference" value="">
        <input type="hidden" name="device_fingerprint" class="device-fp-input" value="">
        <input type="hidden" name="next" value="{{ next|default:'/dashboard/' }}">

        <button type="button" id="btn-pay-registration-fee" class="btn-auth-submit" style="background: linear-gradient(135deg, #D97706 0%, #F59E0B 100%); box-shadow: 0 4px 14px rgba(245, 158, 11, 0.35);">
          Pay GHS 10.00 via Paystack ➔
        </button>
      </form>

      <div style="text-align: center; margin-top: 1rem;">
        <a href="{% url 'vault:login' %}" style="font-size: 0.8rem; color: #64748B; font-weight: 700; text-decoration: none;">
          ← Cancel & Sign In as different citizen
        </a>
      </div>

    {% elif challenge_required %}
      {% if probation_warning %}
        <div class="auth-error-banner" style="background: #FEF3C7; border: 1.5px solid #F59E0B; color: #92400E;">
          <span>⚠️</span>
          <span><strong>Security Probation Active:</strong> Your 24-hour lock recently ended. Answer carefully—any single incorrect entry will trigger a permanent lock.</span>
        </div>
      {% endif %}
      <!-- Stage 3: Single Random Security Question Challenge -->
      <div class="challenge-card-box">
        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px;">
          <span style="font-size: 1.1rem;">🛡️</span>
          <span style="font-size: 0.72rem; font-weight: 800; color: #38BDF8; text-transform: uppercase; letter-spacing: 0.5px;">Security Verification Gate</span>
        </div>
        <p style="margin: 0 0 0.75rem; font-size: 0.8rem; color: #94A3B8;">
          Citizen identity checkpoint: Answer this statutory question configured on your vault to complete authentication.
        </p>
        <div style="background: rgba(15, 23, 42, 0.7); border: 1.5px solid rgba(6, 182, 212, 0.5); border-radius: 10px; padding: 0.85rem 1rem; font-weight: 800; font-size: 0.95rem; color: #FFFFFF; letter-spacing: -0.2px;">
          {{ challenge_question|default:"Security Question Challenge" }}
        </div>
      </div>

      <form method="POST" action="{% url 'vault:login' %}">
        {% csrf_token %}
        <input type="hidden" name="action" value="verify_security_challenge">
        <input type="hidden" name="device_fingerprint" class="device-fp-input" value="">
        <input type="hidden" name="next" value="{{ next|default:'/dashboard/' }}">

        <div class="form-group">
          <label class="form-label" for="id_security_answer">Your Security Answer <span style="color: #DC2626;">*</span></label>
          <input 
            type="text" 
            name="security_answer" 
            id="id_security_answer" 
            class="auth-input" 
            placeholder="Type your answer..." 
            required 
            autofocus 
            autocomplete="off"
          >
        </div>

        <button type="submit" class="btn-auth-submit">Confirm Answer & Open Vault ⚡</button>
      </form>

      <div style="text-align: center; margin-top: 1rem;">
        <a href="{% url 'vault:login' %}" style="font-size: 0.8rem; color: #64748B; font-weight: 700; text-decoration: none;">
          ← Cancel & Sign In as different citizen
        </a>
      </div>

    {% else %}
      {% if probation_warning %}
        <div class="auth-error-banner" style="background: #FEF3C7; border: 1.5px solid #F59E0B; color: #92400E;">
          <span>⚠️</span>
          <span><strong>Security Probation Active:</strong> Your 24-hour lock has ended. Enter your details carefully—even 1 wrong attempt will permanently lock access pending Developer release.</span>
        </div>
      {% endif %}
      <!-- Stage 1: Standard Username & Password Entry -->
      <form method="POST" action="{% url 'vault:login' %}">
        {% csrf_token %}
        <input type="hidden" name="action" value="credentials">
        <input type="hidden" name="device_fingerprint" class="device-fp-input" value="">
        <input type="hidden" name="next" value="{{ next|default:'/dashboard/' }}">

        <div class="form-group">
          <label class="form-label" for="id_username">Username / Ghana Card</label>
          <input 
            type="text" 
            name="username" 
            id="id_username" 
            class="auth-input" 
            placeholder="Enter username" 
            required 
            autofocus
          >
        </div>

        <div class="form-group">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem;">
            <label class="form-label" for="id_password" style="margin-bottom: 0;">Password</label>
            <a href="{% url 'vault:forgot_password' %}" style="font-size: 0.74rem; color: #64748B; font-weight: 700; text-decoration: none;" onmouseover="this.style.color='#0284C7';" onmouseout="this.style.color='#64748B';">
              Forgot Password?
            </a>
          </div>
          <div class="password-field-wrapper">
            <input 
              type="password" 
              name="password" 
              id="id_password" 
              class="auth-input" 
              placeholder="••••••••" 
              required
            >
            <button type="button" class="btn-password-toggle" data-target="id_password" aria-label="Toggle password visibility">
              <svg class="eye-open" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8z"></path>
                <circle cx="12" cy="12" r="3"></circle>
              </svg>
              <svg class="eye-closed" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display: none;">
                <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path>
                <line x1="1" y1="1" x2="23" y2="23"></line>
              </svg>
            </button>
          </div>
        </div>

        <button type="submit" class="btn-auth-submit">Unlock My Vault ⚡</button>
      </form>

      <div class="auth-footer-help">
        <span>Don't have a vault yet? </span>
        <a href="{% url 'vault:signup' %}">Create Account</a>
      </div>
    {% endif %}'''

    pattern = re.compile(
        r"    \{% if fee_required %\}.*?    \{% endif %\}",
        re.DOTALL,
    )
    content, c_form = pattern.subn(lambda _: new_forms_section, content, count=1)
    if c_form == 0:
        raise RuntimeError("Could not locate fee_required block in templates/registration/login.html")

    fp_and_timer_js = '''
    // 1. Hardware/Browser Device Fingerprint (Survives Cache Clears & Incognito)
    (function () {
      function buildDeviceFingerprint() {
        let gpu = '';
        try {
          const canvas = document.createElement('canvas');
          const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
          if (gl) {
            const dbg = gl.getExtension('WEBGL_debug_renderer_info');
            if (dbg) gpu = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '';
          }
        } catch (e) {}
        const parts = [
          navigator.platform || '',
          navigator.hardwareConcurrency || '',
          navigator.deviceMemory || '',
          screen.width + 'x' + screen.height + 'x' + screen.colorDepth,
          Intl.DateTimeFormat().resolvedOptions().timeZone || '',
          navigator.language || '',
          gpu
        ];
        return parts.join('|');
      }

      const fp = buildDeviceFingerprint();
      document.querySelectorAll('.device-fp-input').forEach(el => { el.value = fp; });

      const hadCookie = document.cookie.split(';').some(c => c.trim().startsWith('ibox_dfp='));
      document.cookie = 'ibox_dfp=' + encodeURIComponent(fp) + '; path=/; max-age=31536000; SameSite=Lax';
      // If user just cleared cookies/cache, re-verify device lockout state on server once
      if (!hadCookie && !sessionStorage.getItem('ibox_dfp_synced')) {
        sessionStorage.setItem('ibox_dfp_synced', '1');
        window.location.reload();
      }
    })();

    // 2. Live 24-Hour Security Lockout Countdown Timer
    const timerEl = document.getElementById('lockout-countdown-timer');
    if (timerEl) {
      let remainingSec = parseInt(timerEl.getAttribute('data-seconds') || '0', 10);
      function renderTimer() {
        if (remainingSec <= 0) {
          timerEl.textContent = '00:00:00';
          window.location.reload();
          return;
        }
        const hrs = String(Math.floor(remainingSec / 3600)).padStart(2, '0');
        const mins = String(Math.floor((remainingSec % 3600) / 60)).padStart(2, '0');
        const secs = String(remainingSec % 60).padStart(2, '0');
        timerEl.textContent = `${hrs}:${mins}:${secs}`;
        remainingSec--;
      }
      renderTimer();
      setInterval(renderTimer, 1000);
    }
  });
</script>
{% endblock %}'''

    content, c_js = re.subn(
        r"  \}\);\s*</script>\s*\{%\s*endblock\s*%\}\s*$",
        lambda _: fp_and_timer_js,
        content,
        count=1,
    )
    if c_js == 0:
        raise RuntimeError("Could not locate closing script block in templates/registration/login.html")

    write_utf8(path, content)
    print("✅ Patched templates/registration/login.html")


def patch_home_html():
    path = os.path.join("templates", "home.html")
    content = read_norm(path)
    if "{% if name_error %}active{% endif %}" in content:
        print("✅ templates/home.html already displays name_error/VPN feedback.")
        return

    old_block = '''          <!-- Immediate Empty/Invalid Search Error Message -->
          <div id="search-empty-feedback" class="search-empty-alert" role="alert" aria-live="polite">
            <span style="font-size: 1rem;">⚠️</span>
            <span id="search-feedback-text">Please provide both the registered First Name and Last Name of your relative.</span>
          </div>'''

    new_block = '''          <!-- Immediate Empty/Invalid/VPN Search Error Message -->
          <div id="search-empty-feedback" class="search-empty-alert {% if name_error %}active{% endif %}" role="alert" aria-live="polite">
            <span style="font-size: 1rem;">⚠️</span>
            <span id="search-feedback-text">{{ name_error|default:"Please provide both the registered First Name and Last Name of your relative." }}</span>
          </div>'''

    if old_block not in content:
        raise RuntimeError("Could not locate search-empty-feedback in templates/home.html")
    content = content.replace(old_block, new_block, 1)
    write_utf8(path, content)
    print("✅ Patched templates/home.html")


def patch_lead_dashboard():
    path = os.path.join("templates", "admin", "lead_dashboard.html")
    content = read_norm(path)
    if "tab-security-lockouts" in content:
        print("✅ templates/admin/lead_dashboard.html already has Login Lockouts & VPN tab.")
        return

    # 1. Add Tile Button
    old_tile = '''    <button type="button" class="nav-tile-btn" onclick="switchDashboardTab('tab-inquiries', this)">
      <div class="nav-tile-top">
        <span class="nav-tile-icon">✉️</span>
        <span class="nav-tile-badge" style="{% if new_inquiries_count %}background: #FEE2E2; color: #DC2626; border-color: #FCA5A5;{% endif %}">
          {% if new_inquiries_count %}{{ new_inquiries_count }} New{% else %}{{ inquiries|length }}{% endif %}
        </span>
      </div>
      <div class="nav-tile-label">Support Inquiries</div>
    </button>
  </div>'''

    new_tile = '''    <button type="button" class="nav-tile-btn" onclick="switchDashboardTab('tab-inquiries', this)">
      <div class="nav-tile-top">
        <span class="nav-tile-icon">✉️</span>
        <span class="nav-tile-badge" style="{% if new_inquiries_count %}background: #FEE2E2; color: #DC2626; border-color: #FCA5A5;{% endif %}">
          {% if new_inquiries_count %}{{ new_inquiries_count }} New{% else %}{{ inquiries|length }}{% endif %}
        </span>
      </div>
      <div class="nav-tile-label">Support Inquiries</div>
    </button>

    <button type="button" class="nav-tile-btn" onclick="switchDashboardTab('tab-security-lockouts', this)">
      <div class="nav-tile-top">
        <span class="nav-tile-icon">🔒</span>
        <span class="nav-tile-badge" style="{% if locked_users_count or locked_devices_count %}background: #FEE2E2; color: #DC2626; border-color: #FCA5A5;{% endif %}">
          {{ locked_users_count|default:0 }} Locked
        </span>
      </div>
      <div class="nav-tile-label">Login Lockouts &amp; VPN</div>
    </button>
  </div>'''

    if old_tile not in content:
        raise RuntimeError("Could not locate Support Inquiries tile in templates/admin/lead_dashboard.html")
    content = content.replace(old_tile, new_tile, 1)

    # 2. Add Security Lockouts & VPN Tab Pane right before Policyholder Inspect Modal
    security_pane = '''  <!-- PANE 7: DEVELOPER LOGIN LOCKOUTS & VPN SHIELD -->
  <div id="tab-security-lockouts" class="tab-pane">
    <!-- VPN Master Switch -->
    <div class="panel-card" style="margin-bottom: 1.25rem; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; background: #0A192F; color: #ffffff; border: 1.5px solid #06B6D4;">
      <div>
        <div style="font-size: 0.72rem; font-weight: 800; color: #38BDF8; text-transform: uppercase; letter-spacing: 0.6px;">Lead Developer Security Control</div>
        <h3 style="margin: 4px 0 2px; font-size: 1.1rem; font-weight: 900; color: #ffffff;">VPN, Proxy &amp; Tor Blocker (Signup, Login &amp; Discovery)</h3>
        <div style="font-size: 0.8rem; color: #94A3B8;">
          Status: {% if platform_config.security_block_vpn_enabled %}<strong style="color: #34D399;">● ACTIVE — Blocking VPNs &amp; Proxies</strong>{% else %}<strong style="color: #F87171;">● DISABLED</strong>{% endif %}
        </div>
      </div>
      <form method="POST" action="{% url 'vault:toggle_vpn_blocker' %}" style="margin: 0;">
        {% csrf_token %}
        <button type="submit" class="btn-action-sm" style="padding: 0.65rem 1.2rem; font-size: 0.82rem; font-weight: 800; background: {% if platform_config.security_block_vpn_enabled %}#DC2626{% else %}#059669{% endif %}; color: #ffffff; border: none;">
          {% if platform_config.security_block_vpn_enabled %}Disable VPN Blocker{% else %}Enable VPN Blocker{% endif %}
        </button>
      </form>
    </div>

    <!-- Locked Policyholder Accounts -->
    <div class="panel-card" style="margin-bottom: 1.25rem;">
      <div class="panel-header">
        <div>
          <h2 class="panel-title">Locked Policyholder Accounts (Developer-Only Release)</h2>
          <div style="font-size: 0.8rem; color: #64748B;">Releasing an account resets strikes to 0 (fresh slate) and emails the policyholder automatically.</div>
        </div>
      </div>
      <div class="table-responsive">
        <table class="data-table">
          <thead>
            <tr>
              <th>Policyholder</th>
              <th>Lock State</th>
              <th>Device Match</th>
              <th>Last Failed IP</th>
              <th>Lockout Reason</th>
              <th>Developer Action</th>
            </tr>
          </thead>
          <tbody>
            {% for u in locked_users %}
              <tr>
                <td>
                  <div style="font-weight: 800;">{{ u.get_full_name|default:u.username }}</div>
                  <div style="font-size: 0.74rem; color: #64748B;">@{{ u.username }} • {{ u.email|default:"No Email" }}</div>
                </td>
                <td>
                  {% if u.is_permanently_locked or u.lockout_strikes >= 2 %}
                    <span class="badge-status badge-danger">⛔ Permanent Lock (Strike 2)</span>
                  {% elif u.login_locked_until %}
                    <span class="badge-status badge-warning">🔒 24h Lock (Until {{ u.login_locked_until|date:"M d H:i" }})</span>
                  {% else %}
                    <span class="badge-status badge-warning">⚠️ Probation Active</span>
                  {% endif %}
                </td>
                <td>
                  {% if u.last_known_device_hash and u.last_failed_device_hash == u.last_known_device_hash %}
                    <span class="badge-status badge-success">✓ Known Device (Likely Owner)</span>
                  {% else %}
                    <span class="badge-status badge-danger">⚠️ Unknown Device (Verify Carefully)</span>
                  {% endif %}
                </td>
                <td style="font-family: monospace;">{{ u.last_failed_ip|default:"--" }}</td>
                <td style="max-width: 260px; font-size: 0.76rem; color: #475569;">{{ u.lockout_reason|default:"5 consecutive failed attempts" }}</td>
                <td>
                  <form method="POST" action="{% url 'vault:developer_unlock_account' u.id %}" style="margin: 0;">
                    {% csrf_token %}
                    <button type="submit" class="btn-action-sm" style="background: #059669; border-color: #059669; color: #ffffff; font-weight: 800; padding: 5px 10px;">
                      🔓 Release (Fresh Slate)
                    </button>
                  </form>
                </td>
              </tr>
            {% empty %}
              <tr><td colspan="6" style="text-align: center; color: #94A3B8; padding: 1.75rem;">No locked policyholder accounts.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>

    <!-- Locked Devices / Random Gibberish Attempts -->
    <div class="panel-card" style="margin-bottom: 1.25rem;">
      <div class="panel-header">
        <div>
          <h2 class="panel-title">Locked Devices &amp; IPs (Including Random / Non-Existent Login Attempts)</h2>
          <div style="font-size: 0.8rem; color: #64748B;">Gibberish usernames lock only the attacker's device/IP without affecting real policyholders.</div>
        </div>
      </div>
      <div class="table-responsive">
        <table class="data-table">
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Device Hash</th>
              <th>Last Identifier Typed</th>
              <th>State</th>
              <th>Updated</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {% for dev in locked_devices %}
              <tr>
                <td style="font-family: monospace; font-weight: 700;">{{ dev.ip_address|default:"--" }}</td>
                <td style="font-family: monospace; color: #0284C7;">{{ dev.device_hash|slice:":12" }}…</td>
                <td style="font-family: monospace;">{{ dev.last_target_identifier|default:"--" }}</td>
                <td>
                  {% if dev.is_permanently_locked %}
                    <span class="badge-status badge-danger">⛔ Permanent</span>
                  {% elif dev.locked_until %}
                    <span class="badge-status badge-warning">🔒 24h Lock ({{ dev.failed_attempts }} fails)</span>
                  {% else %}
                    <span class="badge-status badge-warning">⚠️ Probation</span>
                  {% endif %}
                </td>
                <td style="font-family: monospace; font-size: 0.75rem; color: #64748B;">{{ dev.updated_at|date:"Y-m-d H:i" }}</td>
                <td>
                  <form method="POST" action="{% url 'vault:developer_unlock_device' dev.id %}" style="margin: 0;">
                    {% csrf_token %}
                    <button type="submit" class="btn-action-sm" style="background: #0284C7; border-color: #0284C7; color: #ffffff; font-weight: 800;">
                      🔓 Unblock Device
                    </button>
                  </form>
                </td>
              </tr>
            {% empty %}
              <tr><td colspan="6" style="text-align: center; color: #94A3B8; padding: 1.75rem;">No locked devices or IPs.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>

    <!-- Forensic Login Failure Feed -->
    <div class="panel-card">
      <div class="panel-header">
        <div>
          <h2 class="panel-title">Forensic Failed Login Feed</h2>
          <div style="font-size: 0.8rem; color: #64748B;">Compare known devices against strangers before releasing any locked account.</div>
        </div>
      </div>
      <div class="table-responsive">
        <table class="data-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Target / Typed</th>
              <th>Stage</th>
              <th>Device Trust</th>
              <th>Result</th>
              <th>IP Address</th>
            </tr>
          </thead>
          <tbody>
            {% for lg in recent_login_logs %}
              <tr>
                <td style="font-family: monospace; font-size: 0.75rem; color: #64748B;">{{ lg.created_at|date:"Y-m-d H:i" }}</td>
                <td>
                  {% if lg.user %}<strong>@{{ lg.user.username }}</strong>{% else %}<span style="color: #64748B;">(Fake) {{ lg.identifier_entered }}</span>{% endif %}
                </td>
                <td>{{ lg.failure_stage }}</td>
                <td>
                  {% if not lg.user %}
                    <span class="badge-status badge-warning">Gibberish / Non-Existent</span>
                  {% elif lg.is_known_device %}
                    <span class="badge-status badge-success">✓ Known Device</span>
                  {% else %}
                    <span class="badge-status badge-danger">⚠️ Stranger Device</span>
                  {% endif %}
                </td>
                <td><span class="badge-status {% if 'LOCKED' in lg.resulting_action %}badge-danger{% else %}badge-warning{% endif %}">{{ lg.resulting_action }}</span></td>
                <td style="font-family: monospace;">{{ lg.ip_address|default:"--" }}</td>
              </tr>
            {% empty %}
              <tr><td colspan="6" style="text-align: center; color: #94A3B8; padding: 1.75rem;">No failed login events logged yet.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
  </div>

</div>

<!-- Policyholder Dossier Inspection Modal (Centered, Scroll-Locked) -->'''

    anchor = "</div>\n\n<!-- Policyholder Dossier Inspection Modal (Centered, Scroll-Locked) -->"
    if anchor not in content:
        raise RuntimeError("Could not locate closing admin-layout anchor in templates/admin/lead_dashboard.html")
    content = content.replace(anchor, security_pane, 1)
    write_utf8(path, content)
    print("✅ Patched templates/admin/lead_dashboard.html")


def migrate_check_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🚀 Running makemigrations, migrate & check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "makemigrations", "vault"], check=True)
    subprocess.run([py_exe, "manage.py", "migrate"], check=True)
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing 2-Strike Lockout & VPN Shield...")
    subprocess.run(["git", "add", "."], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Add 2-strike persistent PostgreSQL lockout, zero-grace probation, email alerts, Developer-only unlock, and VPN blocker"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Coolify is deploying your security fortress update now.")


if __name__ == "__main__":
    create_security_engine()
    patch_models()
    patch_urls()
    patch_views()
    patch_login_html()
    patch_home_html()
    patch_lead_dashboard()
    migrate_check_and_push()