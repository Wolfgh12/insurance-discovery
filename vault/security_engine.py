import hashlib
import ipaddress
import logging
import os
import re
import secrets
import time
from datetime import timedelta
from urllib.parse import unquote

import requests
from django.conf import settings
from django.core import signing
from django.core.mail import send_mail
from django.db.models import Q
from django.utils import timezone

from .models import (
    ClaimSecurityAuditLog,
    ContactInquiry,
    CustomUser,
    DeviceLockout,
    IPReputationCache,
    LoginSecurityLog,
    PlatformConfiguration,
)

logger = logging.getLogger(__name__)

# Escalating Device-Specific Lockout Ladder (Never disclosed publicly in UI copy)
COOLDOWN_LADDER_HOURS = {
    2: 1,
    3: 2,
    4: 4,
    5: 8,
    6: 24,
}

# OWASP Signed HttpOnly Trusted Device Cookie & Stranger-Only Shield Constants
TRUSTED_DEVICE_COOKIE_NAME = "ibox_td"
TRUSTED_DEVICE_SALT = "ibox-trusted-devices-v1"
TRUSTED_DEVICE_MAX_AGE = 90 * 86400  # 90 days
STRANGER_SHIELD_THRESHOLD = 5        # Unrecognized stranger failures before Stranger-Only Shield activates
STRANGER_SHIELD_BASE_HOURS = 6
STRANGER_SHIELD_EXTENDED_HOURS = 24

# Public Form Anti-Bot Shield Constants (Signup & Contact)
FORM_TIMER_SALT = "ibox-form-render-timer-v1"
KNOWN_BOTNET_DOMAINS = {
    "formtests.info",
    "formtest.info",
    "testform.info",
}
DISPOSABLE_EMAIL_DOMAINS = KNOWN_BOTNET_DOMAINS | {
    "mailinator.com",
    "guerrillamail.com",
    "guerrillamailblock.com",
    "sharklasers.com",
    "grr.la",
    "pokemail.net",
    "10minutemail.com",
    "10minutemail.net",
    "tempmail.com",
    "temp-mail.org",
    "temp-mail.io",
    "tempmailo.com",
    "mailtemp.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
    "trashmail.com",
    "trashmail.de",
    "throwawaymail.com",
    "dispostable.com",
    "getnada.com",
    "maildrop.cc",
    "fakeinbox.com",
    "mailnesia.com",
    "mintemail.com",
    "mohmal.com",
    "emailondeck.com",
    "burnermail.io",
    "spamgourmet.com",
    "spam4.me",
    "mytrashmail.com",
    "getairmail.com",
    "tempr.email",
    "discard.email",
    "mailcatch.com",
    "crazymailing.com",
    "dropmail.me",
    "inboxkitten.com",
    "tempinbox.com",
    "moakt.com",
    "harakirimail.com",
}


def get_master_key_holder_username():
    """Returns the single ultimate authority username allowed to release locks or toggle security shields."""
    return (
        getattr(settings, "MASTER_KEY_HOLDER_USERNAME", None)
        or os.environ.get("MASTER_KEY_HOLDER_USERNAME", "")
        or "Wolf"
    ).strip()


def is_master_key_holder(user):
    """Strictly True ONLY for the authenticated Master Key Holder superuser."""
    if not user or not getattr(user, "is_authenticated", False) or not getattr(user, "is_superuser", False):
        return False
    return (user.username or "").strip().lower() == get_master_key_holder_username().lower()


def generate_incident_id():
    """Generates a cryptographically unique Incident ID verified across all security tables."""
    year = timezone.now().strftime("%Y")
    for _ in range(25):
        token = secrets.token_hex(4).upper()
        candidate = f"IBOX-SEC-{year}-{token}"
        exists = (
            DeviceLockout.objects.filter(incident_id=candidate).exists()
            or LoginSecurityLog.objects.filter(incident_id=candidate).exists()
            or ContactInquiry.objects.filter(incident_id=candidate).exists()
        )
        if not exists:
            return candidate
    return f"IBOX-SEC-{year}-{secrets.token_hex(6).upper()}"


def _load_trusted_device_entries(request):
    """Reads and cryptographically verifies the signed HttpOnly Trusted Device cookie."""
    if not request:
        return []
    raw_cookie = request.COOKIES.get(TRUSTED_DEVICE_COOKIE_NAME)
    if not raw_cookie:
        return []
    try:
        entries = signing.loads(
            raw_cookie,
            salt=TRUSTED_DEVICE_SALT,
            max_age=TRUSTED_DEVICE_MAX_AGE,
        )
        if isinstance(entries, list):
            return [
                [int(item[0]), int(item[1])]
                for item in entries
                if isinstance(item, (list, tuple)) and len(item) == 2
            ]
    except Exception:
        return []
    return []


def is_trusted_device_for_user(request, user):
    """
    Returns True strictly when the incoming request carries a valid HMAC-signed HttpOnly
    Trusted Device cookie matching both user.pk and user.trusted_device_version.
    """
    if not request or not user or not getattr(user, "pk", None):
        return False
    expected_version = int(getattr(user, "trusted_device_version", 1) or 1)
    entries = _load_trusted_device_entries(request)
    return [int(user.pk), expected_version] in entries


def attach_trusted_device_cookie(request, response, user):
    """
    Stamps an HMAC-signed, HttpOnly, SameSite=Lax Trusted Device cookie on the HTTP response
    after full authentication. Supports up to 5 accounts per shared family device and can be
    instantly revoked by incrementing user.trusted_device_version.
    """
    if not response or not user or not getattr(user, "pk", None):
        return response
    version = int(getattr(user, "trusted_device_version", 1) or 1)
    entries = [
        item for item in _load_trusted_device_entries(request)
        if item[0] != int(user.pk)
    ]
    entries.append([int(user.pk), version])
    entries = entries[-5:]

    signed_payload = signing.dumps(entries, salt=TRUSTED_DEVICE_SALT)
    response.set_cookie(
        TRUSTED_DEVICE_COOKIE_NAME,
        signed_payload,
        max_age=TRUSTED_DEVICE_MAX_AGE,
        httponly=True,
        secure=not settings.DEBUG,
        samesite="Lax",
        path="/",
    )
    return response


def developer_revoke_trusted_devices(target_user):
    """
    Master Key Holder action: increments trusted_device_version so every previously issued
    Trusted Device cookie for this user (e.g. on a lost or stolen phone) becomes invalid immediately.
    """
    target_user.trusted_device_version = int(getattr(target_user, "trusted_device_version", 1) or 1) + 1
    target_user.save(update_fields=["trusted_device_version"])
    return target_user.trusted_device_version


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
    """Produces a consistent SHA-256 browser/device hash across GET and POST."""
    raw_post = (request.POST.get("device_fingerprint") or "").strip()
    raw_cookie = unquote((request.COOKIES.get("ibox_dfp") or "").strip())
    raw_fp = raw_post or raw_cookie
    if raw_fp:
        return hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()

    ua = (request.META.get("HTTP_USER_AGENT") or "unknown").strip()
    lang = (request.META.get("HTTP_ACCEPT_LANGUAGE") or "").strip()
    return hashlib.sha256(f"ua:{ua}|lang:{lang}".encode("utf-8")).hexdigest()


def get_hardware_fingerprint_hash(request):
    """
    Produces a cross-browser SHA-256 Hardware Silicon hash (normalized GPU + CPU cores
    + screen geometry + OS family + timezone) that stays identical across Edge, Chrome,
    Brave, Opera, and Firefox on the same physical machine.
    """
    raw_post = (request.POST.get("hardware_fingerprint") or "").strip()
    raw_cookie = unquote((request.COOKIES.get("ibox_hfp") or "").strip())
    raw_hfp = raw_post or raw_cookie
    if raw_hfp:
        return hashlib.sha256(raw_hfp.encode("utf-8")).hexdigest()
    return None


def get_client_timezone(request):
    raw_post = (request.POST.get("client_timezone") or "").strip()
    raw_cookie = unquote((request.COOKIES.get("ibox_tz") or "").strip())
    return (raw_post or raw_cookie)[:80]


def is_honeypot_triggered(request):
    """Returns True if an automated bot filled the invisible trap field."""
    return bool((request.POST.get("company_website_url") or "").strip())


def _extract_email_domain(email):
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        return ""
    return cleaned.rsplit("@", 1)[-1].strip()


def is_known_botnet_email(email):
    """Returns True if the email belongs to a confirmed form-spam botnet domain (e.g. formtests.info)."""
    domain = _extract_email_domain(email)
    if not domain:
        return False
    return any(domain == bad or domain.endswith(f".{bad}") for bad in KNOWN_BOTNET_DOMAINS)


def is_disposable_or_bot_email(email):
    """Returns (is_blocked: bool, domain: str) for burner, temporary, or botnet email domains."""
    domain = _extract_email_domain(email)
    if not domain:
        return False, ""
    blocked = any(domain == bad or domain.endswith(f".{bad}") for bad in DISPOSABLE_EMAIL_DOMAINS)
    return blocked, domain


def generate_form_render_token(form_name):
    """Issues an HMAC-signed timestamp proving when a human browser loaded a public form."""
    payload = {"f": str(form_name), "t": round(time.time(), 2)}
    return signing.dumps(payload, salt=FORM_TIMER_SALT)


def validate_form_render_token(request, form_name, min_human_seconds=1.5, bot_ban_seconds=0.8, max_seconds=21600):
    """
    Validates the signed render timestamp on public POST forms.
    Returns (ok: bool, status: str) where status is:
      - 'ok': human-paced valid form submission
      - 'bot_trap': missing/tampered token or sub-second (<0.8s) automated burst -> permanent device ban
      - 'too_fast': quick retry (0.8s..1.5s) -> polite validation prompt (zero false bans)
      - 'expired': form tab sat open >6 hours -> polite refresh prompt
    """
    raw_token = (request.POST.get("form_render_token") or "").strip()
    if not raw_token:
        return False, "bot_trap"
    try:
        data = signing.loads(raw_token, salt=FORM_TIMER_SALT, max_age=max_seconds)
    except signing.SignatureExpired:
        return False, "expired"
    except Exception:
        return False, "bot_trap"

    if not isinstance(data, dict) or data.get("f") != str(form_name):
        return False, "bot_trap"

    try:
        rendered_at = float(data.get("t", 0))
    except (TypeError, ValueError):
        return False, "bot_trap"

    elapsed = time.time() - rendered_at
    if elapsed < bot_ban_seconds:
        return False, "bot_trap"
    if elapsed < min_human_seconds:
        return False, "too_fast"
    return True, "ok"


def _is_private_or_local_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved
    except ValueError:
        return True


def resolve_ip_intelligence(request, ip_address):
    """
    Silently attributes an IP address to Country, Region, City, ISP/Telecom, ASN,
    Coordinates, and IP Timezone using Cloudflare headers + 24h PostgreSQL cache + ipwho.is.
    Never triggers any browser GPS permission prompt.
    """
    if not ip_address or _is_private_or_local_ip(ip_address):
        return {
            "country": "Local Development",
            "country_code": "DEV",
            "region": "Loopback",
            "city": "Localhost",
            "isp": "Local Machine Network",
            "asn": "LOCAL",
            "lat": "",
            "lon": "",
            "ip_timezone": "",
            "location_label": "Localhost (Dev Machine)",
            "coords_label": "",
        }

    cutoff = timezone.now() - timedelta(hours=24)
    cached = IPReputationCache.objects.filter(ip_address=ip_address, checked_at__gte=cutoff).first()
    if cached and (cached.city_name or cached.isp_name or cached.country_name):
        parts = [p for p in [cached.city_name, cached.region_name, cached.country_name] if p]
        coords = f"{cached.latitude},{cached.longitude}" if (cached.latitude and cached.longitude) else ""
        return {
            "country": cached.country_name or "",
            "country_code": cached.country_code or "",
            "region": cached.region_name or "",
            "city": cached.city_name or "",
            "isp": cached.isp_name or "",
            "asn": cached.asn or "",
            "lat": cached.latitude or "",
            "lon": cached.longitude or "",
            "ip_timezone": cached.ip_timezone or "",
            "location_label": ", ".join(parts) or "Unknown Region",
            "coords_label": coords,
        }

    # Start with Cloudflare edge headers if present
    meta = getattr(request, "META", {}) or {}
    country_code = (meta.get("HTTP_CF_IPCOUNTRY") or "").strip()[:10]
    city = (meta.get("HTTP_CF_IPCITY") or "").strip()[:100]
    region = (meta.get("HTTP_CF_REGION") or "").strip()[:100]
    lat = (meta.get("HTTP_CF_IPLATITUDE") or "").strip()[:30]
    lon = (meta.get("HTTP_CF_IPLONGITUDE") or "").strip()[:30]
    country = ""
    isp = ""
    asn = ""
    ip_tz = ""

    # Enrich ISP / ASN / City / Timezone via ipwho.is (fast HTTPS, zero API key required)
    try:
        resp = requests.get(f"https://ipwho.is/{ip_address}", timeout=2.5)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("success", False):
                country = str(data.get("country") or country)[:80]
                country_code = str(data.get("country_code") or country_code)[:10]
                region = str(data.get("region") or region)[:100]
                city = str(data.get("city") or city)[:100]
                if data.get("latitude") is not None:
                    lat = str(data.get("latitude"))[:30]
                if data.get("longitude") is not None:
                    lon = str(data.get("longitude"))[:30]
                conn = data.get("connection") or {}
                isp = str(conn.get("isp") or conn.get("org") or "")[:150]
                asn_val = conn.get("asn")
                asn = f"AS{asn_val}" if asn_val else ""
                tz_obj = data.get("timezone") or {}
                ip_tz = str(tz_obj.get("id") or "")[:80]
    except Exception:
        pass

    try:
        IPReputationCache.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                "country_code": country_code,
                "country_name": country,
                "region_name": region,
                "city_name": city,
                "isp_name": isp,
                "asn": asn,
                "latitude": lat,
                "longitude": lon,
                "ip_timezone": ip_tz,
                "checked_at": timezone.now(),
            },
        )
    except Exception:
        pass

    parts = [p for p in [city, region, country or country_code] if p]
    coords = f"{lat},{lon}" if (lat and lon) else ""
    return {
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "isp": isp,
        "asn": asn,
        "lat": lat,
        "lon": lon,
        "ip_timezone": ip_tz,
        "location_label": ", ".join(parts) or "Traced Network Node",
        "coords_label": coords,
    }


def _detect_timezone_spoof(client_tz, ip_tz, ip_address):
    """Flags suspected location/proxy spoofing when laptop clock zone clashes with network zone."""
    if not client_tz or not ip_tz or _is_private_or_local_ip(ip_address):
        return False
    c_region = client_tz.split("/")[0].strip().lower()
    i_region = ip_tz.split("/")[0].strip().lower()
    if c_region and i_region and c_region != i_region:
        return True
    return False


def _find_possible_known_identity(device_hash, hardware_hash, ip_address, exclude_user=None):
    """
    Cross-matches hardware silicon, device hash, and public IP against registered
    users and prior biometric claimant audits to unmask curious insiders or returning actors.
    """
    q = Q()
    if hardware_hash:
        q |= Q(last_known_hardware_hash=hardware_hash)
    if device_hash:
        q |= Q(last_known_device_hash=device_hash) | Q(last_failed_device_hash=device_hash)
    if ip_address and not _is_private_or_local_ip(ip_address):
        q |= Q(last_known_ip=ip_address)

    if q:
        qs = CustomUser.objects.filter(q)
        if exclude_user:
            qs = qs.exclude(id=exclude_user.id)
        match = qs.first()
        if match:
            name = match.get_full_name() or match.username
            card = match.ghana_card_number or "No Ghana Card"
            return f"{name} (@{match.username} • {card})"[:255]

    if ip_address and not _is_private_or_local_ip(ip_address):
        audit = ClaimSecurityAuditLog.objects.filter(ip_address=ip_address).exclude(claimant_name__isnull=True).exclude(claimant_name="").first()
        if audit:
            return f"Claimant Audit: {audit.claimant_name} ({audit.claimant_ghana_card or 'No Card'})"[:255]

    return ""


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
    cached = IPReputationCache.objects.filter(ip_address=ip_str, checked_at__gte=cutoff, provider_type__isnull=False).exclude(provider_type="").first()
    if cached:
        if cached.is_vpn_or_proxy:
            return True, (
                f"Masked Network Detected ({cached.provider_type or 'VPN/Proxy'}). "
                "InheritanceBox is a regulated production estate vault and blocks VPNs, proxies, and Tor relays. Disable your VPN and reload."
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
        return False, None

    if is_vpn:
        return True, (
            f"Masked Network Detected ({provider_type}). "
            "InheritanceBox is a regulated production estate vault and blocks VPNs, proxies, and Tor relays. Disable your VPN and reload."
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


def _hour_label(hours):
    return "1 Hour" if hours == 1 else f"{hours} Hours"


def _tier_meta(failed_count, is_permanent=False, honeypot=False):
    if honeypot:
        return {
            "badge_label": "Automated Intrusion Trap • Permanent Ban",
            "headline": "Access Permanently Revoked",
            "next_penalty_warning": "",
            "cooldown_hours": 0,
        }
    if is_permanent or failed_count >= 7:
        return {
            "badge_label": "Permanent Security Seal",
            "headline": "Access Permanently Restricted",
            "next_penalty_warning": "",
            "cooldown_hours": 0,
        }
    hours = COOLDOWN_LADDER_HOURS.get(failed_count, 24)
    return {
        "badge_label": f"Active Security Lock • {_hour_label(hours)}",
        "headline": "Access Temporarily Locked",
        "next_penalty_warning": "Further unauthorized attempts or attempts to bypass this lock will escalate this restriction to a permanent ban and preserve your full forensic trace for cybercrime investigation.",
        "cooldown_hours": hours,
    }


def resolve_login_identifier(raw_identifier):
    """
    Resolves a citizen account by:
      1. Exact Username, Email, or Ghana Card ID
      2. Exact First Name + Last Name (only when unambiguous; flags duplicates so
         we never lock or email the wrong policyholder).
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


def send_lockout_email_cooldown(user, hours, failed_count, ip_address, user_agent, stage_label, incident_id="", geo_info=None):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    dur_label = _hour_label(hours)
    loc = (geo_info or {}).get("location_label") or "Traced Network"
    isp = (geo_info or {}).get("isp") or "Unknown Provider"
    subject = f"InheritanceBox Security Alert | ibox Access Restricted ({incident_id or dur_label})"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Our security shield automatically restricted sign-in to your InheritanceBox ibox for {dur_label.lower()} "
        f"following unsuccessful verification activity ({stage_label}).\n\n"
        f"Sealed Forensic Summary:\n"
        f"- Incident ID: {incident_id or 'SEALED'}\n"
        f"- Time: {now_str}\n"
        f"- Traced Location: {loc}\n"
        f"- Network / ISP: {isp}\n"
        f"- IP Address: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"If this was not you, your estate remains fully protected. Contact our Security Desk at "
        f"https://inheritancebox.com/contact/ quoting Incident ID {incident_id or 'N/A'} for review.\n\n"
        f"InheritanceBox National Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


def send_lockout_email_permanent(user, ip_address, user_agent, stage_label, incident_id="", geo_info=None):
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    loc = (geo_info or {}).get("location_label") or "Traced Network"
    isp = (geo_info or {}).get("isp") or "Unknown Provider"
    subject = f"InheritanceBox URGENT Security Alert | Permanent Security Seal ({incident_id or 'ACTIVE'})"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Your InheritanceBox ibox has been placed under a PERMANENT SECURITY SEAL following repeated unauthorized "
        f"access attempts ({stage_label}).\n\n"
        f"Sealed Forensic Summary:\n"
        f"- Incident ID: {incident_id or 'SEALED'}\n"
        f"- Time: {now_str}\n"
        f"- Traced Location: {loc}\n"
        f"- Network / ISP: {isp}\n"
        f"- IP Address: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"This seal can strictly be released by our Master Key Holder after formal identity verification through "
        f"https://inheritancebox.com/contact/ .\n\n"
        f"InheritanceBox National Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


def send_new_device_login_alert(user, ip_address, geo_info, user_agent):
    """Apple-ID style alert whenever a brand-new physical hardware signature unlocks a vault."""
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    loc = (geo_info or {}).get("location_label") or "Traced Network"
    isp = (geo_info or {}).get("isp") or "Unknown Provider"
    subject = "InheritanceBox Security Notice | New Device Signed Into Your ibox"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Your InheritanceBox ibox was just unlocked from a new device or browser profile that has not "
        f"signed into your vault before.\n\n"
        f"Sign-In Details:\n"
        f"- Time: {now_str}\n"
        f"- Location: {loc}\n"
        f"- Network / ISP: {isp}\n"
        f"- IP Address: {ip_address}\n"
        f"- Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"If this was you, no action is needed. If you do not recognize this sign-in, immediately reset your "
        f"password and contact our Security Desk at https://inheritancebox.com/contact/ .\n\n"
        f"InheritanceBox National Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


def send_stranger_attempt_alert_email(user, ip_address, user_agent, stage_label, incident_id="", geo_info=None, shield_hours=0):
    """Alerts an innocent policyholder that an unrecognized device was blocked while their own trusted device stays unlocked."""
    now_str = timezone.now().strftime("%Y-%m-%d %H:%M GMT")
    loc = (geo_info or {}).get("location_label") or "Traced Network"
    isp = (geo_info or {}).get("isp") or "Unknown Provider"
    shield_note = (
        f"Our Stranger-Only Shield has also blocked all unrecognized devices from targeting your account for "
        f"{_hour_label(shield_hours).lower()}. Your own trusted device remains 100% unlocked and unaffected."
        if shield_hours
        else "We immediately blocked that specific device. Your own trusted device remains 100% unlocked and unaffected."
    )
    subject = f"InheritanceBox Security Notice | Unrecognized Device Blocked ({incident_id or 'ACTIVE'})"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"An unrecognized device failed sign-in verification ({stage_label}) on your InheritanceBox ibox.\n\n"
        f"{shield_note}\n\n"
        f"Sealed Forensic Summary:\n"
        f"- Incident ID: {incident_id or 'SEALED'}\n"
        f"- Time: {now_str}\n"
        f"- Traced Location: {loc}\n"
        f"- Network / ISP: {isp}\n"
        f"- IP Address: {ip_address}\n"
        f"- Browser/Device: {(user_agent or 'Unknown')[:140]}\n\n"
        f"No action is required if you recognize this as a mistyped attempt. If this was not you, your estate "
        f"remains fully protected and you can continue signing in normally from your trusted device.\n\n"
        f"InheritanceBox National Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


def send_unlock_restored_email(user):
    subject = "InheritanceBox | Your Vault Security Shield Has Been Cleared"
    body = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Following verification and clearance by our Master Key Holder, the security restriction on your "
        f"InheritanceBox ibox has been cleared and restored to a fresh slate.\n\n"
        f"You may now sign in normally at https://inheritancebox.com/login/ .\n\n"
        f"InheritanceBox National Security & Compliance Desk"
    )
    return _send_security_email(user, subject, body)


def _get_matching_device_records(device_hash=None, hardware_hash=None, ip_address=None):
    """
    Strictly Device-Specific Lookup (Hardware Silicon + Browser Fingerprint ONLY).
    Deliberately excludes ip_address from lockout matching so innocent coworkers,
    family members, and citizens sharing office Wi-Fi or MTN/Telecel CGNAT IPs
    are NEVER locked out by another person's failed attempts.
    """
    q = Q()
    if device_hash:
        q |= Q(device_hash=device_hash)
    if hardware_hash:
        q |= Q(hardware_hash=hardware_hash)
    if not q:
        return []
    return list(DeviceLockout.objects.filter(q).order_by("-is_permanently_locked", "-locked_until", "-failed_attempts", "-updated_at"))


def _backfill_lockout_trace(rec, fallback_ip=None, request=None):
    """
    Self-heals pre-migration or timed-out DeviceLockout rows in place so active lock cards
    never display 'SEALED' or 'Trace Pending' when an Incident ID or geolocation is blank.
    """
    if not rec:
        return
    dirty_fields = []

    if not rec.incident_id:
        rec.incident_id = generate_incident_id()
        dirty_fields.append("incident_id")

    missing_geo = not (rec.geo_city or rec.geo_region or rec.geo_country) or not rec.geo_isp
    if missing_geo:
        target_ip = rec.ip_address or fallback_ip
        geo = resolve_ip_intelligence(request, target_ip)
        if geo.get("country") and not rec.geo_country:
            rec.geo_country = geo["country"][:80]
            dirty_fields.append("geo_country")
        if geo.get("region") and not rec.geo_region:
            rec.geo_region = geo["region"][:100]
            dirty_fields.append("geo_region")
        if geo.get("city") and not rec.geo_city:
            rec.geo_city = geo["city"][:100]
            dirty_fields.append("geo_city")
        if geo.get("isp") and not rec.geo_isp:
            rec.geo_isp = geo["isp"][:150]
            dirty_fields.append("geo_isp")
        if geo.get("asn") and not rec.geo_asn:
            rec.geo_asn = geo["asn"][:80]
            dirty_fields.append("geo_asn")
        if geo.get("lat") and not rec.geo_lat:
            rec.geo_lat = geo["lat"][:30]
            dirty_fields.append("geo_lat")
        if geo.get("lon") and not rec.geo_lon:
            rec.geo_lon = geo["lon"][:30]
            dirty_fields.append("geo_lon")

    if dirty_fields:
        rec.save(update_fields=dirty_fields)


def _resolve_active_trace_fields(rec, user=None, ip_address=None, request=None):
    """Returns guaranteed (incident_id, geo_location, geo_isp) for any active lock screen."""
    if rec:
        _backfill_lockout_trace(rec, fallback_ip=ip_address, request=request)
        inc_id = rec.incident_id or generate_incident_id()
        loc = rec.geo_location_display
        isp = rec.geo_isp or ""
        if loc != "Trace Pending" and isp:
            return inc_id, loc, isp
        geo = resolve_ip_intelligence(request, rec.ip_address or ip_address)
        return (
            inc_id,
            loc if loc != "Trace Pending" else geo["location_label"],
            isp or geo["isp"] or "Traced Network Provider",
        )

    inc_id = ""
    if user:
        last_log = (
            LoginSecurityLog.objects.filter(user=user)
            .exclude(incident_id__isnull=True)
            .exclude(incident_id="")
            .order_by("-created_at")
            .first()
        )
        if last_log:
            inc_id = last_log.incident_id
    if not inc_id:
        inc_id = generate_incident_id()
    target_ip = ip_address or (user.last_failed_ip if user and user.last_failed_ip else None)
    geo = resolve_ip_intelligence(request, target_ip)
    return inc_id, geo["location_label"], geo["isp"] or "Traced Network Provider"


def evaluate_lockout_state(user=None, device_hash=None, ip_address=None, hardware_hash=None, request=None):
    """
    Strictly Device-Specific + Trusted Device + Stranger-Only Shield Evaluator:
      1. Device Ring (Hardware Silicon + Browser Fingerprint ONLY — never IP):
         Blocks only the offending physical device/browser.
      2. Stranger-Only Shield (on Policyholder Account):
         If a coordinated multi-device attack hits a policyholder (5+ stranger failures),
         unrecognized stranger devices are blocked while the innocent owner's signed
         HttpOnly Trusted Device cookie bypasses the shield 100% unlocked.
    """
    now = timezone.now()
    active_fails = 0
    in_probation = False

    records = _get_matching_device_records(
        device_hash=device_hash,
        hardware_hash=hardware_hash,
    )
    primary_rec = records[0] if records else None
    callback_submitted = any(bool(r.callback_phone or r.callback_email) for r in records)

    # Layer 1: Strictly Device-Specific Lockout (Hardware Silicon + Browser Hash ONLY)
    best_timed_rec = None
    best_timed_secs = 0

    for rec in records:
        active_fails = max(active_fails, rec.failed_attempts)
        if rec.is_permanently_locked or rec.lockout_strikes >= 2 or rec.failed_attempts >= 7 or rec.honeypot_triggered:
            inc_id, geo_location, geo_isp = _resolve_active_trace_fields(
                rec, user=user, ip_address=ip_address, request=request
            )
            meta = _tier_meta(7, is_permanent=True, honeypot=rec.honeypot_triggered)
            return {
                "locked": True,
                "lock_scope": "DEVICE",
                "permanent": True,
                "strike": 2,
                "seconds_remaining": 0,
                "in_probation": False,
                "failed_attempts": rec.failed_attempts,
                "email_sent": bool(user and user.email),
                "incident_id": inc_id,
                "geo_location": geo_location,
                "geo_isp": geo_isp,
                "callback_submitted": callback_submitted,
                "reason": (
                    "Automated intrusion activity from this device was intercepted and permanently sealed."
                    if rec.honeypot_triggered
                    else "Access from this specific device has been permanently revoked due to repeated unauthorized sign-in attempts."
                ),
                **meta,
            }
        if rec.locked_until and rec.locked_until > now:
            secs = max(1, int((rec.locked_until - now).total_seconds()))
            if secs > best_timed_secs:
                best_timed_secs = secs
                best_timed_rec = rec
        if rec.lockout_strikes == 1 or rec.failed_attempts >= 6:
            in_probation = True

    if best_timed_rec:
        tier_fails = max(2, min(6, max(active_fails, best_timed_rec.failed_attempts or 2)))
        inc_id, geo_location, geo_isp = _resolve_active_trace_fields(
            best_timed_rec, user=user, ip_address=ip_address, request=request
        )
        meta = _tier_meta(tier_fails, is_permanent=False)
        return {
            "locked": True,
            "lock_scope": "DEVICE",
            "permanent": False,
            "strike": 1 if tier_fails >= 6 else 0,
            "seconds_remaining": best_timed_secs,
            "in_probation": False,
            "failed_attempts": tier_fails,
            "email_sent": bool(user and user.email),
            "incident_id": inc_id,
            "geo_location": geo_location,
            "geo_isp": geo_isp,
            "callback_submitted": callback_submitted,
            "reason": "Access from this specific device has been temporarily locked following repeated unsuccessful sign-in attempts.",
            **meta,
        }

    # Layer 2: Stranger-Only Shield (Blocks coordinated unknown-device attacks; NEVER locks owner's Trusted Device)
    if user and not (user.is_superuser or user.is_staff):
        trusted_owner = is_trusted_device_for_user(request, user)
        if not trusted_owner and user.stranger_shield_until and user.stranger_shield_until > now:
            secs = max(1, int((user.stranger_shield_until - now).total_seconds()))
            inc_id, geo_location, geo_isp = _resolve_active_trace_fields(
                primary_rec, user=user, ip_address=ip_address, request=request
            )
            return {
                "locked": True,
                "lock_scope": "STRANGER_SHIELD",
                "permanent": False,
                "strike": 1,
                "seconds_remaining": secs,
                "in_probation": False,
                "failed_attempts": user.stranger_failed_attempts,
                "email_sent": bool(user.email),
                "incident_id": inc_id,
                "geo_location": geo_location,
                "geo_isp": geo_isp,
                "callback_submitted": callback_submitted,
                "badge_label": "Stranger-Only Shield Active",
                "headline": "Unrecognized Device Blocked",
                "next_penalty_warning": "This vault is protected by Stranger-Only Shield following suspicious activity from unrecognized devices.",
                "cooldown_hours": max(1, int(secs // 3600) or 1),
                "reason": (
                    "Sign-in from unrecognized devices is temporarily restricted to protect this vault from "
                    "coordinated probing. The rightful owner's trusted device remains unaffected."
                ),
            }

    escalation_warning = ""
    if in_probation:
        escalation_warning = (
            "Your previous device security restriction has ended. Verify your credentials carefully — "
            "another unsuccessful attempt from this device will trigger a permanent device seal."
        )
    elif active_fails >= 2:
        escalation_warning = (
            "A prior security restriction on this device has ended. Ensure your credentials are exact "
            "before attempting sign-in."
        )

    return {
        "locked": False,
        "lock_scope": "",
        "permanent": False,
        "strike": 1 if in_probation else 0,
        "seconds_remaining": 0,
        "in_probation": in_probation,
        "failed_attempts": active_fails,
        "escalation_warning": escalation_warning,
        "reason": "",
    }


def record_failed_attempt(
    request,
    user,
    identifier_entered,
    failure_stage,
    device_hash,
    ip_address,
    hardware_hash=None,
    portal_source="CITIZEN",
    client_timezone="",
    honeypot_triggered=False,
):
    """
    Records a failed login attempt strictly on the offending device (Hardware Silicon + Browser Hash)
    with silent IP/Geolocation/ISP forensics and Stranger-Only Shield escalation against coordinated
    unknown-device attacks. NEVER locks an innocent policyholder's account or Trusted Device.
    """
    now = timezone.now()
    user_agent = (request.META.get("HTTP_USER_AGENT") or "Unknown")[:500]
    stage_label = "Security Question" if failure_stage == "SECURITY_QUESTION" else "Password / Credentials"
    if not hardware_hash:
        hardware_hash = get_hardware_fingerprint_hash(request)
    if not client_timezone:
        client_timezone = get_client_timezone(request)

    geo = resolve_ip_intelligence(request, ip_address)
    spoof_flag = _detect_timezone_spoof(client_timezone, geo.get("ip_timezone", ""), ip_address)
    known_id = _find_possible_known_identity(device_hash, hardware_hash, ip_address, exclude_user=user)
    incident_id = generate_incident_id()

    is_trusted_cookie = is_trusted_device_for_user(request, user)
    is_known_device = bool(
        is_trusted_cookie
        or (
            user and (
                (user.last_known_device_hash and user.last_known_device_hash == device_hash)
                or (hardware_hash and user.last_known_hardware_hash and user.last_known_hardware_hash == hardware_hash)
            )
        )
    )

    # Pull sibling records strictly by Hardware Silicon + Browser Hash (NEVER merging across shared Wi-Fi/CGNAT IPs)
    existing_records = _get_matching_device_records(
        device_hash=device_hash,
        hardware_hash=hardware_hash,
    )
    highest_ring_fails = max([r.failed_attempts for r in existing_records], default=0)
    any_ring_perm = any(r.is_permanently_locked or r.honeypot_triggered for r in existing_records)
    any_ring_post_24h = any(r.lockout_strikes == 1 and r.locked_until and r.locked_until <= now for r in existing_records)

    dev, _ = DeviceLockout.objects.get_or_create(
        device_hash=device_hash,
        defaults={"ip_address": ip_address, "user_agent": user_agent},
    )
    dev.hardware_hash = hardware_hash or dev.hardware_hash
    dev.ip_address = ip_address
    dev.incident_id = incident_id
    dev.user_agent = user_agent
    dev.last_target_identifier = (identifier_entered or "")[:150]
    dev.last_failed_attempt_at = now
    dev.geo_country = geo["country"][:80]
    dev.geo_region = geo["region"][:100]
    dev.geo_city = geo["city"][:100]
    dev.geo_isp = geo["isp"][:150]
    dev.geo_asn = geo["asn"][:80]
    dev.geo_lat = geo["lat"][:30]
    dev.geo_lon = geo["lon"][:30]
    dev.client_timezone = client_timezone[:80]
    dev.timezone_spoof_suspected = spoof_flag or dev.timezone_spoof_suspected
    if known_id:
        dev.possible_known_identity = known_id

    resulting_action = "ATTEMPT_FAILED"
    lock_response = None
    new_ring_fails = highest_ring_fails + 1

    if honeypot_triggered or any_ring_perm or any_ring_post_24h or new_ring_fails >= 7:
        dev.failed_attempts = max(new_ring_fails, 7)
        dev.lockout_strikes = 2
        dev.is_permanently_locked = True
        dev.locked_until = None
        if honeypot_triggered:
            dev.honeypot_triggered = True
        resulting_action = "LOCKED_HONEYPOT_PERMANENT" if honeypot_triggered else "LOCKED_DEVICE_PERMANENT"
        meta = _tier_meta(7, is_permanent=True, honeypot=honeypot_triggered)
        lock_response = {
            "locked": True,
            "lock_scope": "DEVICE",
            "permanent": True,
            "strike": 2,
            "seconds_remaining": 0,
            "failed_attempts": dev.failed_attempts,
            "email_sent": False,
            "incident_id": incident_id,
            "geo_location": geo["location_label"],
            "geo_isp": geo["isp"],
            "callback_submitted": bool(dev.callback_phone or dev.callback_email),
            "reason": (
                "Automated intrusion activity from this device was intercepted and permanently sealed."
                if honeypot_triggered
                else "Access from this specific device has been permanently revoked due to repeated unauthorized attempts."
            ),
            **meta,
        }
    elif new_ring_fails in COOLDOWN_LADDER_HOURS:
        hours = COOLDOWN_LADDER_HOURS[new_ring_fails]
        dev.failed_attempts = new_ring_fails
        dev.locked_until = now + timedelta(hours=hours)
        if hours == 24:
            dev.lockout_strikes = 1
        resulting_action = f"LOCKED_DEVICE_{hours}H"
        meta = _tier_meta(new_ring_fails, is_permanent=False)
        lock_response = {
            "locked": True,
            "lock_scope": "DEVICE",
            "permanent": False,
            "strike": 1 if hours == 24 else 0,
            "seconds_remaining": hours * 3600,
            "failed_attempts": new_ring_fails,
            "email_sent": False,
            "incident_id": incident_id,
            "geo_location": geo["location_label"],
            "geo_isp": geo["isp"],
            "callback_submitted": bool(dev.callback_phone or dev.callback_email),
            "reason": "Access from this specific device has been temporarily locked following repeated unsuccessful sign-in attempts.",
            **meta,
        }
    else:
        dev.failed_attempts = new_ring_fails
    dev.save()

    # Sync escalated count & lock ONLY across sibling browsers sharing this exact physical Hardware Silicon
    sibling_ids = [r.id for r in existing_records if r.id != dev.id]
    if sibling_ids:
        DeviceLockout.objects.filter(id__in=sibling_ids).update(
            failed_attempts=dev.failed_attempts,
            lockout_strikes=dev.lockout_strikes,
            locked_until=dev.locked_until,
            is_permanently_locked=dev.is_permanently_locked,
            honeypot_triggered=dev.honeypot_triggered,
            incident_id=incident_id,
            last_failed_attempt_at=now,
        )

    # Layer 2: Policyholder Forensic Telemetry + Stranger-Only Shield (NEVER locks the innocent owner's account)
    if user and not (user.is_superuser or user.is_staff):
        prev_failed_at = user.last_failed_attempt_at
        user.last_failed_device_hash = device_hash
        user.last_failed_ip = ip_address
        user.last_failed_attempt_at = now
        update_fields = ["last_failed_device_hash", "last_failed_ip", "last_failed_attempt_at"]

        shield_hours_triggered = 0
        if not is_trusted_cookie:
            # Auto-decay stale stranger counters after 24 hours of calm
            if (
                prev_failed_at
                and (now - prev_failed_at) > timedelta(hours=24)
                and not (user.stranger_shield_until and user.stranger_shield_until > now)
            ):
                user.stranger_failed_attempts = 1
            else:
                user.stranger_failed_attempts = int(user.stranger_failed_attempts or 0) + 1
            update_fields.append("stranger_failed_attempts")

            if user.stranger_failed_attempts >= STRANGER_SHIELD_THRESHOLD:
                shield_hours_triggered = (
                    STRANGER_SHIELD_EXTENDED_HOURS
                    if user.stranger_failed_attempts >= (STRANGER_SHIELD_THRESHOLD + 3)
                    else STRANGER_SHIELD_BASE_HOURS
                )
                user.stranger_shield_until = now + timedelta(hours=shield_hours_triggered)
                update_fields.append("stranger_shield_until")
                if resulting_action == "ATTEMPT_FAILED":
                    resulting_action = f"STRANGER_SHIELD_{shield_hours_triggered}H"

                if not lock_response:
                    lock_response = {
                        "locked": True,
                        "lock_scope": "STRANGER_SHIELD",
                        "permanent": False,
                        "strike": 1,
                        "seconds_remaining": shield_hours_triggered * 3600,
                        "failed_attempts": user.stranger_failed_attempts,
                        "email_sent": False,
                        "incident_id": incident_id,
                        "geo_location": geo["location_label"],
                        "geo_isp": geo["isp"],
                        "callback_submitted": bool(dev.callback_phone or dev.callback_email),
                        "badge_label": "Stranger-Only Shield Active",
                        "headline": "Unrecognized Device Blocked",
                        "next_penalty_warning": "This vault is protected by Stranger-Only Shield following suspicious activity from unrecognized devices.",
                        "cooldown_hours": shield_hours_triggered,
                        "reason": (
                            "Sign-in from unrecognized devices is temporarily restricted to protect this vault from "
                            "coordinated probing. The rightful owner's trusted device remains unaffected."
                        ),
                    }

        user.save(update_fields=update_fields)

        if (lock_response and lock_response.get("locked")) or shield_hours_triggered:
            email_ok = send_stranger_attempt_alert_email(
                user=user,
                ip_address=ip_address,
                user_agent=user_agent,
                stage_label=stage_label,
                incident_id=incident_id,
                geo_info=geo,
                shield_hours=shield_hours_triggered,
            )
            if lock_response:
                lock_response["email_sent"] = email_ok

    # Forensic Immutable Audit Log
    LoginSecurityLog.objects.create(
        user=user,
        incident_id=incident_id,
        portal_source=(portal_source or "CITIZEN")[:30],
        identifier_entered=(identifier_entered or "")[:150],
        ip_address=ip_address,
        device_hash=device_hash,
        hardware_hash=hardware_hash,
        user_agent=user_agent,
        failure_stage=failure_stage,
        is_known_device=is_known_device,
        resulting_action=resulting_action,
        honeypot_triggered=honeypot_triggered,
        geo_location=geo["location_label"][:200],
        geo_isp=f"{geo['isp']} {geo['asn']}".strip()[:150],
        geo_coords=geo["coords_label"][:60],
        client_timezone=client_timezone[:80],
        timezone_spoof_suspected=spoof_flag,
        possible_known_identity=known_id[:255],
    )

    if lock_response:
        return lock_response

    return {
        "locked": False,
        "lock_scope": "",
        "permanent": False,
        "strike": 0,
        "seconds_remaining": 0,
        "failed_attempts": dev.failed_attempts,
        "incident_id": incident_id,
        "reason": "",
    }


def record_lockout_callback(
    request,
    phone,
    email,
    device_hash,
    hardware_hash,
    ip_address,
    portal_source="CITIZEN",
    submitted_incident_id="",
):
    """
    Strictly validates the user-entered Security Incident ID (IBOX-SEC-YYYY-XXXXXXXX), phone,
    and email submitted via the forced 'We Are Seeing You' modal, attaches them to the
    active DeviceLockout + LoginSecurityLog, and creates a tagged SECURITY_LOCKOUT inquiry.
    Returns: (ok: bool, incident_id: str, error_message: str)
    """
    clean_phone = (phone or "").strip()[:40]
    clean_email = (email or "").strip()[:254]
    clean_submitted = (submitted_incident_id or "").strip().upper()[:40]

    records = _get_matching_device_records(
        device_hash=device_hash,
        hardware_hash=hardware_hash,
    )

    primary = records[0] if records else None
    if primary:
        _backfill_lockout_trace(primary, fallback_ip=ip_address, request=request)
        expected_id = (primary.incident_id or "").strip().upper()
    else:
        expected_id = ""

    if not clean_submitted:
        hint = f" ({expected_id})" if expected_id else ""
        return False, expected_id, f"Security Incident ID is required{hint}. Enter the exact code shown at the top of this notice."

    if expected_id:
        if clean_submitted != expected_id:
            return (
                False,
                expected_id,
                f"Incident ID mismatch. Please enter your exact active Security Incident ID: {expected_id}",
            )
        final_id = expected_id
    else:
        if not re.match(r"^IBOX-SEC-\d{4}-[A-Z0-9]{4,12}$", clean_submitted):
            return (
                False,
                "",
                "Invalid Security Incident ID format. Enter the exact IBOX-SEC-YYYY-XXXXXXXX code shown at the top of this notice.",
            )
        final_id = clean_submitted

    if not clean_phone or not clean_email:
        return False, final_id, "Both an active phone number and a valid email address are strictly required."

    geo_loc = "Traced Network"
    geo_isp = "Unknown ISP"
    known_id = ""

    if records:
        geo_loc = primary.geo_location_display
        geo_isp = primary.geo_isp or "Unknown ISP"
        known_id = primary.possible_known_identity or ""
        DeviceLockout.objects.filter(id__in=[r.id for r in records]).update(
            incident_id=final_id,
            callback_phone=clean_phone,
            callback_email=clean_email,
        )
    else:
        geo = resolve_ip_intelligence(request, ip_address)
        geo_loc = geo["location_label"]
        geo_isp = geo["isp"] or "Unknown ISP"
        DeviceLockout.objects.update_or_create(
            device_hash=device_hash,
            defaults={
                "hardware_hash": hardware_hash,
                "ip_address": ip_address,
                "incident_id": final_id,
                "geo_country": geo["country"][:80],
                "geo_region": geo["region"][:100],
                "geo_city": geo["city"][:100],
                "geo_isp": geo["isp"][:150],
                "geo_asn": geo["asn"][:80],
                "geo_lat": geo["lat"][:30],
                "geo_lon": geo["lon"][:30],
                "callback_phone": clean_phone,
                "callback_email": clean_email,
            },
        )

    log_q = Q(incident_id=final_id) | Q(device_hash=device_hash)
    if hardware_hash:
        log_q |= Q(hardware_hash=hardware_hash)
    latest_log = LoginSecurityLog.objects.filter(log_q).order_by("-created_at").first()
    if latest_log:
        latest_log.incident_id = latest_log.incident_id or final_id
        latest_log.callback_phone = clean_phone
        latest_log.callback_email = clean_email
        latest_log.save(update_fields=["incident_id", "callback_phone", "callback_email"])

    ContactInquiry.objects.create(
        full_name=f"Security Lockout Appeal [{final_id}]",
        email=clean_email,
        phone=clean_phone,
        category="SECURITY_LOCKOUT",
        incident_id=final_id,
        status="NEW",
        message=(
            f"Submitted via Forced 'We Are Seeing You' Security Modal ({portal_source} Portal).\n"
            f"Verified Incident ID: {final_id}\n"
            f"Callback Phone: {clean_phone}\n"
            f"Callback Email: {clean_email}\n"
            f"Traced IP: {ip_address}\n"
            f"Traced Location: {geo_loc}\n"
            f"Network / ISP: {geo_isp}\n"
            f"Possible Internal Match: {known_id or 'None'}"
        ),
    )
    return True, final_id, ""


def record_successful_login(request, user, device_hash, ip_address, hardware_hash=None):
    """
    Stamps verified hardware/device profile, clears ONLY this device's non-permanent strikes
    (never clearing unrelated attackers on the same Wi-Fi/CGNAT IP and never dropping an active
    Stranger-Only Shield during an ongoing external attack), and sends a New Device Login Alert.
    """
    if not hardware_hash:
        hardware_hash = get_hardware_fingerprint_hash(request)

    is_returning_holder = bool(
        not (user.is_superuser or user.is_staff)
        and (user.last_known_hardware_hash or user.last_known_device_hash)
    )
    is_new_hardware = bool(
        is_returning_holder
        and not is_trusted_device_for_user(request, user)
        and (
            (hardware_hash and user.last_known_hardware_hash and user.last_known_hardware_hash != hardware_hash)
            or (not user.last_known_hardware_hash and user.last_known_device_hash and user.last_known_device_hash != device_hash)
        )
    )

    user.failed_login_attempts = 0
    user.lockout_strikes = 0
    user.login_locked_until = None
    user.is_permanently_locked = False
    user.lockout_reason = None
    user.last_known_device_hash = device_hash
    if hardware_hash:
        user.last_known_hardware_hash = hardware_hash
    user.last_known_ip = ip_address
    user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
        "last_known_device_hash",
        "last_known_hardware_hash",
        "last_known_ip",
    ])

    q = Q(device_hash=device_hash)
    if hardware_hash:
        q |= Q(hardware_hash=hardware_hash)
    DeviceLockout.objects.filter(q, is_permanently_locked=False).update(
        failed_attempts=0,
        last_failed_attempt_at=None,
        lockout_strikes=0,
        locked_until=None,
    )

    if is_new_hardware and user.email:
        geo = resolve_ip_intelligence(request, ip_address)
        ua = (request.META.get("HTTP_USER_AGENT") or "Unknown")[:200]
        send_new_device_login_alert(user, ip_address, geo, ua)


def developer_release_account_lockout(target_user):
    """
    Strictly Master Key Holder action: clears Stranger-Only Shield + any legacy lockout counters,
    unblocks only this user's recorded device/hardware hashes (never wiping unrelated attackers on a shared IP),
    and sends restoration email.
    """
    failed_dev_hash = target_user.last_failed_device_hash
    known_hw = target_user.last_known_hardware_hash

    target_user.failed_login_attempts = 0
    target_user.lockout_strikes = 0
    target_user.login_locked_until = None
    target_user.is_permanently_locked = False
    target_user.lockout_reason = None
    target_user.last_failed_attempt_at = None
    target_user.stranger_failed_attempts = 0
    target_user.stranger_shield_until = None
    target_user.save(update_fields=[
        "failed_login_attempts",
        "lockout_strikes",
        "login_locked_until",
        "is_permanently_locked",
        "lockout_reason",
        "last_failed_attempt_at",
        "stranger_failed_attempts",
        "stranger_shield_until",
    ])

    q = Q()
    if failed_dev_hash:
        q |= Q(device_hash=failed_dev_hash)
    if known_hw:
        q |= Q(hardware_hash=known_hw)
    if q:
        DeviceLockout.objects.filter(q).update(
            failed_attempts=0,
            last_failed_attempt_at=None,
            lockout_strikes=0,
            locked_until=None,
            is_permanently_locked=False,
            honeypot_triggered=False,
        )

    send_unlock_restored_email(target_user)
