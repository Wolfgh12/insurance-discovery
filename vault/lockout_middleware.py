from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse

from .security_engine import (
    evaluate_lockout_state,
    get_device_fingerprint_hash,
    get_hardware_fingerprint_hash,
    get_real_client_ip,
)


class LockoutTrapMiddleware:
    """
    Site-wide server-side trap: if an active 4-ring lockout exists on the visitor's
    IP, Hardware Silicon, or browser and they have not submitted their unique Incident ID,
    phone, and email yet, redirects every public page back to the Blinking-Eyes modal.
    Releases naturally the instant the countdown timer elapses or once contact is submitted.
    """

    EXEMPT_PREFIXES = (
        "/admin/",
        "/static/",
        "/media/",
        "/login/",
        "/accounts/login/",
        "/portal/login/",
        "/claimant/login/",
        "/logout/",
    )

    EXEMPT_EXACT = (
        "/favicon.ico",
        "/manifest.json",
        "/sw.js",
        "/robots.txt",
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path or "/"

        # Never trap static assets, webhooks, login doors, or Django Master Key /admin/
        if (
            path in self.EXEMPT_EXACT
            or path.startswith(self.EXEMPT_PREFIXES)
            or "webhook" in path.lower()
        ):
            return self.get_response(request)

        # Never trap authenticated staff or Master Key Holder
        if request.user.is_authenticated and (request.user.is_superuser or request.user.is_staff):
            return self.get_response(request)

        client_ip = get_real_client_ip(request)
        device_hash = get_device_fingerprint_hash(request)
        hardware_hash = get_hardware_fingerprint_hash(request)

        lock_state = evaluate_lockout_state(
            user=None,
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            request=request,
        )

        if lock_state.get("locked") and not lock_state.get("callback_submitted"):
            login_url = reverse("vault:login")
            is_ajax = (
                request.headers.get("X-Requested-With") == "XMLHttpRequest"
                or "application/json" in (request.headers.get("Accept") or "")
            )
            if is_ajax:
                return JsonResponse(
                    {
                        "status": "error",
                        "reason": "security_lockout",
                        "incident_id": lock_state.get("incident_id", ""),
                        "message": "Security lockout active. Submit your Incident ID, phone, and email to proceed.",
                        "redirect_url": login_url,
                    },
                    status=403,
                )
            return redirect(login_url)

        return self.get_response(request)
