import time
from django.conf import settings
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse


class InactivityLogoutMiddleware:
    """
    Bank-grade 15-minute hard inactivity logout enforced strictly server-side
    for all authenticated sessions (Policyholders, Claimants, Staff, Lead Admin & Superusers).
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def _resolve_login_redirect_url(self, request):
        user = request.user
        username = (getattr(user, "username", "") or "").lower()
        active_admin_role = request.session.get("active_admin_role")
        user_type = getattr(user, "user_type", None)

        if username.startswith("claimant_") or request.session.get("active_claimant_token"):
            base_url = reverse("vault:claimant_login")
        elif (
            active_admin_role in ("LEAD", "STAFF")
            or user.is_superuser
            or user.is_staff
            or user_type in ("STAFF", "INSURER_ADMIN")
        ):
            base_url = reverse("vault:admin_login")
        else:
            base_url = reverse("vault:login")

        return f"{base_url}?reason=inactivity"

    def _terminate_session(self, request):
        target_url = self._resolve_login_redirect_url(request)
        logout(request)

        is_ajax = (
            request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or "application/json" in (request.headers.get("Accept") or "")
        )
        if is_ajax:
            return JsonResponse(
                {
                    "status": "error",
                    "reason": "inactivity",
                    "message": "You were automatically logged out after 15 minutes of inactivity for complete security.",
                    "redirect_url": target_url,
                },
                status=401,
            )
        return redirect(target_url)

    def __call__(self, request):
        path = request.path or ""
        if path.startswith(("/static/", "/media/")):
            return self.get_response(request)

        if request.user.is_authenticated:
            timeout_seconds = int(getattr(settings, "SESSION_INACTIVITY_TIMEOUT", 900))
            now_ts = int(time.time())

            # 1. Immediate CSRF-validated client auto-logout trigger at 15 minutes
            if request.method == "POST" and request.POST.get("ibox_inactivity_logout") == "1":
                return self._terminate_session(request)

            # 2. Strict server-side 15-minute wall (blocks stale sessions after sleep/offline)
            last_user_id = request.session.get("ibox_last_activity_user_id")
            last_ts = request.session.get("ibox_last_activity_ts")

            if last_user_id != request.user.pk or last_ts is None:
                request.session["ibox_last_activity_user_id"] = request.user.pk
                request.session["ibox_last_activity_ts"] = now_ts
            else:
                try:
                    elapsed = now_ts - int(last_ts)
                except (TypeError, ValueError):
                    elapsed = 0

                if elapsed >= timeout_seconds:
                    return self._terminate_session(request)

                request.session["ibox_last_activity_ts"] = now_ts

        return self.get_response(request)
