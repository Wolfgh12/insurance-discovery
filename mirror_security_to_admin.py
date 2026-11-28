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


def patch_admin_py():
    path = os.path.join("vault", "admin.py")
    content = read_norm(path)

    if "DeviceLockoutAdmin" in content:
        print("✅ vault/admin.py already mirrors Security Lockouts & VPN controls.")
        return

    # 1. Patch imports
    content = content.replace(
        "from django.contrib import admin",
        "from django.contrib import admin, messages",
        1,
    )
    content = content.replace(
        "    CustomUser,\n",
        "    CustomUser,\n    DeviceLockout,\n",
        1,
    )
    content = content.replace(
        "    InsuranceCompany,\n",
        "    IPReputationCache,\n    InsuranceCompany,\n    LoginSecurityLog,\n",
        1,
    )
    if "developer_release_account_lockout" not in content:
        content = content.replace(
            "    UserSubscription,\n)",
            "    UserSubscription,\n)\nfrom .security_engine import developer_release_account_lockout",
            1,
        )

    # 2. Replace CustomUserAdmin
    new_user_admin = '''@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    model = CustomUser
    inlines = [UserSecurityAnswerInline, CitizenMemoryInline, FamilyMemberInline]
    list_display = (
        "username",
        "email",
        "admin_role_badge",
        "account_status_badge",
        "login_lockout_badge",
        "ghana_card_number",
        "phone_number",
    )
    list_filter = (
        "is_permanently_locked",
        "lockout_strikes",
        "account_status",
        "is_superuser",
        "is_staff",
        "user_type",
        "is_active",
    )
    search_fields = (
        "username",
        "email",
        "first_name",
        "last_name",
        "ghana_card_number",
        "phone_number",
        "suspension_reason",
        "last_failed_ip",
    )
    ordering = ("-is_permanently_locked", "-is_superuser", "-is_staff", "username")
    actions = [
        "release_login_lockouts",
        "suspend_selected_users",
        "terminate_selected_users",
        "reactivate_selected_users",
    ]

    fieldsets = UserAdmin.fieldsets + (
        (
            "Custom Profile Info",
            {
                "fields": (
                    "user_type",
                    "phone_number",
                    "ghana_card_number",
                    "permanent_address",
                )
            },
        ),
        (
            "🛡️ Administrative Access & Clearance Controls",
            {
                "fields": (
                    "account_status",
                    "suspension_reason",
                ),
                "description": "Terminate, suspend, or reactivate clearance. Setting an account to Suspended or Terminated blocks authentication immediately.",
            },
        ),
        (
            "🔒 Login Lockout & Device Forensics (Lead Developer Only)",
            {
                "fields": (
                    "failed_login_attempts",
                    "lockout_strikes",
                    "login_locked_until",
                    "is_permanently_locked",
                    "lockout_reason",
                    "last_failed_attempt_at",
                    "last_known_device_hash",
                    "last_known_ip",
                    "last_failed_device_hash",
                    "last_failed_ip",
                ),
                "description": "Escalating lockout state and known-device telemetry. Use the 'Release Login Lockouts (Fresh Slate)' bulk action to clear locks and notify the policyholder by email.",
            },
        ),
    )
    add_fieldsets = UserAdmin.add_fieldsets + (
        (
            "Custom Profile Info",
            {
                "fields": (
                    "user_type",
                    "phone_number",
                    "ghana_card_number",
                    "permanent_address",
                )
            },
        ),
        (
            "🛡️ Administrative Access & Clearance Controls",
            {
                "fields": (
                    "account_status",
                    "suspension_reason",
                ),
                "description": "Set initial clearance level upon manual account creation.",
            },
        ),
    )

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not request.user.is_superuser:
            actions.pop("release_login_lockouts", None)
        return actions

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj))
        telemetry_fields = [
            "last_failed_attempt_at",
            "last_known_device_hash",
            "last_known_ip",
            "last_failed_device_hash",
            "last_failed_ip",
        ]
        lockout_fields = [
            "failed_login_attempts",
            "lockout_strikes",
            "login_locked_until",
            "is_permanently_locked",
            "lockout_reason",
        ]
        readonly.extend(telemetry_fields)
        if not request.user.is_superuser:
            readonly.extend(lockout_fields)
        return tuple(dict.fromkeys(readonly))

    def admin_role_badge(self, obj):
        if obj.is_superuser:
            return format_html(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "👑 LEAD ADMIN"
            )
        elif obj.is_staff or obj.user_type == "STAFF":
            return format_html(
                '<span style="background: #FEF3C7; color: #D97706; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "⚙️ NORMAL ADMIN"
            )
        elif obj.user_type == "INSURER_ADMIN":
            return format_html(
                '<span style="background: #DCFCE7; color: #16A34A; border: 1px solid #10B981; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "🏛️ CLAIMS DESK"
            )
        return format_html(
            '<span style="background: #E0F2FE; color: #0284C7; border: 1px solid #38BDF8; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">{}</span>',
            "👤 POLICYHOLDER"
        )

    admin_role_badge.short_description = "Role & Clearance"

    def account_status_badge(self, obj):
        if obj.account_status == "ACTIVE" and obj.is_active:
            return mark_safe(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">✓ ACTIVE</span>'
            )
        elif obj.account_status == "SUSPENDED" or (not obj.is_active and obj.account_status != "TERMINATED"):
            return mark_safe(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #FDE68A; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">⏸️ SUSPENDED</span>'
            )
        elif obj.account_status == "TERMINATED":
            return mark_safe(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">⛔ TERMINATED</span>'
            )
        return format_html(
            '<span style="background: #F1F5F9; color: #64748B; border: 1px solid #CBD5E1; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">{}</span>',
            obj.account_status,
        )

    account_status_badge.short_description = "Clearance Status"

    def login_lockout_badge(self, obj):
        now = timezone.now()
        if obj.is_permanently_locked or obj.lockout_strikes >= 2:
            return mark_safe(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">⛔ PERMANENT LOCK</span>'
            )
        if obj.login_locked_until and obj.login_locked_until > now:
            until_str = timezone.localtime(obj.login_locked_until).strftime("%b %d %H:%M")
            return format_html(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">🔒 LOCKED (Until {})</span>',
                until_str,
            )
        if obj.lockout_strikes == 1:
            return mark_safe(
                '<span style="background: #FFEDD5; color: #C2410C; border: 1px solid #FB923C; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">⚠️ PROBATION</span>'
            )
        if obj.failed_login_attempts > 0:
            return format_html(
                '<span style="background: #F1F5F9; color: #475569; border: 1px solid #CBD5E1; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem; white-space: nowrap;">{} Fail(s)</span>',
                obj.failed_login_attempts,
            )
        return mark_safe(
            '<span style="background: #ECFDF5; color: #059669; border: 1px solid #A7F3D0; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">✓ CLEAR</span>'
        )

    login_lockout_badge.short_description = "Login Lockout"

    @admin.action(description="🔓 Release Login Lockouts (Fresh Slate + Send Email — Lead Developer Only)")
    def release_login_lockouts(self, request, queryset):
        if not request.user.is_superuser:
            self.message_user(
                request,
                "Access Denied: Strictly Lead Developer (Superuser) clearance is required to release security lockouts.",
                level=messages.ERROR,
            )
            return
        count = 0
        for target_user in queryset:
            developer_release_account_lockout(target_user)
            count += 1
        self.message_user(
            request,
            f"✅ Cleared login lockouts (fresh slate) and dispatched restoration email for {count} policyholder(s).",
            level=messages.SUCCESS,
        )

    @admin.action(description="⏸️ Suspend selected accounts (Temporary Lock)")
    def suspend_selected_users(self, request, queryset):
        rows = queryset.update(account_status="SUSPENDED", is_active=False)
        self.message_user(request, f"{rows} user account(s) have been SUSPENDED and locked out.")

    @admin.action(description="⛔ Terminate selected accounts (Permanent Ban)")
    def terminate_selected_users(self, request, queryset):
        rows = queryset.update(account_status="TERMINATED", is_active=False)
        self.message_user(request, f"{rows} user account(s) have been permanently TERMINATED.")

    @admin.action(description="✅ Reactivate selected accounts (Restore Full Access)")
    def reactivate_selected_users(self, request, queryset):
        rows = queryset.update(account_status="ACTIVE", is_active=True, suspension_reason="")
        self.message_user(request, f"{rows} user account(s) have been RE-ACTIVATED and restored.")


'''

    user_admin_pat = re.compile(
        r"@admin\.register\(CustomUser\).*?(?=@admin\.register\(InsuranceCompany\))",
        re.DOTALL,
    )
    content, c_user = user_admin_pat.subn(lambda _: new_user_admin, content, count=1)
    if c_user == 0:
        raise RuntimeError("Could not locate CustomUserAdmin block in vault/admin.py")

    # 3. Patch PlatformConfigurationAdmin (VPN toggle + badge + Superuser protection)
    content = content.replace(
        '        "ui_text_scale",\n        "anti_inspect_badge",',
        '        "ui_text_scale",\n        "vpn_blocker_badge",\n        "anti_inspect_badge",',
        1,
    )
    content = content.replace(
        '                    "ui_text_scale",\n                    "security_anti_inspect_enabled",',
        '                    "ui_text_scale",\n                    "security_block_vpn_enabled",\n                    "security_anti_inspect_enabled",',
        1,
    )

    vpn_badge_methods = '''    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj))
        if not request.user.is_superuser:
            readonly.extend([
                "security_block_vpn_enabled",
                "security_anti_inspect_enabled",
                "security_dom_poisoning_enabled",
                "security_poison_density",
            ])
        return tuple(dict.fromkeys(readonly))

    def vpn_blocker_badge(self, obj):
        if getattr(obj, "security_block_vpn_enabled", True):
            return mark_safe(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">🛡️ VPN BLOCK ON</span>'
            )
        return mark_safe(
            '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">⚠️ VPN BLOCK OFF</span>'
        )
    vpn_blocker_badge.short_description = "VPN / Proxy Shield"

    def anti_inspect_badge(self, obj):'''

    if "def vpn_blocker_badge(" not in content:
        if "    def anti_inspect_badge(self, obj):" not in content:
            raise RuntimeError("Could not locate anti_inspect_badge in PlatformConfigurationAdmin")
        content = content.replace("    def anti_inspect_badge(self, obj):", vpn_badge_methods, 1)

    # 4. Append DeviceLockoutAdmin, LoginSecurityLogAdmin, and IPReputationCacheAdmin
    extra_admins = '''

@admin.register(DeviceLockout)
class DeviceLockoutAdmin(admin.ModelAdmin):
    list_display = (
        "ip_address",
        "device_hash_short",
        "lock_state_badge",
        "failed_attempts",
        "last_target_identifier",
        "locked_until",
        "updated_at",
    )
    list_filter = ("is_permanently_locked", "lockout_strikes", "updated_at")
    search_fields = ("ip_address", "device_hash", "last_target_identifier", "user_agent")
    readonly_fields = ("device_hash", "ip_address", "user_agent", "last_target_identifier", "last_failed_attempt_at", "created_at", "updated_at")
    actions = ["clear_selected_device_lockouts"]

    def device_hash_short(self, obj):
        return format_html(
            '<span style="font-family: monospace; color: #0284C7; font-weight: 700;">{}…</span>',
            (obj.device_hash or "")[:12],
        )
    device_hash_short.short_description = "Device Hash"

    def lock_state_badge(self, obj):
        now = timezone.now()
        if obj.is_permanently_locked or obj.lockout_strikes >= 2:
            return mark_safe(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">⛔ PERMANENT</span>'
            )
        if obj.locked_until and obj.locked_until > now:
            return format_html(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">🔒 LOCKED ({} fails)</span>',
                obj.failed_attempts,
            )
        return format_html(
            '<span style="background: #F1F5F9; color: #475569; border: 1px solid #CBD5E1; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">⚠️ {} Fail(s)</span>',
            obj.failed_attempts,
        )
    lock_state_badge.short_description = "State"

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not request.user.is_superuser:
            actions.pop("clear_selected_device_lockouts", None)
        return actions

    @admin.action(description="🔓 Unblock & Delete Selected Device/IP Lockouts (Lead Developer Only)")
    def clear_selected_device_lockouts(self, request, queryset):
        if not request.user.is_superuser:
            self.message_user(request, "Strictly Superuser clearance required.", level=messages.ERROR)
            return
        count = queryset.count()
        queryset.delete()
        self.message_user(request, f"✅ Unblocked and cleared {count} device/IP lockout record(s).")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(LoginSecurityLog)
class LoginSecurityLogAdmin(admin.ModelAdmin):
    list_display = (
        "created_at",
        "target_display",
        "failure_stage",
        "device_trust_badge",
        "action_badge",
        "ip_address",
        "device_hash_short",
    )
    list_filter = ("failure_stage", "is_known_device", "resulting_action", "created_at")
    search_fields = (
        "identifier_entered",
        "ip_address",
        "device_hash",
        "user__username",
        "user__email",
        "user__ghana_card_number",
    )
    readonly_fields = (
        "user",
        "identifier_entered",
        "ip_address",
        "device_hash",
        "user_agent",
        "failure_stage",
        "is_known_device",
        "resulting_action",
        "created_at",
    )

    def target_display(self, obj):
        if obj.user:
            return format_html("<strong>@{}</strong>", obj.user.username)
        return format_html('<span style="color: #64748B;">(Unmatched) {}</span>', obj.identifier_entered or "--")
    target_display.short_description = "Target / Typed"

    def device_trust_badge(self, obj):
        if not obj.user:
            return mark_safe(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #FDE68A; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">Gibberish / Fake</span>'
            )
        if obj.is_known_device:
            return mark_safe(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">✓ Known Device</span>'
            )
        return mark_safe(
            '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">⚠️ Stranger Device</span>'
        )
    device_trust_badge.short_description = "Device Trust"

    def action_badge(self, obj):
        if "PERMANENT" in (obj.resulting_action or ""):
            return format_html(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                obj.resulting_action,
            )
        if "LOCKED" in (obj.resulting_action or ""):
            return format_html(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                obj.resulting_action,
            )
        return format_html(
            '<span style="background: #F1F5F9; color: #475569; border: 1px solid #CBD5E1; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">{}</span>',
            obj.resulting_action,
        )
    action_badge.short_description = "Outcome"

    def device_hash_short(self, obj):
        return format_html(
            '<span style="font-family: monospace; color: #64748B;">{}…</span>',
            (obj.device_hash or "")[:10],
        )
    device_hash_short.short_description = "Device Hash"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(IPReputationCache)
class IPReputationCacheAdmin(admin.ModelAdmin):
    list_display = (
        "ip_address",
        "verdict_badge",
        "provider_type",
        "country_code",
        "checked_at",
    )
    list_filter = ("is_vpn_or_proxy", "provider_type", "country_code", "checked_at")
    search_fields = ("ip_address", "provider_type", "country_code")
    readonly_fields = ("ip_address", "is_vpn_or_proxy", "provider_type", "country_code", "checked_at")
    actions = ["purge_cached_ips"]

    def verdict_badge(self, obj):
        if obj.is_vpn_or_proxy:
            return mark_safe(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">🚫 VPN / PROXY BLOCKED</span>'
            )
        return mark_safe(
            '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">✓ CLEAN</span>'
        )
    verdict_badge.short_description = "Verdict"

    def get_actions(self, request):
        actions = super().get_actions(request)
        if not request.user.is_superuser:
            actions.pop("purge_cached_ips", None)
        return actions

    @admin.action(description="🔄 Purge Selected IP Verdicts (Force Fresh VPN Lookup)")
    def purge_cached_ips(self, request, queryset):
        if not request.user.is_superuser:
            self.message_user(request, "Strictly Superuser clearance required.", level=messages.ERROR)
            return
        count = queryset.count()
        queryset.delete()
        self.message_user(request, f"✅ Purged {count} cached IP verdict(s) for fresh lookup.")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser
'''

    content = content.rstrip() + "\n" + extra_admins
    write_utf8(path, content)
    print("✅ Patched vault/admin.py: mirrored Lockout release, DeviceLockout, LoginSecurityLog, IPReputationCache & VPN Shield.")


def check_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🚀 Running Django check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing Django Admin security mirror...")
    subprocess.run(["git", "add", "vault/admin.py", "mirror_security_to_admin.py"], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Mirror login lockouts, device lockouts, forensic logs, IP cache, and VPN toggle into Django Admin with Superuser-only controls"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Open /admin/ to verify your new Developer security panels.")


if __name__ == "__main__":
    patch_admin_py()
    check_and_push()