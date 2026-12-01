import secrets
import requests
from django.conf import settings
from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin
from django.db.models import Q
from django.utils import timezone
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from .models import (
    AssetRecord,
    CitizenMemory,
    ClaimSecurityAuditLog,
    ClaimantAccessGrant,
    ContactInquiry,
    CustomUser,
    DeviceLockout,
    EmergencyContact,
    EstateDocument,
    FamilyMember,
    IPReputationCache,
    InsuranceCompany,
    LoginSecurityLog,
    MilestonePrompt,
    PlatformConfiguration,
    PolicyClaim,
    PolicyRecord,
    SecurityQuestion,
    UserSecurityAnswer,
    UserSubscription,
)
from .security_engine import (
    developer_release_account_lockout,
    developer_revoke_trusted_devices,
    is_master_key_holder,
)

# Custom Django Admin Header & Titles
admin.site.site_header = "InheritanceBox Administration"
admin.site.site_title = "InheritanceBox Portal"
admin.site.index_title = "National Estate & Policy Management"


class UserSecurityAnswerInline(admin.TabularInline):
    model = UserSecurityAnswer
    extra = 0
    fields = ("question", "answer", "updated_at")
    readonly_fields = ("updated_at",)


class CitizenMemoryInline(admin.TabularInline):
    model = CitizenMemory
    extra = 0
    fields = ("prompt", "story_or_answer", "approximate_year_or_era", "photo", "is_flagged")
    readonly_fields = ("created_at",)


class FamilyMemberInline(admin.TabularInline):
    model = FamilyMember
    extra = 0
    fields = ("relationship", "full_name", "birth_year", "birth_place", "photo")


@admin.register(CustomUser)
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
        "stranger_shield_until",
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
    ordering = ("-stranger_shield_until", "-is_permanently_locked", "-is_superuser", "-is_staff", "username")
    actions = [
        "release_login_lockouts",
        "revoke_trusted_devices",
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
            "🔒 Stranger-Only Shield, Trusted Devices & Forensics (Master Key Holder Only)",
            {
                "fields": (
                    "trusted_device_version",
                    "stranger_failed_attempts",
                    "stranger_shield_until",
                    "failed_login_attempts",
                    "lockout_strikes",
                    "login_locked_until",
                    "is_permanently_locked",
                    "lockout_reason",
                    "last_failed_attempt_at",
                    "last_known_hardware_hash",
                    "last_known_device_hash",
                    "last_known_ip",
                    "last_failed_device_hash",
                    "last_failed_ip",
                ),
                "description": "Innocent policyholders are never locked out by outsiders. Stranger-Only Shield blocks unrecognized devices during coordinated probing while Trusted Device cookies stay 100% unlocked. Use 'Revoke All Trusted Devices' if a user's phone is lost or stolen.",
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
        if not is_master_key_holder(request.user):
            actions.pop("release_login_lockouts", None)
            actions.pop("revoke_trusted_devices", None)
        return actions

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj))
        telemetry_fields = [
            "last_failed_attempt_at",
            "last_known_hardware_hash",
            "last_known_device_hash",
            "last_known_ip",
            "last_failed_device_hash",
            "last_failed_ip",
        ]
        lockout_fields = [
            "trusted_device_version",
            "stranger_failed_attempts",
            "stranger_shield_until",
            "failed_login_attempts",
            "lockout_strikes",
            "login_locked_until",
            "is_permanently_locked",
            "lockout_reason",
        ]
        readonly.extend(telemetry_fields)
        if not is_master_key_holder(request.user):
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
        if obj.stranger_shield_until and obj.stranger_shield_until > now:
            until_str = timezone.localtime(obj.stranger_shield_until).strftime("%b %d %H:%M")
            return format_html(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">🛡️ STRANGER SHIELD (Until {})</span>',
                until_str,
            )
        if obj.stranger_failed_attempts and obj.stranger_failed_attempts > 0:
            return format_html(
                '<span style="background: #FFEDD5; color: #C2410C; border: 1px solid #FB923C; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem; white-space: nowrap;">⚠️ {} Stranger Fail(s)</span>',
                obj.stranger_failed_attempts,
            )
        if obj.is_permanently_locked or obj.lockout_strikes >= 2:
            return mark_safe(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">⛔ LEGACY LOCK</span>'
            )
        return mark_safe(
            '<span style="background: #ECFDF5; color: #059669; border: 1px solid #A7F3D0; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">✓ CLEAR</span>'
        )

    login_lockout_badge.short_description = "Stranger Shield"

    @admin.action(description="🔓 Clear Stranger-Only Shield & Security Counters (Master Key Holder Only)")
    def release_login_lockouts(self, request, queryset):
        if not is_master_key_holder(request.user):
            self.message_user(
                request,
                "Access Denied: Strictly the Master Key Holder (Wolf) can clear security shields.",
                level=messages.ERROR,
            )
            return
        count = 0
        for target_user in queryset:
            developer_release_account_lockout(target_user)
            count += 1
        self.message_user(
            request,
            f"✅ Cleared Stranger-Only Shield & counters and dispatched notice for {count} policyholder(s).",
            level=messages.SUCCESS,
        )

    @admin.action(description="🔑 Revoke All Trusted Devices (Invalidate Lost/Stolen Phone Cookies — Master Key Holder Only)")
    def revoke_trusted_devices(self, request, queryset):
        if not is_master_key_holder(request.user):
            self.message_user(
                request,
                "Access Denied: Strictly the Master Key Holder (Wolf) can revoke Trusted Device cookies.",
                level=messages.ERROR,
            )
            return
        count = 0
        for target_user in queryset:
            developer_revoke_trusted_devices(target_user)
            count += 1
        self.message_user(
            request,
            f"🔑 Revoked all signed Trusted Device cookies for {count} user(s). Every device must re-verify fresh.",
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


@admin.register(InsuranceCompany)
class InsuranceCompanyAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "license_number",
        "claims_hotline",
        "is_verified",
        "created_at",
    )
    list_filter = ("is_verified",)
    search_fields = ("name", "license_number")
    prepopulated_fields = {"slug": ("name",)}


@admin.register(EmergencyContact)
class EmergencyContactAdmin(admin.ModelAdmin):
    list_display = (
        "full_name",
        "relationship",
        "phone_number",
        "user",
        "is_primary",
    )
    search_fields = ("full_name", "phone_number", "user__username")
    list_filter = ("is_primary",)


@admin.register(PolicyRecord)
class PolicyRecordAdmin(admin.ModelAdmin):
    list_display = (
        "policy_number",
        "policyholder",
        "insurer",
        "policy_type",
        "policy_status",
        "sum_assured",
        "is_active",
        "created_at",
    )
    list_filter = ("policy_type", "policy_status", "is_active", "insurer")
    search_fields = ("policy_number", "policyholder__username", "insurer__name")


@admin.register(PolicyClaim)
class PolicyClaimAdmin(admin.ModelAdmin):
    list_display = (
        "claim_reference",
        "policy",
        "claim_type",
        "claimant_filer_name",
        "amount_claimed",
        "amount_disbursed",
        "status",
        "filing_date",
    )
    list_filter = ("status", "claim_type", "filing_date")
    search_fields = (
        "claim_reference",
        "claimant_filer_name",
        "policy__policy_number",
    )


@admin.register(AssetRecord)
class AssetRecordAdmin(admin.ModelAdmin):
    list_display = (
        "title",
        "asset_type",
        "user",
        "estimated_value",
        "created_at",
    )
    list_filter = ("asset_type",)
    search_fields = ("title", "user__username", "location_or_identifier")


@admin.register(EstateDocument)
class EstateDocumentAdmin(admin.ModelAdmin):
    list_display = ("title", "document_type", "user", "uploaded_at")
    list_filter = ("document_type",)
    search_fields = ("title", "user__username")


@admin.register(ClaimantAccessGrant)
class ClaimantAccessGrantAdmin(admin.ModelAdmin):
    list_display = (
        "payment_reference",
        "claimant_name",
        "relationship_to_deceased",
        "policyholder",
        "policy",
        "is_active",
        "unlocked_at",
        "vault_direct_link",
    )
    list_filter = ("is_active", "unlocked_at")
    search_fields = (
        "payment_reference",
        "access_token",
        "claimant_name",
        "claimant_email",
        "claimant_ghana_card",
        "policyholder__username",
    )
    readonly_fields = ("access_token", "payment_reference", "unlocked_at", "vault_direct_link")

    fieldsets = (
        (
            "Claimant Identity Details",
            {
                "fields": (
                    "claimant_user",
                    "claimant_name",
                    "relationship_to_deceased",
                    "claimant_ghana_card",
                    "claimant_phone",
                    "claimant_email",
                    "permanent_address",
                ),
                "description": "Leave Claimant User blank to auto-create or auto-link an account based on Ghana Card / Email.",
            },
        ),
        (
            "Target Vault & Policy",
            {
                "fields": (
                    "policy",
                    "policyholder",
                    "is_active",
                ),
                "description": "Select the policy to unlock. Policyholder auto-populates from the policy if omitted.",
            },
        ),
        (
            "Access Telemetry & Credentials",
            {
                "fields": (
                    "payment_reference",
                    "access_token",
                    "unlocked_at",
                    "vault_direct_link",
                ),
                "description": "Generated automatically upon saving.",
            },
        ),
    )

    def vault_direct_link(self, obj):
        if obj and obj.access_token:
            return format_html(
                '<a href="/claimant/vault/{}/" target="_blank" style="background: #0284C7; color: #ffffff; padding: 3px 8px; border-radius: 6px; font-weight: 800; text-decoration: none; font-size: 0.75rem;">Open Vault ➔</a>',
                obj.access_token,
            )
        return format_html('<span style="color: #94A3B8;">{}</span>', "Unsaved")

    vault_direct_link.short_description = "Private Vault"

    def save_model(self, request, obj, form, change):
        if obj.policy and not obj.policyholder:
            obj.policyholder = obj.policy.policyholder

        if not obj.payment_reference:
            obj.payment_reference = f"ADM-LT-{secrets.token_hex(4).upper()}"

        if not obj.access_token:
            obj.access_token = secrets.token_urlsafe(24)

        if not obj.claimant_user:
            clean_card = (obj.claimant_ghana_card or "").replace("-", "").replace(" ", "").upper()
            existing_user = None

            if obj.claimant_ghana_card or obj.claimant_email:
                existing_user = CustomUser.objects.filter(
                    Q(ghana_card_number__iexact=obj.claimant_ghana_card)
                    | Q(ghana_card_number__iexact=clean_card)
                    | Q(email__iexact=obj.claimant_email)
                ).exclude(is_staff=True).exclude(is_superuser=True).first()

            if existing_user:
                obj.claimant_user = existing_user
            else:
                generated_username = f"claimant_{secrets.token_hex(3)}"
                name_parts = (obj.claimant_name or "Verified Claimant").split(" ", 1)
                first_name = name_parts[0]
                last_name = name_parts[1] if len(name_parts) > 1 else ""

                new_user = CustomUser.objects.create(
                    username=generated_username,
                    email=obj.claimant_email or f"{generated_username}@mysikavault.com",
                    first_name=first_name,
                    last_name=last_name,
                    phone_number=obj.claimant_phone or "",
                    ghana_card_number=obj.claimant_ghana_card or "",
                    permanent_address=obj.permanent_address or "",
                    user_type="POLICYHOLDER",
                )
                generated_password = f"LT-{secrets.token_hex(4).upper()}"
                new_user.set_password(generated_password)
                new_user.save()
                obj.claimant_user = new_user

        super().save_model(request, obj, form, change)

        if obj.policy and obj.policy.policy_status != "CLAIM_IN_PROGRESS":
            obj.policy.policy_status = "CLAIM_IN_PROGRESS"
            obj.policy.save(update_fields=["policy_status"])


@admin.register(ClaimSecurityAuditLog)
class ClaimSecurityAuditLogAdmin(admin.ModelAdmin):
    list_display = (
        "created_at",
        "biometric_thumbnail",
        "status_tag",
        "funnel_stage_badge",
        "claimant_ghana_card",
        "claimant_name",
        "relationship_stated",
        "targeted_policy",
        "ip_address",
        "camera_permission_granted",
        "disclaimer_acknowledged",
    )
    list_filter = (
        "status",
        "cancelled_stage",
        "is_matched",
        "biometric_consent_granted",
        "camera_permission_granted",
        "disclaimer_acknowledged",
        "created_at",
    )
    search_fields = (
        "claimant_name",
        "claimant_ghana_card",
        "claimant_phone",
        "claimant_email",
        "custody_ghana_card_captured",
        "cancelled_stage",
        "ip_address",
        "policy__policy_number",
        "policyholder__username",
        "policyholder__ghana_card_number",
    )
    readonly_fields = (
        "biometric_preview",
        "biometric_front_photo",
        "biometric_left_photo",
        "biometric_right_photo",
        "biometric_consent_granted",
        "camera_permission_granted",
        "policy",
        "policyholder",
        "cancelled_stage",
        "custody_ghana_card_captured",
        "sq_answers_captured",
        "death_certificate",
        "claimant_name",
        "relationship_stated",
        "claimant_phone",
        "claimant_ghana_card",
        "claimant_email",
        "permanent_address",
        "ip_address",
        "user_agent",
        "is_matched",
        "status",
        "disclaimer_acknowledged",
        "created_at",
    )
    fieldsets = (
        (
            "Biometric 3-Angle Facial Verification",
            {
                "fields": (
                    "biometric_preview",
                    "biometric_front_photo",
                    "biometric_left_photo",
                    "biometric_right_photo",
                    "biometric_consent_granted",
                    "camera_permission_granted",
                )
            },
        ),
        (
            "Progressive Forensic Capture & Exit Funnel",
            {
                "fields": (
                    "cancelled_stage",
                    "custody_ghana_card_captured",
                    "sq_answers_captured",
                    "death_certificate",
                ),
                "description": "Progressive data captured before submission or upon claimant cancellation/exit.",
            },
        ),
        (
            "Claimant Intake Submission",
            {
                "fields": (
                    "claimant_name",
                    "relationship_stated",
                    "claimant_phone",
                    "claimant_ghana_card",
                    "claimant_email",
                    "permanent_address",
                )
            },
        ),
        (
            "Targeted Vault Record",
            {
                "fields": (
                    "policy",
                    "policyholder",
                )
            },
        ),
        (
            "Forensic Network Telemetry",
            {
                "fields": (
                    "ip_address",
                    "user_agent",
                    "created_at",
                )
            },
        ),
        (
            "Identity Validation & Fraud Review",
            {
                "fields": (
                    "is_matched",
                    "status",
                    "disclaimer_acknowledged",
                )
            },
        ),
    )

    def targeted_policy(self, obj):
        policy_num = obj.policy.policy_number if obj.policy else "Archived / No Policy"
        holder_name = (
            (obj.policyholder.get_full_name() or obj.policyholder.username)
            if obj.policyholder
            else "Unknown Citizen"
        )
        return f"{policy_num} ({holder_name})"

    targeted_policy.short_description = "Target Policyholder"

    def status_tag(self, obj):
        if obj.status == "ABANDONED_EXIT":
            return format_html(
                '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #FDE68A; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "⏸️ ABANDONED / EXIT",
            )
        elif obj.is_matched or obj.status == "VERIFIED_MATCH":
            return format_html(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "✓ VERIFIED MATCH",
            )
        return format_html(
            '<span style="background: #FEE2E2; color: #B91C1C; border: 1px solid #FECACA; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            "⚠️ UNMATCHED / FLAGGED",
        )

    status_tag.short_description = "Validation Status"

    def funnel_stage_badge(self, obj):
        if obj.cancelled_stage:
            return format_html(
                '<span style="background: #F1F5F9; color: #475569; border: 1px solid #CBD5E1; padding: 2px 7px; border-radius: 6px; font-weight: 700; font-size: 0.7rem;">{}</span>',
                obj.cancelled_stage,
            )
        return format_html(
            '<span style="background: #ECFDF5; color: #059669; border: 1px solid #A7F3D0; padding: 2px 7px; border-radius: 6px; font-weight: 700; font-size: 0.7rem;">{}</span>',
            "COMPLETED_FUNNEL",
        )

    funnel_stage_badge.short_description = "Funnel Progress / Exit Stage"

    def biometric_thumbnail(self, obj):
        if obj.biometric_front_photo:
            return format_html(
                '<img src="{}" style="width: 42px; height: 42px; object-fit: cover; border-radius: 6px; border: 1.5px solid #0284C7;" alt="Front Profile" />',
                obj.biometric_front_photo.url,
            )
        if not obj.camera_permission_granted:
            return format_html(
                '<span style="color: #EF4444; font-size: 0.72rem; font-weight: 800;">{}</span>',
                "🚫 BLOCKED",
            )
        return format_html(
            '<span style="color: #94A3B8; font-size: 0.72rem;">{}</span>',
            "No Snapshot",
        )

    biometric_thumbnail.short_description = "Front Snapshot"

    def biometric_preview(self, obj):
        photos = []
        if obj.biometric_front_photo:
            photos.append(f'<div style="text-align:center;"><img src="{obj.biometric_front_photo.url}" style="width:140px; height:140px; object-fit:cover; border-radius:8px; border:2px solid #06B6D4;"/><div style="font-size:0.75rem; color:#0284C7; font-weight:bold; margin-top:4px;">1. Straight Profile</div></div>')
        if obj.biometric_left_photo:
            photos.append(f'<div style="text-align:center;"><img src="{obj.biometric_left_photo.url}" style="width:140px; height:140px; object-fit:cover; border-radius:8px; border:2px solid #06B6D4;"/><div style="font-size:0.75rem; color:#0284C7; font-weight:bold; margin-top:4px;">2. Left Profile</div></div>')
        if obj.biometric_right_photo:
            photos.append(f'<div style="text-align:center;"><img src="{obj.biometric_right_photo.url}" style="width:140px; height:140px; object-fit:cover; border-radius:8px; border:2px solid #06B6D4;"/><div style="font-size:0.75rem; color:#0284C7; font-weight:bold; margin-top:4px;">3. Right Profile</div></div>')

        if photos:
            return format_html(
                '<div style="display:flex; gap:16px; margin:8px 0 14px; flex-wrap:wrap;">{}</div>',
                mark_safe("".join(photos))
            )
        return format_html(
            '<span style="color: #64748B; font-style: italic;">{}</span>',
            "No 3-angle biometric snapshots available for this audit record.",
        )

    biometric_preview.short_description = "3-Angle Biometric Capture Preview"

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(PlatformConfiguration)
class PlatformConfigurationAdmin(admin.ModelAdmin):
    list_display = (
        "config_summary",
        "ui_text_scale",
        "vpn_blocker_badge",
        "anti_inspect_badge",
        "dom_poison_badge",
        "required_questions_display",
        "unlock_fee_display",
        "annual_retainer_display",
        "active_modules_display",
        "updated_at",
    )
    list_editable = ("ui_text_scale",)
    list_display_links = ("config_summary",)
    fieldsets = (
        (
            "🛡️ Developer Security & Anti-Inspection Shield",
            {
                "fields": (
                    "ui_text_scale",
                    "security_block_vpn_enabled",
                    "security_anti_inspect_enabled",
                    "security_dom_poisoning_enabled",
                    "security_poison_density",
                ),
                "description": "Master Developer Controls: Toggle site-wide VPN/Proxy/Tor blocking, adjust global site text size, toggle client-side inspection lockout, or engage hardcore DOM memory-poisoning.",
            },
        ),
        (
            "Modular Vault Global Feature Switches (Active vs. Coming Soon)",
            {
                "fields": (
                    "module_policies_enabled",
                    "module_memories_enabled",
                    "module_family_tree_enabled",
                    "module_banks_enabled",
                    "module_investments_enabled",
                    "module_assets_enabled",
                    "module_wills_enabled",
                ),
                "description": "Check a module to activate it live across the platform.",
            },
        ),
        (
            "Statutory Identity & Two-Factor Verification",
            {
                "fields": ("required_security_questions",),
                "description": "Set the exact number of security recovery keys citizens must select and answer.",
            },
        ),
        (
            "Statutory Fees (Unlock & Registration)",
            {
                "fields": (
                    "unlock_fee",
                    "registration_fee",
                ),
                "description": "Statutory fees collected via Paystack.",
            },
        ),
        (
            "Subscriber Retainer Pricing & Gateway",
            {
                "fields": (
                    "annual_subscription_fee",
                    "paystack_annual_plan_code",
                ),
                "description": "Annual digital estate vault retainer pricing and Paystack plan code.",
            },
        ),
    )

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)

        plan_code = (getattr(obj, "paystack_annual_plan_code", "") or "").strip()
        secret_key = (getattr(settings, "PAYSTACK_SECRET_KEY", "") or "").strip()
        sub_fee = getattr(obj, "annual_subscription_fee", None)

        if plan_code and secret_key and sub_fee:
            headers = {
                "Authorization": f"Bearer {secret_key}",
                "Content-Type": "application/json",
            }
            try:
                amount_pesewas = int(float(sub_fee) * 100)
                resp = requests.put(
                    f"https://api.paystack.co/plan/{plan_code}",
                    headers=headers,
                    json={
                        "amount": amount_pesewas,
                        "name": "Annual Vault Protection",
                    },
                    timeout=10,
                )
                data = resp.json()
                if resp.status_code == 200 and data.get("status"):
                    self.message_user(
                        request,
                        f"✓ Live Paystack Sync Successful: Plan {plan_code} updated to GHS {float(sub_fee):.2f}."
                    )
                else:
                    err_msg = data.get("message", "Paystack rejected plan update")
                    self.message_user(
                        request,
                        f"⚠️ Saved in Django database, but Paystack remote sync failed: {err_msg}",
                        level="WARNING",
                    )
            except Exception as e:
                self.message_user(
                    request,
                    f"⚠️ Saved in Django database, but Paystack network sync timed out: {str(e)}",
                    level="WARNING",
                )

    def get_readonly_fields(self, request, obj=None):
        readonly = list(super().get_readonly_fields(request, obj))
        if not is_master_key_holder(request.user):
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

    def anti_inspect_badge(self, obj):
        if getattr(obj, "security_anti_inspect_enabled", True):
            return format_html(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "🔒 SHIELD ACTIVE"
            )
        return format_html(
            '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #FDE68A; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            "🛠️ DEV INSPECT ALLOWED"
        )
    anti_inspect_badge.short_description = "Anti-Inspect Status"

    def dom_poison_badge(self, obj):
        if getattr(obj, "security_dom_poisoning_enabled", True):
            density = getattr(obj, "security_poison_density", 30)
            return format_html(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">☠️ POISON ACTIVE ({}x)</span>',
                density,
            )
        return mark_safe(
            '<span style="background: #F1F5F9; color: #64748B; border: 1px solid #CBD5E1; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">OFF</span>'
        )
    dom_poison_badge.short_description = "DOM Poison Trap"

    def config_summary(self, obj):
        return "Global Platform Monetization Settings"
    config_summary.short_description = "Configuration Instance"

    def required_questions_display(self, obj):
        count = getattr(obj, "required_security_questions", 3)
        return format_html(
            '<span style="background: #E0F2FE; color: #0284C7; border: 1px solid #38BDF8; padding: 3px 10px; border-radius: 6px; font-weight: 800; font-size: 0.78rem;">🔐 {} Questions Required</span>',
            count,
        )
    required_questions_display.short_description = "Security Keys Count"

    def unlock_fee_display(self, obj):
        raw_fee = getattr(obj, "unlock_fee", None)
        try:
            val = float(raw_fee) if raw_fee is not None else 0.0
            fee_str = f"{val:.2f}"
            pesewas = getattr(obj, "unlock_fee_pesewas", int(val * 100))
        except (ValueError, TypeError):
            fee_str = str(raw_fee or "0.00")
            pesewas = 0
        return format_html(
            '<strong style="color: #0284C7; font-size: 0.95rem;">GHS {}</strong> <span style="font-family: monospace; color: #64748B; font-size: 0.75rem;">({} pesewas)</span>',
            fee_str,
            pesewas,
        )
    unlock_fee_display.short_description = "Unlock Fee"

    def annual_retainer_display(self, obj):
        raw_annual = getattr(obj, "annual_subscription_fee", None)
        try:
            val = float(raw_annual) if raw_annual is not None else 0.0
            annual_str = f"{val:.2f}"
        except (ValueError, TypeError):
            annual_str = str(raw_annual or "0.00")
        plan_code = getattr(obj, "paystack_annual_plan_code", "") or "No Plan"
        return format_html(
            '<strong style="color: #059669; font-size: 0.95rem;">GHS {}</strong> <span style="font-family: monospace; color: #64748B; font-size: 0.75rem;">[{}]</span>',
            annual_str,
            plan_code,
        )
    annual_retainer_display.short_description = "Annual Retainer"

    def active_modules_display(self, obj):
        module_fields = [
            "module_policies_enabled",
            "module_memories_enabled",
            "module_family_tree_enabled",
            "module_banks_enabled",
            "module_investments_enabled",
            "module_assets_enabled",
            "module_wills_enabled",
        ]
        active_count = sum(1 for m in module_fields if getattr(obj, m, False))
        return format_html(
            '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.75rem;">{} of 7 Active</span>',
            active_count,
        )
    active_modules_display.short_description = "Live Modules"

    def has_add_permission(self, request):
        if PlatformConfiguration.objects.exists():
            return False
        return super().has_add_permission(request)

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(UserSubscription)
class UserSubscriptionAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "tier_badge",
        "billing_cycle",
        "status_badge",
        "amount_paid_display",
        "current_period_end",
        "auto_renew",
    )
    list_filter = (
        "status",
        "tier",
        "billing_cycle",
        "auto_renew",
        "created_at",
    )
    search_fields = (
        "user__username",
        "user__email",
        "user__ghana_card_number",
        "paystack_customer_code",
        "paystack_subscription_code",
        "paystack_plan_code",
    )
    readonly_fields = (
        "created_at",
        "updated_at",
    )
    fieldsets = (
        (
            "Subscriber & Plan Tier",
            {
                "fields": (
                    "user",
                    "tier",
                    "billing_cycle",
                    "status",
                    "auto_renew",
                )
            },
        ),
        (
            "Billing Schedule & Telemetry",
            {
                "fields": (
                    "amount_paid",
                    "current_period_start",
                    "current_period_end",
                )
            },
        ),
        (
            "Paystack Subscription Identifiers",
            {
                "fields": (
                    "paystack_customer_code",
                    "paystack_plan_code",
                    "paystack_subscription_code",
                    "paystack_authorization_code",
                    "paystack_email_token",
                )
            },
        ),
        (
            "System Timestamps",
            {
                "fields": (
                    "created_at",
                    "updated_at",
                )
            },
        ),
    )

    def tier_badge(self, obj):
        return format_html(
            '<span style="background: #E0F2FE; color: #0369A1; border: 1px solid #BAE6FD; padding: 2px 7px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            obj.get_tier_display()
        )
    tier_badge.short_description = "Tier"

    def status_badge(self, obj):
        if obj.is_valid:
            return format_html(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #BBF7D0; padding: 2px 7px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "✓ ACTIVE"
            )
        return format_html(
            '<span style="background: #FEE2E2; color: #B91C1C; border: 1px solid #FECACA; padding: 2px 7px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            obj.get_status_display()
        )
    status_badge.short_description = "Status"

    def amount_paid_display(self, obj):
        return f"GHS {obj.amount_paid:.2f}"
    amount_paid_display.short_description = "Amount Paid"


@admin.register(ContactInquiry)
class ContactInquiryAdmin(admin.ModelAdmin):
    list_display = (
        "created_at",
        "status_badge",
        "incident_badge",
        "linked_lockout_link",
        "full_name",
        "email",
        "phone",
        "category_badge",
    )
    list_filter = (
        "status",
        "category",
        "created_at",
    )
    search_fields = (
        "incident_id",
        "full_name",
        "email",
        "phone",
        "message",
        "admin_notes",
    )
    readonly_fields = (
        "incident_id",
        "linked_lockout_link",
        "created_at",
        "updated_at",
    )
    fieldsets = (
        (
            "Security Trace & Incident Reference",
            {
                "fields": (
                    "incident_id",
                    "linked_lockout_link",
                )
            },
        ),
        (
            "Claimant / Inquirer Identity",
            {
                "fields": (
                    "full_name",
                    "email",
                    "phone",
                )
            },
        ),
        (
            "Inquiry Details",
            {
                "fields": (
                    "category",
                    "message",
                )
            },
        ),
        (
            "Desk Status & Resolution Notes",
            {
                "fields": (
                    "status",
                    "admin_notes",
                )
            },
        ),
        (
            "Timestamps",
            {
                "fields": (
                    "created_at",
                    "updated_at",
                )
            },
        ),
    )

    def incident_badge(self, obj):
        if obj.incident_id:
            return format_html(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; font-family: monospace; padding: 2px 8px; border-radius: 6px; font-weight: 900; font-size: 0.72rem; white-space: nowrap;">🚨 {}</span>',
                obj.incident_id,
            )
        return mark_safe('<span style="color: #94A3B8;">--</span>')
    incident_badge.short_description = "Incident ID"

    def linked_lockout_link(self, obj):
        if not obj or not obj.incident_id:
            return mark_safe('<span style="color: #94A3B8;">--</span>')
        lock = DeviceLockout.objects.filter(incident_id=obj.incident_id).first()
        if lock:
            return format_html(
                '<a href="/admin/vault/devicelockout/{}/change/" style="background: #0F172A; color: #38BDF8; border: 1px solid #06B6D4; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; text-decoration: none; white-space: nowrap;">🔎 Trace ({}) ➔</a>',
                lock.id,
                lock.ip_address or "Device",
            )
        return mark_safe('<span style="color: #64748B; font-size: 0.72rem;">Cleared / Archived</span>')
    linked_lockout_link.short_description = "Lockout Dossier"

    def status_badge(self, obj):
        if obj.status == "NEW":
            return format_html(
                '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "● NEW / UNREAD"
            )
        elif obj.status == "IN_REVIEW":
            return format_html(
                '<span style="background: #FEF3C7; color: #D97706; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "⏳ IN REVIEW"
            )
        return format_html(
            '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #10B981; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            "✓ RESOLVED"
        )
    status_badge.short_description = "Desk Status"

    def category_badge(self, obj):
        if obj.category == "SECURITY_LOCKOUT":
            return format_html(
                '<span style="background: #FEE2E2; color: #991B1B; border: 1px solid #FCA5A5; padding: 2px 7px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">🔒 {}</span>',
                obj.get_category_display()
            )
        return format_html(
            '<span style="background: #E0F2FE; color: #0369A1; border: 1px solid #BAE6FD; padding: 2px 7px; border-radius: 6px; font-weight: 700; font-size: 0.72rem;">{}</span>',
            obj.get_category_display()
        )
    category_badge.short_description = "Category"


@admin.register(SecurityQuestion)
class SecurityQuestionAdmin(admin.ModelAdmin):
    list_display = (
        "display_order",
        "question_text",
        "is_active",
        "total_answered_users",
        "created_at",
    )
    list_display_links = ("question_text",)
    list_editable = ("display_order", "is_active")
    list_filter = ("is_active", "created_at")
    search_fields = ("question_text",)
    ordering = ("display_order", "id")

    def total_answered_users(self, obj):
        count = obj.answered_by_users.count()
        return format_html(
            '<span style="background: #E0F2FE; color: #0369A1; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.75rem;">{} citizens</span>',
            count,
        )
    total_answered_users.short_description = "Citizens Using"

    def changelist_view(self, request, extra_context=None):
        if not SecurityQuestion.objects.exists():
            SecurityQuestion.seed_default_questions()
        return super().changelist_view(request, extra_context=extra_context)


@admin.register(UserSecurityAnswer)
class UserSecurityAnswerAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "question",
        "answer",
        "updated_at",
    )
    search_fields = (
        "user__username",
        "user__email",
        "user__ghana_card_number",
        "question__question_text",
        "answer",
    )
    list_filter = ("question", "created_at")
    raw_id_fields = ("user",)


@admin.register(MilestonePrompt)
class MilestonePromptAdmin(admin.ModelAdmin):
    list_display = (
        "title",
        "category",
        "status_badge",
        "suggested_by",
        "is_active",
        "display_order",
        "created_at",
    )
    list_display_links = ("title",)
    list_editable = ("is_active", "display_order")
    list_filter = ("status", "category", "is_active", "created_at")
    search_fields = ("title", "suggested_by__username")
    actions = ["approve_prompts", "reject_prompts"]

    def status_badge(self, obj):
        if obj.status == "APPROVED":
            return format_html(
                '<span style="background: #DCFCE7; color: #16A34A; border: 1px solid #10B981; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "✓ APPROVED"
            )
        elif obj.status == "PENDING_REVIEW":
            return format_html(
                '<span style="background: #FEF3C7; color: #D97706; border: 1px solid #F59E0B; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
                "⏳ PENDING REVIEW"
            )
        return format_html(
            '<span style="background: #FEE2E2; color: #DC2626; border: 1px solid #EF4444; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">{}</span>',
            "✕ REJECTED"
        )
    status_badge.short_description = "Status"

    @admin.action(description="Approve selected milestone prompts for citizen dashboards")
    def approve_prompts(self, request, queryset):
        rows = queryset.update(status="APPROVED", is_active=True)
        self.message_user(request, f"{rows} milestone prompt(s) approved and pushed to citizen dashboards.")

    @admin.action(description="Reject selected milestone prompts")
    def reject_prompts(self, request, queryset):
        rows = queryset.update(status="REJECTED")
        self.message_user(request, f"{rows} milestone prompt(s) marked as rejected.")


@admin.register(CitizenMemory)
class CitizenMemoryAdmin(admin.ModelAdmin):
    list_display = (
        "user",
        "prompt",
        "photo_thumbnail",
        "approximate_year_or_era",
        "is_flagged",
        "created_at",
    )
    list_filter = ("is_flagged", "prompt__category", "created_at")
    search_fields = (
        "user__username",
        "user__email",
        "user__ghana_card_number",
        "prompt__title",
        "story_or_answer",
    )
    raw_id_fields = ("user", "prompt")
    actions = ["flag_prohibited_memories", "unflag_memories", "ban_violators"]

    def photo_thumbnail(self, obj):
        if obj.photo:
            return format_html(
                '<a href="{}" target="_blank"><img src="{}" style="width: 45px; height: 45px; object-fit: cover; border-radius: 8px; border: 1.5px solid #06B6D4;" /></a>',
                obj.photo.url,
                obj.photo.url,
            )
        return format_html('<span style="color: #94A3B8; font-size: 0.72rem;">{}</span>', "Text Only")
    photo_thumbnail.short_description = "Keepsake Photo"

    @admin.action(description="Flag selected memories for content review")
    def flag_prohibited_memories(self, request, queryset):
        rows = queryset.update(is_flagged=True)
        self.message_user(request, f"{rows} keepsake record(s) flagged for review.")

    @admin.action(description="Clear flag from selected memories")
    def unflag_memories(self, request, queryset):
        rows = queryset.update(is_flagged=False)
        self.message_user(request, f"{rows} keepsake record(s) unflagged.")

    @admin.action(description="Revoke & Ban Policyholders of selected memories (Violations)")
    def ban_violators(self, request, queryset):
        user_ids = queryset.values_list("user_id", flat=True).distinct()
        banned = CustomUser.objects.filter(id__in=user_ids).update(is_active=False)
        self.message_user(request, f"{banned} user account(s) permanently suspended for prohibited content.")


@admin.register(FamilyMember)
class FamilyMemberAdmin(admin.ModelAdmin):
    list_display = (
        "full_name",
        "relationship",
        "user",
        "birth_year",
        "birth_place",
        "photo_thumbnail",
        "created_at",
    )
    list_filter = ("relationship", "created_at")
    search_fields = (
        "full_name",
        "maiden_name",
        "birth_place",
        "user__username",
        "user__ghana_card_number",
    )
    raw_id_fields = ("user", "linked_emergency_contact")

    def photo_thumbnail(self, obj):
        if obj.photo:
            return format_html(
                '<a href="{}" target="_blank"><img src="{}" style="width: 40px; height: 40px; object-fit: cover; border-radius: 50%; border: 1.5px solid #0284C7;" /></a>',
                obj.photo.url,
                obj.photo.url,
            )
        return format_html('<span style="color: #94A3B8; font-size: 0.72rem;">{}</span>', "No Portrait")
    photo_thumbnail.short_description = "Portrait"


@admin.register(DeviceLockout)
class DeviceLockoutAdmin(admin.ModelAdmin):
    list_display = (
        "incident_id",
        "ip_address",
        "location_and_map",
        "geo_isp",
        "lock_state_badge",
        "callback_contact",
        "possible_known_identity",
        "updated_at",
    )
    list_filter = ("is_permanently_locked", "honeypot_triggered", "timezone_spoof_suspected", "geo_country", "updated_at")
    search_fields = (
        "incident_id",
        "ip_address",
        "device_hash",
        "hardware_hash",
        "last_target_identifier",
        "geo_city",
        "geo_isp",
        "possible_known_identity",
        "callback_phone",
        "callback_email",
    )
    readonly_fields = (
        "incident_id",
        "device_hash",
        "hardware_hash",
        "ip_address",
        "geo_country",
        "geo_region",
        "geo_city",
        "geo_isp",
        "geo_asn",
        "geo_lat",
        "geo_lon",
        "client_timezone",
        "timezone_spoof_suspected",
        "honeypot_triggered",
        "possible_known_identity",
        "callback_phone",
        "callback_email",
        "user_agent",
        "last_target_identifier",
        "last_failed_attempt_at",
        "created_at",
        "updated_at",
    )
    actions = ["clear_selected_device_lockouts"]

    def location_and_map(self, obj):
        loc = obj.geo_location_display
        spoof = " 🚨SPOOF" if obj.timezone_spoof_suspected else ""
        if obj.maps_url:
            return format_html(
                '{} <a href="{}" target="_blank" style="color:#0284C7;font-weight:800;text-decoration:none;">📍Map</a><span style="color:#DC2626;font-weight:800;">{}</span>',
                loc,
                obj.maps_url,
                spoof,
            )
        return format_html('{}<span style="color:#DC2626;font-weight:800;">{}</span>', loc, spoof)
    location_and_map.short_description = "Traced Location"

    def callback_contact(self, obj):
        if obj.callback_phone or obj.callback_email:
            return format_html(
                '<span style="color:#0284C7;font-weight:700;">{} | {}</span>',
                obj.callback_phone or "--",
                obj.callback_email or "--",
            )
        return mark_safe('<span style="color:#94A3B8;">--</span>')
    callback_contact.short_description = "Modal Contact"

    def lock_state_badge(self, obj):
        now = timezone.now()
        if obj.honeypot_triggered:
            return mark_safe(
                '<span style="background: #7F1D1D; color: #FFFFFF; padding: 2px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem;">🍯 BOT BAN</span>'
            )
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
        if not is_master_key_holder(request.user):
            actions.pop("clear_selected_device_lockouts", None)
        return actions

    @admin.action(description="🔓 Unblock & Delete Selected Device Lockouts (Master Key Holder Only)")
    def clear_selected_device_lockouts(self, request, queryset):
        if not is_master_key_holder(request.user):
            self.message_user(request, "Strictly Master Key Holder (Wolf) clearance required.", level=messages.ERROR)
            return
        count = queryset.count()
        queryset.delete()
        self.message_user(request, f"✅ Unblocked and cleared {count} device-specific lockout record(s).")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return is_master_key_holder(request.user)

    def has_delete_permission(self, request, obj=None):
        return is_master_key_holder(request.user)


@admin.register(LoginSecurityLog)
class LoginSecurityLogAdmin(admin.ModelAdmin):
    list_display = (
        "created_at",
        "incident_id",
        "portal_source",
        "target_display",
        "action_badge",
        "ip_address",
        "geo_location",
        "geo_isp",
        "possible_known_identity",
    )
    list_filter = ("portal_source", "failure_stage", "honeypot_triggered", "timezone_spoof_suspected", "is_known_device", "resulting_action", "created_at")
    search_fields = (
        "incident_id",
        "identifier_entered",
        "ip_address",
        "device_hash",
        "hardware_hash",
        "geo_location",
        "geo_isp",
        "possible_known_identity",
        "callback_phone",
        "callback_email",
        "user__username",
        "user__ghana_card_number",
    )
    readonly_fields = (
        "incident_id",
        "portal_source",
        "user",
        "identifier_entered",
        "ip_address",
        "device_hash",
        "hardware_hash",
        "user_agent",
        "failure_stage",
        "is_known_device",
        "resulting_action",
        "honeypot_triggered",
        "geo_location",
        "geo_isp",
        "geo_coords",
        "client_timezone",
        "timezone_spoof_suspected",
        "possible_known_identity",
        "callback_phone",
        "callback_email",
        "created_at",
    )

    def target_display(self, obj):
        if obj.user:
            return format_html("<strong>@{}</strong>", obj.user.username)
        return format_html('<span style="color: #64748B;">(Unmatched) {}</span>', obj.identifier_entered or "--")
    target_display.short_description = "Target / Typed"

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

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return is_master_key_holder(request.user)


@admin.register(IPReputationCache)
class IPReputationCacheAdmin(admin.ModelAdmin):
    list_display = (
        "ip_address",
        "verdict_badge",
        "city_name",
        "country_name",
        "isp_name",
        "provider_type",
        "checked_at",
    )
    list_filter = ("is_vpn_or_proxy", "provider_type", "country_code", "checked_at")
    search_fields = ("ip_address", "provider_type", "country_code", "country_name", "city_name", "isp_name")
    readonly_fields = (
        "ip_address", "is_vpn_or_proxy", "provider_type", "country_code",
        "country_name", "region_name", "city_name", "isp_name", "asn",
        "latitude", "longitude", "ip_timezone", "checked_at",
    )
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
        if not is_master_key_holder(request.user):
            actions.pop("purge_cached_ips", None)
        return actions

    @admin.action(description="🔄 Purge Selected IP Verdicts (Master Key Holder Only)")
    def purge_cached_ips(self, request, queryset):
        if not is_master_key_holder(request.user):
            self.message_user(request, "Strictly Master Key Holder (Wolf) clearance required.", level=messages.ERROR)
            return
        count = queryset.count()
        queryset.delete()
        self.message_user(request, f"✅ Purged {count} cached IP verdict(s) for fresh lookup.")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return is_master_key_holder(request.user)

    def has_delete_permission(self, request, obj=None):
        return is_master_key_holder(request.user)
