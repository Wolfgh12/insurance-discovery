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
    if "is_team_verified" in content:
        print("✅ vault/models.py already has is_team_verified.")
        return

    old_block = """    is_active = models.BooleanField(
        default=True,
        help_text="Designates whether this claimant docket remains active and accessible."
    )
    unlocked_at = models.DateTimeField(auto_now_add=True)"""

    new_block = """    is_active = models.BooleanField(
        default=True,
        help_text="Designates whether this claimant docket remains active and accessible."
    )
    is_team_verified = models.BooleanField(
        default=False,
        verbose_name="Team Verified & Released",
        help_text="Locked by default. Lead Admin or Django Admin must check this after final verification checks to release estate details to the claimant."
    )
    verified_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="Timestamp when the compliance team approved and released the estate dossier."
    )
    verified_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approved_claimant_grants",
        help_text="Administrator who approved and released estate access."
    )
    unlocked_at = models.DateTimeField(auto_now_add=True)"""

    if old_block not in content:
        raise RuntimeError("Could not locate ClaimantAccessGrant fields in vault/models.py")

    content = content.replace(old_block, new_block, 1)
    content = content.replace(
        'return f"Grant {self.access_token[:8]}... - {holder_name} to {self.claimant_name or self.claimant_email or \'Claimant\'}"',
        'state = "RELEASED" if self.is_team_verified else "PENDING REVIEW"\n        return f"Grant {self.access_token[:8]}... [{state}] - {holder_name} to {self.claimant_name or self.claimant_email or \'Claimant\'}"',
        1,
    )
    write_utf8(path, content)
    print("✅ Patched vault/models.py: added is_team_verified, verified_at, verified_by.")


def patch_urls():
    path = os.path.join("vault", "urls.py")
    content = read_norm(path)
    if "toggle_claimant_grant_verification" in content:
        print("✅ vault/urls.py already has toggle_claimant_grant_verification route.")
        return

    anchor = "path('portal/policies/<int:policy_id>/update-status/', views.update_policy_status_view, name='update_policy_status'),"
    if anchor not in content:
        raise RuntimeError("Could not locate policy status URL anchor in vault/urls.py")

    content = content.replace(
        anchor,
        anchor + "\n    path('portal/claimants/<int:grant_id>/toggle-verification/', views.toggle_claimant_grant_verification_view, name='toggle_claimant_grant_verification'),",
        1,
    )
    write_utf8(path, content)
    print("✅ Patched vault/urls.py: added Lead Admin release route.")


def patch_views():
    path = os.path.join("vault", "views.py")
    content = read_norm(path)

    # 1. Patch verify_unlock_view to lock grant & strip unlocked_data from JSON response
    if "'is_team_verified': False" not in content:
        old_defaults = """                'access_token': access_token,
                'is_active': True,
            },"""
        new_defaults = """                'access_token': access_token,
                'is_active': True,
                'is_team_verified': False,
                'verified_at': None,
                'verified_by': None,
            },"""
        if old_defaults not in content:
            raise RuntimeError("Could not locate ClaimantAccessGrant defaults in verify_unlock_view")
        content = content.replace(old_defaults, new_defaults, 1)

        unlocked_json_pattern = re.compile(
            r"    return JsonResponse\(\{\s*'status': 'success',\s*'access_token': access_token,.*?'unlocked_data': \{.*?\},\s*\}\)",
            re.DOTALL,
        )
        new_json_return = """    return JsonResponse({
        'status': 'success',
        'is_team_verified': False,
        'access_token': access_token,
        'access_url': f"/claimant/vault/{access_token}/",
        'credentials': {
            'username': claimant_username,
            'temporary_password': temp_password,
            'is_existing_account': False,
            'claimant_email': claimant_email,
        },
    })"""
        content, c_json = unlocked_json_pattern.subn(lambda _: new_json_return, content, count=1)
        if c_json == 0:
            raise RuntimeError("Could not locate verify_unlock_view JsonResponse block in vault/views.py")

    # 2. Patch claimant_vault_view & add toggle_claimant_grant_verification_view
    if "def toggle_claimant_grant_verification_view" not in content:
        new_vault_views = """def claimant_vault_view(request, access_token):
    \"\"\"
    Dedicated read-only private dashboard. Holds all sensitive estate records
    strictly locked until Lead Admin or Django Admin sets is_team_verified=True.
    \"\"\"
    grant_record = ClaimantAccessGrant.objects.filter(access_token=access_token, is_active=True).first()
    grant_data = request.session.get(f'claimant_vault_{access_token}')

    if not grant_data and not grant_record:
        messages.error(request, "Access session expired or invalid. Please authenticate to open your vault.")
        return redirect('vault:claimant_login')

    if grant_record and not grant_record.is_active:
        messages.error(
            request,
            "This estate docket has been formally closed or archived. Please contact support if you need assistance."
        )
        return redirect('vault:claimant_login')

    grant_dict = {
        'grant_id': grant_record.id if grant_record else None,
        'policyholder_id': grant_record.policyholder_id if grant_record else None,
        'policy_id': grant_record.policy_id if grant_record else None,
        'reference': grant_record.payment_reference if grant_record else '',
        'claimant_username': grant_record.claimant_user.username if (grant_record and grant_record.claimant_user) else '',
        'claimant_name': grant_record.claimant_name if grant_record else '',
        'relationship': grant_record.relationship_to_deceased if grant_record else '',
        'claimant_phone': grant_record.claimant_phone if grant_record else '',
        'claimant_ghana_card': grant_record.claimant_ghana_card if grant_record else '',
        'permanent_address': grant_record.permanent_address if grant_record else '',
        'claimant_email': grant_record.claimant_email if grant_record else '',
    }
    if grant_data and isinstance(grant_data, dict):
        grant_dict.update(grant_data)

    request.session[f'claimant_vault_{access_token}'] = grant_dict
    request.session['active_claimant_token'] = access_token

    if not request.user.is_authenticated and grant_record and grant_record.claimant_user:
        login(request, grant_record.claimant_user)

    platform_config = PlatformConfiguration.get_solo()
    is_team_verified = bool(grant_record and grant_record.is_team_verified)

    # Hard Server-Side Hold: Zero sensitive estate details leave the server while pending review
    if not is_team_verified:
        context = {
            'access_token': access_token,
            'is_team_verified': False,
            'grant': grant_dict,
            'grant_record': grant_record,
            'all_grants': [],
            'total_unlocked_estates': 0,
            'platform_config': platform_config,
            'policyholder': None,
            'policy': None,
            'claims': [],
            'claim_q': '',
            'claim_status': '',
            'emergency_contacts': [],
            'assets': [],
            'documents': [],
            'bank_accounts': [],
            'investments': [],
            'audit_log': None,
        }
        return render(request, 'claimant_vault.html', context)

    policyholder_id = grant_dict['policyholder_id']
    policy_id = grant_dict['policy_id']

    policyholder = get_object_or_404(CustomUser, id=policyholder_id)
    policy = get_object_or_404(PolicyRecord.objects.select_related('insurer'), id=policy_id)

    audit_log = ClaimSecurityAuditLog.objects.filter(
        policy=policy,
        is_matched=True
    ).order_by('-created_at').first()

    emergency_contacts = EmergencyContact.objects.filter(user=policyholder)
    assets = AssetRecord.objects.filter(user=policyholder)
    documents = EstateDocument.objects.filter(user=policyholder)
    bank_accounts = BankAccount.objects.filter(user=policyholder, is_active=True)
    investments = InvestmentHolding.objects.filter(user=policyholder, is_active=True)

    claim_q = request.GET.get('claim_q', '').strip()
    claim_status = request.GET.get('claim_status', '').strip()

    claims = policy.claims.all()
    if claim_q:
        claims = claims.filter(
            Q(claim_reference__icontains=claim_q)
            | Q(claim_type__icontains=claim_q)
            | Q(insurer_notes__icontains=claim_q)
        )
    if claim_status and claim_status != 'ALL':
        if claim_status == 'PENDING':
            claims = claims.filter(status__in=['PENDING_REVIEW', 'DOCS_VERIFIED'])
        else:
            claims = claims.filter(status=claim_status)

    claimant_owner = grant_record.claimant_user if grant_record else None
    if claimant_owner:
        all_grants = ClaimantAccessGrant.objects.filter(
            claimant_user=claimant_owner,
            is_active=True,
            is_team_verified=True
        ).select_related('policy', 'policy__insurer', 'policyholder').order_by('-unlocked_at')
    else:
        all_grants = ClaimantAccessGrant.objects.filter(id=grant_record.id) if grant_record else ClaimantAccessGrant.objects.none()

    context = {
        'access_token': access_token,
        'is_team_verified': True,
        'grant': grant_dict,
        'grant_record': grant_record,
        'all_grants': all_grants,
        'total_unlocked_estates': all_grants.count(),
        'platform_config': platform_config,
        'policyholder': policyholder,
        'policy': policy,
        'claims': claims,
        'claim_q': claim_q,
        'claim_status': claim_status,
        'emergency_contacts': emergency_contacts,
        'assets': assets,
        'documents': documents,
        'bank_accounts': bank_accounts,
        'investments': investments,
        'audit_log': audit_log,
    }
    return render(request, 'claimant_vault.html', context)


@login_required
@lead_admin_required
def toggle_claimant_grant_verification_view(request, grant_id):
    \"\"\"
    Lead Admin release switch: approves & releases locked estate details to a
    verified claimant, or re-locks the dossier back into pending team review.
    \"\"\"
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    grant = get_object_or_404(ClaimantAccessGrant, id=grant_id)
    decision = (request.POST.get('decision') or 'approve').strip().lower()

    if decision == 'approve':
        grant.is_team_verified = True
        grant.verified_at = timezone.now()
        grant.verified_by = request.user
        grant.save(update_fields=['is_team_verified', 'verified_at', 'verified_by'])
        messages.success(
            request,
            f"Final verification approved: Estate details released to {grant.claimant_name or grant.payment_reference}."
        )
    else:
        grant.is_team_verified = False
        grant.verified_at = None
        grant.verified_by = None
        grant.save(update_fields=['is_team_verified', 'verified_at', 'verified_by'])
        messages.warning(
            request,
            f"Vault access re-locked: {grant.claimant_name or grant.payment_reference} is back under Final Verification Hold."
        )

    return redirect(request.META.get('HTTP_REFERER', 'vault:lead_admin_dashboard'))


"""
        cv_pattern = re.compile(
            r"def claimant_vault_view\(request, access_token\):.*?(?=def signup_view\(request\):)",
            re.DOTALL,
        )
        content, c_cv = cv_pattern.subn(lambda _: new_vault_views, content, count=1)
        if c_cv == 0:
            raise RuntimeError("Could not locate claimant_vault_view in vault/views.py")

    write_utf8(path, content)
    print("✅ Patched vault/views.py: enforced server-side verification hold & added Lead Admin release view.")


def patch_admin():
    path = os.path.join("vault", "admin.py")
    content = read_norm(path)

    if "from django.utils import timezone" not in content:
        content = content.replace(
            "from django.utils.html import format_html",
            "from django.utils import timezone\nfrom django.utils.html import format_html",
            1,
        )

    if "approve_and_release_grants" not in content:
        new_admin_block = """@admin.register(ClaimantAccessGrant)
class ClaimantAccessGrantAdmin(admin.ModelAdmin):
    list_display = (
        "payment_reference",
        "team_verification_badge",
        "is_team_verified",
        "claimant_name",
        "relationship_to_deceased",
        "policyholder",
        "policy",
        "is_active",
        "unlocked_at",
        "vault_direct_link",
    )
    list_editable = ("is_team_verified",)
    list_filter = ("is_team_verified", "is_active", "unlocked_at")
    search_fields = (
        "payment_reference",
        "access_token",
        "claimant_name",
        "claimant_email",
        "claimant_ghana_card",
        "policyholder__username",
    )
    readonly_fields = ("access_token", "payment_reference", "unlocked_at", "verified_at", "verified_by", "vault_direct_link")
    actions = ["approve_and_release_grants", "relock_grants_for_review"]

    fieldsets = (
        (
            "🛡️ Team Final Verification & Release Control",
            {
                "fields": (
                    "is_team_verified",
                    "verified_by",
                    "verified_at",
                ),
                "description": "Estate records stay strictly locked behind a 'Final Verification Checks' screen until checked and saved here (or approved from Lead Admin).",
            },
        ),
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

    def team_verification_badge(self, obj):
        if obj.is_team_verified:
            return mark_safe(
                '<span style="background: #DCFCE7; color: #15803D; border: 1px solid #86EFAC; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">✓ RELEASED</span>'
            )
        return mark_safe(
            '<span style="background: #FEF3C7; color: #B45309; border: 1px solid #FDE68A; padding: 3px 8px; border-radius: 6px; font-weight: 800; font-size: 0.72rem; white-space: nowrap;">⏳ PENDING REVIEW</span>'
        )
    team_verification_badge.short_description = "Release State"

    @admin.action(description="✅ Approve & Release Estate Details to Selected Claimants")
    def approve_and_release_grants(self, request, queryset):
        rows = queryset.update(is_team_verified=True, verified_at=timezone.now(), verified_by=request.user)
        self.message_user(request, f"{rows} claimant dossier(s) verified and released.")

    @admin.action(description="🔒 Re-Lock Selected Dossiers (Pending Team Review)")
    def relock_grants_for_review(self, request, queryset):
        rows = queryset.update(is_team_verified=False, verified_at=None, verified_by=None)
        self.message_user(request, f"{rows} claimant dossier(s) placed back under Final Verification Hold.")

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

        if obj.is_team_verified and not obj.verified_at:
            obj.verified_at = timezone.now()
            obj.verified_by = request.user
        elif not obj.is_team_verified:
            obj.verified_at = None
            obj.verified_by = None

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


"""
        admin_pattern = re.compile(
            r"@admin\.register\(ClaimantAccessGrant\)\s*class ClaimantAccessGrantAdmin\(admin\.ModelAdmin\):.*?(?=@admin\.register\(ClaimSecurityAuditLog\))",
            re.DOTALL,
        )
        content, c_adm = admin_pattern.subn(lambda _: new_admin_block, content, count=1)
        if c_adm == 0:
            raise RuntimeError("Could not locate ClaimantAccessGrantAdmin in vault/admin.py")

    write_utf8(path, content)
    print("✅ Patched vault/admin.py: added live release toggle, badge & bulk actions.")


def patch_lead_dashboard():
    path = os.path.join("templates", "admin", "lead_dashboard.html")
    content = read_norm(path)
    if "toggle_claimant_grant_verification" in content:
        print("✅ templates/admin/lead_dashboard.html already has Team Release Control.")
        return

    old_thead = """              <th>Payment Reference</th>
              <th>Claimant Name</th>"""
    new_thead = """              <th>Payment Reference</th>
              <th>Team Release Control</th>
              <th>Claimant Name</th>"""
    if old_thead not in content:
        raise RuntimeError("Could not locate Next-of-Kin Grants table header in lead_dashboard.html")
    content = content.replace(old_thead, new_thead, 1)
    content = content.replace("<th>Unlocked Timestamp</th>", "<th>Submitted At</th>", 1)

    old_cell_anchor = """                    🧾 {{ grant.payment_reference }}
                  </button>
                </td>
                <td>
                  <div style="font-weight: 800; color: #0F172A;">{{ grant.claimant_name }}</div>"""

    new_cell_block = """                    🧾 {{ grant.payment_reference }}
                  </button>
                </td>
                <td>
                  {% if grant.is_team_verified %}
                    <div style="display: flex; flex-direction: column; gap: 5px; align-items: flex-start;">
                      <span class="badge-status badge-success">✓ Details Released</span>
                      <form method="POST" action="{% url 'vault:toggle_claimant_grant_verification' grant.id %}" style="margin: 0;">
                        {% csrf_token %}
                        <input type="hidden" name="decision" value="revoke">
                        <button type="submit" class="btn-action-sm" style="background: #FEE2E2; border-color: #FECACA; color: #991B1B; font-size: 0.7rem; padding: 3px 8px;">
                          🔒 Re-Lock
                        </button>
                      </form>
                    </div>
                  {% else %}
                    <div style="display: flex; flex-direction: column; gap: 5px; align-items: flex-start;">
                      <span class="badge-status badge-warning">⏳ Pending Team Check</span>
                      <form method="POST" action="{% url 'vault:toggle_claimant_grant_verification' grant.id %}" style="margin: 0;">
                        {% csrf_token %}
                        <input type="hidden" name="decision" value="approve">
                        <button type="submit" class="btn-action-sm" style="background: #059669; border-color: #059669; color: #ffffff; font-size: 0.72rem; font-weight: 800; padding: 4px 10px;">
                          ✅ Approve &amp; Release
                        </button>
                      </form>
                    </div>
                  {% endif %}
                </td>
                <td>
                  <div style="font-weight: 800; color: #0F172A;">{{ grant.claimant_name }}</div>"""

    if old_cell_anchor not in content:
        raise RuntimeError("Could not locate claimant grant row anchor in lead_dashboard.html")
    content = content.replace(old_cell_anchor, new_cell_block, 1)

    content = content.replace(
        '<td colspan="8" style="text-align: center; color: #94A3B8; padding: 2rem;">No verified next-of-kin access grants on record.</td>',
        '<td colspan="9" style="text-align: center; color: #94A3B8; padding: 2rem;">No verified next-of-kin access grants on record.</td>',
        1,
    )
    content = content.replace(
        '<tr id="claimants-no-match" style="display: none;">\n              <td colspan="8"',
        '<tr id="claimants-no-match" style="display: none;">\n              <td colspan="9"',
        1,
    )

    write_utf8(path, content)
    print("✅ Patched templates/admin/lead_dashboard.html: added 1-click Approve & Release / Re-Lock column.")


def patch_home_html():
    path = os.path.join("templates", "home.html")
    content = read_norm(path)
    if "Final Verification Hold" in content:
        print("✅ templates/home.html already has updated credential handover modal.")
        return

    new_modal = """<!-- Step 4: Credential Handover Overlay Modal -->
<div id="credential-modal-backdrop" class="handover-backdrop" style="display: none; position: fixed; inset: 0; background: rgba(2, 12, 27, 0.88); backdrop-filter: blur(8px); z-index: 99999; align-items: center; justify-content: center; padding: 1rem;">
  <div class="handover-modal" style="background: #0B192C; border: 2px solid #06B6D4; border-radius: 20px; max-width: 490px; padding: 2rem; color: #ffffff; box-shadow: 0 25px 60px rgba(0,0,0,0.8);">
    <div class="handover-header">
      <span class="handover-badge" style="background: rgba(245, 158, 11, 0.18); border: 1px solid #F59E0B; color: #FCD34D; font-size: 0.74rem; font-weight: 800; padding: 4px 10px; border-radius: 6px;">⏳ Keys Issued • Final Verification Hold</span>
      <h3 style="margin: 0.55rem 0 0.3rem; font-size: 1.25rem; font-weight: 900; color: #ffffff;">Access Keys Provisioned</h3>
      <p style="margin: 0; font-size: 0.82rem; color: #94a3b8; line-height: 1.5;">
        Save your dedicated login keys below. Your submission passed initial checks and is now paused while our team reviews your details for final verification before releasing the estate records.
      </p>
    </div>

    <div class="handover-body">
      <div class="credential-box" style="background: rgba(255,255,255,0.04); border: 1px dashed rgba(6, 182, 212, 0.4); border-radius: 12px; padding: 1.25rem; margin: 1.35rem 0; display: flex; flex-direction: column; gap: 0.75rem;">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: 0.8rem; color: #94A3B8; font-weight: 700;">Claimant Username:</span>
          <code id="handover-username" style="font-size: 0.95rem; color: #38BDF8; font-weight: 900; background: rgba(0,0,0,0.3); padding: 2px 8px; border-radius: 6px;">loading...</code>
        </div>
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="font-size: 0.8rem; color: #94A3B8; font-weight: 700;">Temporary Access Key:</span>
          <code id="handover-password" style="font-size: 0.95rem; color: #38BDF8; font-weight: 900; background: rgba(0,0,0,0.3); padding: 2px 8px; border-radius: 6px;">loading...</code>
        </div>
      </div>

      <a id="handover-dashboard-link" href="#" class="btn-enter-vault" style="background: linear-gradient(135deg, #0284c7 0%, #06b6d4 100%); color: #ffffff; font-size: 0.95rem; font-weight: 900; text-decoration: none; text-align: center; display: block; padding: 1rem; border-radius: 12px;">
        Open Private Vault Status ➔
      </a>
    </div>
  </div>
</div>
{% endblock %}"""

    pattern = re.compile(
        r"<!-- Step 4: Credential Handover Overlay Modal -->.*?\{%\s*endblock\s*%\}",
        re.DOTALL,
    )
    content, c_home = pattern.subn(lambda _: new_modal, content, count=1)
    if c_home == 0:
        raise RuntimeError("Could not locate Step 4 Credential Handover Modal in templates/home.html")

    write_utf8(path, content)
    print("✅ Patched templates/home.html: updated Step 4 modal copy for Final Verification Hold.")


def patch_claimant_vault_html():
    path = os.path.join("templates", "claimant_vault.html")
    content = read_norm(path)
    if "{% if not is_team_verified %}" in content:
        print("✅ templates/claimant_vault.html already has Final Verification Hold screen.")
        return

    # 1. Safe page title when policyholder is None
    content = re.sub(
        r"\{% block title %\}.*?\{% endblock %\}",
        "{% block title %}{% if is_team_verified %}Claimant Discovery Dossier | {{ policyholder.get_full_name|default:policyholder.username }}{% else %}Final Verification In Progress{% endif %} | InheritanceBox{% endblock %}",
        content,
        count=1,
    )

    # 2. Wrap content inside Final Verification Hold branch
    holding_screen = """{% block content %}
<div class="claimant-dossier-wrapper">
  {% if not is_team_verified %}
    <!-- Team Final Verification Hold Screen (All Estate Details Strictly Locked) -->
    <div class="top-action-bar">
      <div class="status-badge" style="background: #FEF3C7; border-color: #FDE68A; color: #B45309;">
        ⏳ Final Verification Checks In Progress
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap;">
        <button type="button" onclick="window.location.reload()" class="btn-bar-action">
          🔄 Check Approval Status
        </button>
        <form method="POST" action="{% url 'vault:logout' %}" style="margin: 0; display: inline-flex;">
          {% csrf_token %}
          <button type="submit" class="btn-bar-action" style="color: #DC2626; border-color: #FECACA;">
            Exit Vault 🔒
          </button>
        </form>
      </div>
    </div>

    <div class="dossier-sheet" style="text-align: center; padding: clamp(2rem, 5vw, 3.25rem) clamp(1.5rem, 4vw, 2.75rem); border: 2px solid #FDE68A;">
      <div style="width: 74px; height: 74px; margin: 0 auto 1.25rem; border-radius: 20px; background: #FFFBEB; border: 2px solid #F59E0B; display: flex; align-items: center; justify-content: center; font-size: 2.2rem; box-shadow: 0 10px 25px rgba(245, 158, 11, 0.16);">
        🛡️
      </div>

      <div style="display: inline-flex; align-items: center; gap: 6px; background: #FEF3C7; border: 1px solid #F59E0B; color: #92400E; font-size: 0.74rem; font-weight: 900; padding: 4px 12px; border-radius: 999px; text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 0.85rem;">
        Access Keys Active • Vault Locked Pending Compliance Release
      </div>

      <h1 style="font-size: clamp(1.45rem, 3.5vw, 1.95rem); font-weight: 900; color: var(--navy-primary); margin: 0 0 0.65rem; letter-spacing: -0.4px;">
        Final Verification Checks In Progress
      </h1>

      <p style="font-size: 0.94rem; color: var(--text-muted); max-width: 640px; margin: 0 auto 2rem; line-height: 1.65;">
        We have received your submission and your access keys are active. We are currently pausing to carefully go through your information, biometric capture, and submitted records for <strong style="color: var(--navy-primary);">final verification checks</strong> before releasing the estate details to your vault.
      </p>

      <!-- 3-Step Hold Progress Stepper -->
      <div class="claim-progress-box" style="text-align: left; max-width: 760px; margin: 0 auto 2rem; background: #F8FAFC;">
        <div class="progress-stepper">
          <div class="step-node completed">
            <div class="step-bubble">✓</div>
            <div class="step-title">1. Checks &amp; Payment Received</div>
            <div class="step-desc">Identity, biometrics, and dossier intake logged securely.</div>
          </div>
          <div class="step-node active">
            <div class="step-bubble">⏳</div>
            <div class="step-title">2. Team Final Verification</div>
            <div class="step-desc">Our compliance desk is auditing your submission before release.</div>
          </div>
          <div class="step-node">
            <div class="step-bubble">🔒</div>
            <div class="step-title">3. Estate Details Released</div>
            <div class="step-desc">Policy records, insurer contacts, and files unlock here once approved.</div>
          </div>
        </div>
      </div>

      <!-- Non-Sensitive Submission Summary -->
      <div class="policy-meta-grid" style="max-width: 760px; margin: 0 auto 2rem; text-align: left;">
        <div class="meta-tile">
          <div class="meta-tile-label">Claimant Access ID</div>
          <div class="meta-tile-val" style="font-family: monospace; color: var(--cyan-accent);">
            {{ grant.claimant_username|default:request.user.username }}
          </div>
        </div>
        <div class="meta-tile">
          <div class="meta-tile-label">Submitted By</div>
          <div class="meta-tile-val">{{ grant.claimant_name|default:"Verified Claimant" }}</div>
        </div>
        <div class="meta-tile">
          <div class="meta-tile-label">Submission Reference</div>
          <div class="meta-tile-val" style="font-family: monospace;">
            {{ grant.reference|default:"Logged" }}
          </div>
        </div>
      </div>

      <div style="background: #F0F9FF; border: 1.5px solid #BAE6FD; border-radius: 14px; padding: 1rem 1.25rem; max-width: 760px; margin: 0 auto 1.75rem; text-align: left; font-size: 0.84rem; color: #0369A1; line-height: 1.55;">
        <strong>What happens next?</strong> Keep your Claimant Username and Temporary Access Key safe. You may sign back in anytime via <strong>Private Dashboard</strong> or click <strong>Check Approval Status</strong> above—as soon as our team completes final checks and releases access, all verified records will appear here automatically. Need urgent assistance? <a href="{% url 'vault:contact' %}" style="color: #0284C7; font-weight: 800; text-decoration: underline;">Contact InheritanceBox Support</a>.
      </div>

      <div style="display: flex; justify-content: center; gap: 10px; flex-wrap: wrap;">
        <button type="button" onclick="window.location.reload()" class="btn-bar-action" style="background: linear-gradient(135deg, #0284C7 0%, #06B6D4 100%); color: #FFFFFF; border: none; padding: 0.75rem 1.5rem; font-weight: 800;">
          🔄 Refresh Status
        </button>
        <a href="{% url 'vault:contact' %}" class="btn-bar-action" style="padding: 0.75rem 1.4rem;">
          📞 Contact Support Desk
        </a>
      </div>
    </div>
  {% else %}
  <!-- Top Action Navigation -->"""

    open_pattern = re.compile(
        r"\{% block content %\}\s*<div class=\"claimant-dossier-wrapper\">\s*<!-- Top Action Navigation -->",
        re.DOTALL,
    )
    content, c_open = open_pattern.subn(lambda _: holding_screen, content, count=1)
    if c_open == 0:
        raise RuntimeError("Could not locate opening content wrapper in templates/claimant_vault.html")

    # Close the {% else %} branch right before {% endblock %} of content block
    close_pattern = re.compile(
        r"<!-- Official Paystack Transaction Receipt Modal \(Self-Service Printable\) -->",
        re.DOTALL,
    )
    content, c_close = close_pattern.subn(
        "{% endif %}\n</div>\n\n{% if is_team_verified %}\n<!-- Official Paystack Transaction Receipt Modal (Self-Service Printable) -->",
        content,
        count=1,
    )
    if c_close == 0:
        raise RuntimeError("Could not locate receipt modal anchor in templates/claimant_vault.html")

    # Remove the original duplicate closing </div> just before {% endif %} and close {% if is_team_verified %} before {% endblock %}
    content = content.replace("  </div>\n</div>\n\n{% endif %}\n</div>", "  </div>\n  {% endif %}\n</div>", 1)
    content = re.sub(
        r"</div>\s*\{% endblock %\}\s*\{% block extra_js %\}",
        "</div>\n{% endif %}\n{% endblock %}\n\n{% block extra_js %}",
        content,
        count=1,
    )

    write_utf8(path, content)
    print("✅ Patched templates/claimant_vault.html: added Final Verification Hold screen & locked sensitive blocks.")


def migrate_check_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🚀 Running makemigrations, migrate & check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "makemigrations", "vault"], check=True)
    subprocess.run([py_exe, "manage.py", "migrate"], check=True)
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing Team Final Verification Gate...")
    subprocess.run(["git", "add", "."], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Add Team Final Verification Hold for claimant grants with Lead Admin & Django Admin release controls"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Coolify is deploying your update now.")


if __name__ == "__main__":
    patch_models()
    patch_urls()
    patch_views()
    patch_admin()
    patch_lead_dashboard()
    patch_home_html()
    patch_claimant_vault_html()
    migrate_check_and_push()