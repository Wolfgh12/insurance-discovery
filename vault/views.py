import base64
import hashlib
import hmac
import json
import random
import re
import secrets
import time
from datetime import timedelta
import requests
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.tokens import default_token_generator
from django.core.cache import cache
from django.core.files.base import ContentFile
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import Count, Q, Sum
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from .decorators import insurer_admin_required, lead_admin_required
from .forms import (
    AssetRecordForm,
    CitizenMemoryForm,
    EmergencyContactForm,
    EstateDocumentForm,
    FamilyMemberForm,
    MilestoneSuggestionForm,
    PolicyRecordForm,
    ProfileUpdateForm,
    SecurityQuestionsSetupForm,
    SignUpForm,
)

from .models import (
    AssetRecord,
    BankAccount,
    CitizenMemory,
    ClaimSecurityAuditLog,
    ClaimantAccessGrant,
    ContactInquiry,
    CustomUser,
    DeviceLockout,
    EmergencyContact,
    EstateDocument,
    FamilyMember,
    InsuranceCompany,
    InvestmentHolding,
    LoginSecurityLog,
    MilestonePrompt,
    PlatformConfiguration,
    PolicyClaim,
    PolicyRecord,
    SecurityQuestion,
    UserModuleSubscription,
    UserSecurityAnswer,
    UserSubscription,
    VaultModuleCatalog,
)

from .security_engine import (
    attach_trusted_device_cookie,
    check_vpn_or_proxy,
    developer_release_account_lockout,
    evaluate_lockout_state,
    generate_form_render_token,
    get_client_timezone,
    get_device_fingerprint_hash,
    get_hardware_fingerprint_hash,
    get_real_client_ip,
    is_disposable_or_bot_email,
    is_honeypot_triggered,
    is_known_botnet_email,
    is_master_key_holder,
    record_failed_attempt,
    record_lockout_callback,
    record_successful_login,
    resolve_login_identifier,
    validate_form_render_token,
)

PAYSTACK_SECRET_KEY = getattr(settings, 'PAYSTACK_SECRET_KEY', None)


def get_client_ip(request):
    """Resolves origin IP, prioritizing REMOTE_ADDR unless in production behind a verified reverse proxy."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for and not settings.DEBUG:
        ip = x_forwarded_for.split(',')[0].strip()
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip or '127.0.0.1'


def decode_base64_image(data_uri, file_prefix="biometric"):
    """Decodes data:image base64 URI strings into Django ContentFile objects."""
    if not data_uri or not isinstance(data_uri, str) or ';base64,' not in data_uri:
        return None
    try:
        format_part, img_str = data_uri.split(';base64,')
        ext = format_part.split('/')[-1].lower()
        if ext not in ['jpg', 'jpeg', 'png', 'webp']:
            ext = 'jpg'
        file_name = f"{file_prefix}_{secrets.token_hex(4)}_{int(time.time())}.{ext}"
        return ContentFile(base64.b64decode(img_str), name=file_name)
    except Exception:
        return None


def home_search_view(request):
    """
    Stage 1: Full-Name First Registry Search.
    Requires First Name and Last Name to match a registered policyholder.
    Selects 3 random questions from their 20 security recovery keys for Stage 2 challenge.
    """
    first_name = request.GET.get('first_name', '').strip()
    last_name = request.GET.get('last_name', '').strip()
    raw_query = request.GET.get('q', '').strip()

    if not first_name and not last_name and raw_query:
        parts = raw_query.split(None, 1)
        first_name = parts[0]
        if len(parts) > 1:
            last_name = parts[1]

    results = []
    has_searched = False
    name_error = None

    if first_name or last_name:
        has_searched = True
        is_vpn, vpn_msg = check_vpn_or_proxy(request)
        if is_vpn:
            name_error = vpn_msg
            has_searched = False
        elif not first_name or not last_name:
            name_error = "Both First Name and Last Name are required to query the national clearinghouse."
        else:
            matched_users = list(CustomUser.objects.filter(
                first_name__iexact=first_name,
                last_name__iexact=last_name,
                user_type='POLICYHOLDER'
            ))

            if matched_users:
                existing_policies = list(
                    PolicyRecord.objects.filter(policyholder__in=matched_users)
                    .select_related('policyholder', 'insurer', 'policyholder__subscription')
                    .prefetch_related('unlock_grants', 'claims')
                )

                for policy in existing_policies:
                    holder = policy.policyholder
                    saved_answers = list(
                        holder.security_answers.filter(question__is_active=True).select_related('question')
                    )
                    if len(saved_answers) >= 3:
                        chosen_answers = random.sample(saved_answers, 3)
                    else:
                        chosen_answers = saved_answers

                    policy.random_challenges = [
                        {'id': ans.question.id, 'prompt': ans.question.question_text}
                        for ans in chosen_answers
                    ]

                results = existing_policies

    total_insurers = InsuranceCompany.objects.filter(is_verified=True).count()
    platform_config = PlatformConfiguration.get_solo()

    context = {
        'first_name': first_name,
        'last_name': last_name,
        'query': f"{first_name} {last_name}".strip(),
        'name_error': name_error,
        'results': results,
        'has_searched': has_searched,
        'total_insurers': total_insurers or 6,
        'unlock_fee': platform_config.unlock_fee,
        'unlock_fee_pesewas': platform_config.unlock_fee_pesewas,
        'platform_config': platform_config,
    }
    return render(request, 'home.html', context)


def pricing_view(request):
    """
    Public pricing page presenting Core ibox retainers alongside
    recurring add-on expansion modules (Folders 02 through 07).
    """
    platform_config = PlatformConfiguration.get_solo()

    # Auto-seed the module catalog if empty so templates always have data
    if not VaultModuleCatalog.objects.exists():
        default_catalog = [
            ('memories', '02', 'Memory Lane & Keepsakes', 'Digital time capsule preserving childhood stories, memorable events, and heirloom photos.', 250.00, False, 1),
            ('family_tree', '03', 'Family Tree & Lineage', 'Connected generational tree mapping elders, siblings, niblings, spouses, and children for verified estate continuity.', 250.00, False, 2),
            ('bank_accounts', '04', 'Commercial Bank Accounts', 'Commercial bank depository cataloging savings, fixed deposits, and certificates.', 250.00, False, 3),
            ('investments', '05', 'Investments & T-Bills', 'Securities ledger tracking GoG Treasury Bills, mutual funds, listed shares, and pensions.', 250.00, False, 4),
            ('wills_deeds', '06', 'Digital Wills & Deeds', 'Encrypted digital depository for Last Wills, testaments, and post-probate directives.', 250.00, False, 5),
            ('properties_assets', '07', 'Properties & Physical Assets', 'Registry for real estate indentures, land titles, and major physical property holdings.', 250.00, False, 6),
        ]
        for slug, num, name, desc, price, released, order in default_catalog:
            VaultModuleCatalog.objects.get_or_create(
                slug=slug,
                defaults={
                    'folder_number': num,
                    'name': name,
                    'description': desc,
                    'annual_price_ghs': price,
                    'is_released': released,
                    'display_order': order,
                }
            )

    modules = VaultModuleCatalog.objects.all().order_by('display_order')

    user_active_modules = set()
    if request.user.is_authenticated:
        user_active_modules = set(
            request.user.module_subscriptions.filter(
                status='ACTIVE',
                current_period_end__gte=timezone.now()
            ).values_list('module__slug', flat=True)
        )

    context = {
        'paystack_public_key': getattr(settings, 'PAYSTACK_PUBLIC_KEY', 'pk_test_f74c99ee13063ecc39fd9af4be16f23de21a11b3'),
        'platform_config': platform_config,
        'modules': modules,
        'user_active_modules': user_active_modules,
    }
    return render(request, 'pricing.html', context)


def verify_subscription_view(request):
    """
    Verifies Paystack recurring subscription payment, records the active UserSubscription,
    and returns a success response for client redirection.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    if not request.user.is_authenticated:
        return JsonResponse({'status': 'error', 'message': 'Authentication required.'}, status=401)

    if request.user.is_staff or request.user.is_superuser:
        return JsonResponse({
            'status': 'error',
            'message': 'Administrative desks cannot hold personal estate retainers. Please register or sign in with a citizen account.'
        }, status=403)

    if request.user.username.startswith('claimant_'):
        return JsonResponse({
            'status': 'error',
            'message': 'Claimant dossier accounts cannot hold personal estate retainers. Please register a citizen account.'
        }, status=403)

    if hasattr(request.user, 'subscription') and request.user.subscription and request.user.subscription.is_valid:
        return JsonResponse({
            'status': 'error',
            'message': 'You cannot subscribe to a new plan while an active subscription exists. To subscribe again, cancel your plan on your dashboard.'
        }, status=400)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST
    reference = data.get('reference')
    plan_code = data.get('plan_code')
    billing_cycle = data.get('billing_cycle', 'ANNUALLY')

    if not reference:
        return JsonResponse({'status': 'error', 'message': 'Payment reference required.'}, status=400)

    secret_key = (getattr(settings, 'PAYSTACK_SECRET_KEY', None) or PAYSTACK_SECRET_KEY or '').strip()
    if not secret_key:
        return JsonResponse({
            'status': 'error',
            'message': 'Gateway configuration error: PAYSTACK_SECRET_KEY is missing on the server.'
        }, status=500)

    paystack_url = f"https://api.paystack.co/transaction/verify/{reference}"
    headers = {
        "Authorization": f"Bearer {secret_key}",
        "Content-Type": "application/json",
    }

    payment_verified = False
    failure_detail = 'Payment verification failed.'
    amount_paid = 0.00
    customer_code = ''
    auth_code = ''
    subscription_code = ''

    try:
        resp = requests.get(paystack_url, headers=headers, timeout=12)
        resp_data = resp.json()
        data_payload = resp_data.get('data', {}) or {}

        platform_config = PlatformConfiguration.get_solo()
        expected_pesewas = platform_config.annual_fee_pesewas if billing_cycle == 'ANNUALLY' else platform_config.registration_fee_pesewas
        paid_pesewas = data_payload.get('amount', 0)

        if resp.status_code != 200 or not resp_data.get('status'):
            failure_detail = resp_data.get('message', 'Paystack rejected authorization key or reference.')
        elif data_payload.get('status') != 'success':
            failure_detail = f"Transaction state is {data_payload.get('status', 'unknown')}."
        elif int(paid_pesewas) < expected_pesewas:
            failure_detail = f"Amount mismatch: received GHS {int(paid_pesewas)/100:.2f}, expected GHS {expected_pesewas/100:.2f}."
        else:
            payment_verified = True
            amount_paid = float(paid_pesewas) / 100.0
            customer_code = data_payload.get('customer', {}).get('customer_code', '')
            auth_code = data_payload.get('authorization', {}).get('authorization_code', '')
            plan_obj = data_payload.get('plan_object') or {}
            subscriptions_list = plan_obj.get('subscriptions', [])
            if subscriptions_list:
                subscription_code = subscriptions_list[0].get('subscription_code', '')
    except Exception as exc:
        if settings.DEBUG and reference.startswith('SUB-'):
            payment_verified = True
            amount_paid = 1200.00 if billing_cycle == 'ANNUALLY' else 450.00
        else:
            payment_verified = False
            failure_detail = f"Verification network error: {str(exc)}"

    if not payment_verified:
        return JsonResponse({'status': 'error', 'message': failure_detail}, status=400)

    start_date = timezone.now()
    if billing_cycle == 'QUARTERLY':
        end_date = start_date + timedelta(days=92)
    else:
        end_date = start_date + timedelta(days=365)

    with transaction.atomic():
        subscription, _ = UserSubscription.objects.update_or_create(
            user=request.user,
            defaults={
                'tier': 'STANDARD',
                'billing_cycle': billing_cycle,
                'status': 'ACTIVE',
                'paystack_customer_code': customer_code,
                'paystack_plan_code': plan_code,
                'paystack_subscription_code': subscription_code,
                'paystack_authorization_code': auth_code,
                'amount_paid': amount_paid,
                'current_period_start': start_date,
                'current_period_end': end_date,
                'auto_renew': True,
            }
        )

    messages.success(request, f"Vault protection activated successfully under the {subscription.get_billing_cycle_display()} plan!")
    return JsonResponse({
        'status': 'success',
        'message': 'Subscription verified successfully.',
        'tier': subscription.tier,
        'billing_cycle': subscription.billing_cycle,
        'expires_at': subscription.current_period_end.strftime('%Y-%m-%d'),
    })


def verify_module_subscription_view(request):
    """
    Verifies recurring Paystack add-on payment for a specific vault folder (Folders 02 through 07),
    creates/renews the UserModuleSubscription, and unlocks the module on the dashboard.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    if not request.user.is_authenticated:
        return JsonResponse({'status': 'error', 'message': 'Authentication required.'}, status=401)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST

    reference = data.get('reference')
    module_slug = data.get('module_slug', '').strip().lower()

    if not reference or not module_slug:
        return JsonResponse({'status': 'error', 'message': 'Reference and module slug required.'}, status=400)

    module = get_object_or_404(VaultModuleCatalog, slug=module_slug)

    secret_key = (getattr(settings, 'PAYSTACK_SECRET_KEY', None) or PAYSTACK_SECRET_KEY or '').strip()
    paystack_url = f"https://api.paystack.co/transaction/verify/{reference}"
    headers = {
        "Authorization": f"Bearer {secret_key}",
        "Content-Type": "application/json",
    }

    payment_verified = False
    amount_paid = float(module.annual_price_ghs)
    subscription_code = ''

    try:
        resp = requests.get(paystack_url, headers=headers, timeout=12)
        resp_data = resp.json()
        data_payload = resp_data.get('data', {}) or {}

        if resp.status_code == 200 and data_payload.get('status') == 'success':
            paid_pesewas = data_payload.get('amount', 0)
            expected_pesewas = int(float(module.annual_price_ghs) * 100)
            if int(paid_pesewas) >= expected_pesewas:
                payment_verified = True
                amount_paid = float(paid_pesewas) / 100.0
                plan_obj = data_payload.get('plan_object') or {}
                subscriptions_list = plan_obj.get('subscriptions', [])
                if subscriptions_list:
                    subscription_code = subscriptions_list[0].get('subscription_code', '')
    except Exception as exc:
        if settings.DEBUG and reference.startswith('MOD-'):
            payment_verified = True
        else:
            payment_verified = False

    if not payment_verified:
        return JsonResponse({'status': 'error', 'message': 'Module payment verification failed.'}, status=400)

    start_date = timezone.now()
    end_date = start_date + timedelta(days=365)

    with transaction.atomic():
        mod_sub, _ = UserModuleSubscription.objects.update_or_create(
            user=request.user,
            module=module,
            defaults={
                'status': 'ACTIVE',
                'paystack_subscription_code': subscription_code,
                'amount_paid': amount_paid,
                'current_period_start': start_date,
                'current_period_end': end_date,
                'auto_renew': True,
            }
        )

    messages.success(request, f"Folder {module.folder_number}: {module.name} activated successfully!")
    return JsonResponse({
        'status': 'success',
        'message': f'{module.name} unlocked successfully.',
        'folder_number': module.folder_number,
        'expires_at': mod_sub.current_period_end.strftime('%Y-%m-%d'),
    })


@csrf_exempt
def check_claimant_match_view(request):
    """
    Forensic Intake & Terminal Evaluation Engine:
    1. Progressive Cancellation Logging: Silently captures partial forensic footprints
       and biometric frames upon modal exit or cancellation (status='ABANDONED_EXIT').
    2. Terminal Evaluation Gate: Validates all data concurrently only at final submission:
       - 3 Security Question answers against Policyholder recovery keys
       - Policyholder Ghana Card custody match
       - Claimant Next-of-Kin relationship & phone match against EmergencyContact
       - 3-Angle Biometric facial verification captures
       - Optional Death Certificate processing (validates format/size only if uploaded)
    3. Strict Zero-Tolerance: If even a single item fails, cold rejection is recorded
       with zero audible mismatch announcement. If all match 100%, passes cleanly to payment.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    client_ip = get_client_ip(request) or '127.0.0.1'
    user_agent = request.META.get('HTTP_USER_AGENT', 'Unknown')
    claimant_throttle_key = f"throttle_claimant_audit_{client_ip}"
    failed_attempts = cache.get(claimant_throttle_key, 0)

    if failed_attempts >= 5:
        return JsonResponse({
            'status': 'error',
            'message': 'Too many failed identity verification attempts from this network. Access locked for 15 minutes.'
        }, status=429)

    # Support both multipart/form-data and JSON payloads
    if request.content_type and 'multipart/form-data' in request.content_type:
        data = request.POST
    else:
        try:
            data = json.loads(request.body)
        except Exception:
            data = request.POST

    action = data.get('action', '').strip()
    record_id = data.get('record_id')
    policyholder_id = data.get('policyholder_id')
    cancelled_stage = data.get('cancelled_stage', '').strip()

    claimant_name = data.get('claimant_name', '').strip()
    relationship = data.get('relationship', '').strip()
    claimant_phone = data.get('claimant_phone', '').strip()
    claimant_ghana_card = data.get('claimant_ghana_card', '').strip().upper()
    claimant_email = data.get('email', '').strip()
    permanent_address = data.get('permanent_address', '').strip()

    sq_answers_raw = data.get('sq_answers', '')
    custody_ghana_card = data.get('custody_ghana_card', '').strip().upper()

    biometric_front_b64 = data.get('biometric_front')
    biometric_left_b64 = data.get('biometric_left')
    biometric_right_b64 = data.get('biometric_right')
    consent_granted = str(data.get('biometric_consent_granted', 'true')).lower() in ['true', '1', 'yes']
    camera_permission = str(data.get('camera_permission_granted', 'true')).lower() in ['true', '1', 'yes']

    death_cert_file = request.FILES.get('death_certificate')

    # Resolve targeted Policy and Policyholder
    policy = None
    policyholder = None
    if record_id:
        policy = PolicyRecord.objects.filter(id=record_id).select_related('policyholder', 'insurer').first()
        if policy:
            policyholder = policy.policyholder

    if not policyholder and policyholder_id:
        policyholder = CustomUser.objects.filter(id=policyholder_id, user_type='POLICYHOLDER').first()

    clean_card_digits = re.sub(r'\D', '', claimant_ghana_card) or secrets.token_hex(4)
    front_file = decode_base64_image(biometric_front_b64, file_prefix=f"{clean_card_digits}_front")
    left_file = decode_base64_image(biometric_left_b64, file_prefix=f"{clean_card_digits}_left")
    right_file = decode_base64_image(biometric_right_b64, file_prefix=f"{clean_card_digits}_right")

    # ====================================================
    # Path A: Progressive Exit / Cancellation Logger
    # ====================================================
    if action == 'log_cancellation':
        ClaimSecurityAuditLog.objects.create(
            policy=policy,
            policyholder=policyholder,
            claimant_name=claimant_name or None,
            relationship_stated=relationship or None,
            claimant_phone=claimant_phone or None,
            claimant_ghana_card=claimant_ghana_card or None,
            claimant_email=claimant_email or None,
            permanent_address=permanent_address or None,
            death_certificate=death_cert_file,
            sq_answers_captured=sq_answers_raw or None,
            custody_ghana_card_captured=custody_ghana_card or None,
            cancelled_stage=cancelled_stage or 'USER_CANCELLED',
            ip_address=client_ip,
            user_agent=user_agent,
            biometric_front_photo=front_file,
            biometric_left_photo=left_file,
            biometric_right_photo=right_file,
            biometric_consent_granted=consent_granted,
            camera_permission_granted=camera_permission,
            is_matched=False,
            status='ABANDONED_EXIT',
        )
        return JsonResponse({'status': 'logged', 'message': 'Exit telemetry recorded.'})

    # ====================================================
    # Path B: Terminal Evaluation Gate (All-or-Nothing)
    # ====================================================
    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return JsonResponse({'status': 'error', 'message': vpn_msg}, status=403)

    if not record_id or not claimant_name or not claimant_phone or not claimant_ghana_card:
        return JsonResponse({'status': 'error', 'message': 'All intake dossier fields are required.'}, status=400)

    if not policy or not policyholder:
        return JsonResponse({'status': 'error', 'message': 'Targeted policy record could not be resolved.'}, status=404)

    if policy.is_claim_locked:
        return JsonResponse({
            'status': 'error',
            'message': 'This policy is already locked and undergoing claim processing.'
        }, status=400)

    # Optional Death Certificate Validation (validates only if claimant chose to attach one)
    if death_cert_file:
        if death_cert_file.size > 8 * 1024 * 1024:
            return JsonResponse({
                'status': 'error',
                'message': 'Death certificate exceeds the 8MB statutory size limit. Please upload a compressed document.'
            }, status=400)

        ext = death_cert_file.name.split('.')[-1].lower() if '.' in death_cert_file.name else ''
        if ext not in ['pdf', 'jpg', 'jpeg', 'png', 'webp']:
            return JsonResponse({
                'status': 'error',
                'message': 'Invalid death certificate format. Only PDF, JPG, PNG, or WEBP documents are accepted.'
            }, status=400)

    # Sovereign Identity Collision Interceptions
    clean_card = claimant_ghana_card.replace('-', '').replace(' ', '').upper()
    if (
        CustomUser.objects.filter(
            Q(ghana_card_number__iexact=claimant_ghana_card) | Q(ghana_card_number__iexact=clean_card)
        ).exists()
        or ClaimantAccessGrant.objects.filter(
            Q(claimant_ghana_card__iexact=claimant_ghana_card) | Q(claimant_ghana_card__iexact=clean_card)
        ).exists()
    ):
        return JsonResponse({
            'status': 'collision_error',
            'field': 'ghana_card',
            'message': 'This Ghana Card ID is already registered in the system. Please verify your ID details.'
        })

    claimed_policyholder_q = (
        Q(policies__policy_status__in=['CLAIM_IN_PROGRESS', 'SETTLED'])
        | Q(policies__unlock_grants__is_active=True)
        | Q(policies__claims__isnull=False)
    )

    clean_phone_digits = re.sub(r'\D', '', claimant_phone)[-9:]
    if clean_phone_digits and (
        CustomUser.objects.filter(phone_number__endswith=clean_phone_digits).exclude(claimed_policyholder_q).exists()
        or ClaimantAccessGrant.objects.filter(claimant_phone__endswith=clean_phone_digits).exclude(policy__policy_status='SETTLED').exists()
    ):
        return JsonResponse({
            'status': 'collision_error',
            'field': 'phone',
            'message': 'This phone number is already registered in the system. Please provide an unregistered contact number.'
        })

    if claimant_email and (
        CustomUser.objects.filter(email__iexact=claimant_email).exclude(claimed_policyholder_q).exists()
        or ClaimantAccessGrant.objects.filter(claimant_email__iexact=claimant_email).exclude(policy__policy_status='SETTLED').exists()
    ):
        return JsonResponse({
            'status': 'collision_error',
            'field': 'email',
            'message': 'This email address is already registered in the system. Please use a different email address.'
        })

    # Terminal Zero-Tolerance Checks
    terminal_failures = []

    # Check 1: Validate all 3 security question answers against policyholder recovery keys
    try:
        answers_dict = json.loads(sq_answers_raw) if isinstance(sq_answers_raw, str) else sq_answers_raw
    except Exception:
        answers_dict = {}

    if not answers_dict or len(answers_dict) < 3:
        terminal_failures.append('Missing or incomplete security question challenges.')
    else:
        for q_id, raw_answer in answers_dict.items():
            if not policyholder.verify_security_answer(q_id, raw_answer):
                terminal_failures.append(f'Security answer for question {q_id} failed verification.')
                break

    # Check 2: Validate Policyholder Physical Ghana Card custody
    clean_custody_digits = re.sub(r'\D', '', custody_ghana_card)
    stored_ph_digits = policyholder.clean_card_digits

    card_custody_matched = False
    if policyholder.ghana_card_number and policyholder.ghana_card_number.upper() == custody_ghana_card:
        card_custody_matched = True
    elif len(clean_custody_digits) == 10 and clean_custody_digits == stored_ph_digits:
        card_custody_matched = True

    if not card_custody_matched:
        terminal_failures.append('Physical Ghana Card custody check failed.')

    # Check 3: Validate Emergency Contact Kinship & Phone
    relation_aliases = {
        'spouse': {'spouse', 'wife', 'husband', 'partner'},
        'child': {'child', 'son', 'daughter'},
        'sibling': {'sibling', 'brother', 'sister'},
        'parent': {'parent', 'father', 'mother'},
    }

    def relations_compatible(rel1, rel2):
        r1, r2 = rel1.lower().strip(), rel2.lower().strip()
        if r1 == r2 or r1 in r2 or r2 in r1:
            return True
        for group in relation_aliases.values():
            if r1 in group and r2 in group:
                return True
        return False

    registered_contacts = EmergencyContact.objects.filter(user=policyholder)
    kinship_matched = False
    clean_claimant_phone = re.sub(r'\D', '', claimant_phone)[-9:]

    for contact in registered_contacts:
        clean_contact_phone = re.sub(r'\D', '', contact.phone_number)[-9:]
        phone_match = bool(clean_claimant_phone and clean_contact_phone and clean_claimant_phone == clean_contact_phone)

        claimant_tokens = {t for t in claimant_name.lower().split() if len(t) >= 3}
        contact_tokens = {t for t in contact.full_name.lower().split() if len(t) >= 3}
        name_match = bool(claimant_tokens & contact_tokens) or (claimant_name.lower() in contact.full_name.lower())

        relation_match = relations_compatible(relationship, contact.relationship)

        if phone_match and name_match and relation_match:
            kinship_matched = True
            break

    if not kinship_matched:
        terminal_failures.append('Next-of-kin relationship and contact matching failed.')

    # Check 4: Biometric 3-angle facial verification captures
    if not front_file or not left_file or not right_file:
        terminal_failures.append('Biometric 3-angle facial verification incomplete.')

    # Terminal Verdict: Flawless pass or immediate forensic failure record
    is_matched = len(terminal_failures) == 0

    if is_matched:
        audit_log = ClaimSecurityAuditLog.objects.create(
            policy=policy,
            policyholder=policyholder,
            claimant_name=claimant_name,
            relationship_stated=relationship,
            claimant_phone=claimant_phone,
            claimant_ghana_card=claimant_ghana_card,
            claimant_email=claimant_email,
            permanent_address=permanent_address,
            death_certificate=death_cert_file,
            sq_answers_captured=sq_answers_raw,
            custody_ghana_card_captured=custody_ghana_card,
            ip_address=client_ip,
            user_agent=user_agent,
            biometric_front_photo=front_file,
            biometric_left_photo=left_file,
            biometric_right_photo=right_file,
            biometric_consent_granted=consent_granted,
            camera_permission_granted=camera_permission,
            is_matched=True,
            status='VERIFIED_MATCH',
        )

        return JsonResponse({
            'status': 'success',
            'is_matched': True,
            'audit_id': audit_log.id,
        })

    # Cold Rejection: Silently commit forensic trail to the security vault
    audit_log = ClaimSecurityAuditLog.objects.create(
        policy=policy,
        policyholder=policyholder,
        claimant_name=claimant_name,
        relationship_stated=relationship,
        claimant_phone=claimant_phone,
        claimant_ghana_card=claimant_ghana_card,
        claimant_email=claimant_email,
        permanent_address=permanent_address,
        death_certificate=death_cert_file,
        sq_answers_captured=sq_answers_raw,
        custody_ghana_card_captured=custody_ghana_card,
        ip_address=client_ip,
        user_agent=user_agent,
        biometric_front_photo=front_file,
        biometric_left_photo=left_file,
        biometric_right_photo=right_file,
        biometric_consent_granted=consent_granted,
        camera_permission_granted=camera_permission,
        is_matched=False,
        status='UNMATCHED_FLAGGED',
    )

    new_fails = failed_attempts + 1
    cache.set(claimant_throttle_key, new_fails, timeout=900)

    return JsonResponse({
        'status': 'mismatch_flagged',
        'is_matched': False,
        'audit_id': audit_log.id,
        'message': 'Identity verification failed. The provided details do not match the registered next-of-kin records.',
    })


def verify_unlock_view(request):
    """
    Verifies Paystack payment, enforces claim locking against duplicate unlocks,
    captures claimant intake data, provisions login credentials, and places the
    grant under mandatory Team Final Verification Hold (is_team_verified=False)
    so zero estate details are exposed until Lead Admin or Django Admin approves.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST

    reference = data.get('reference')
    record_id = data.get('record_id')
    claimant_email = data.get('email', 'claimant@inheritancebox.com')
    claimant_name = data.get('claimant_name', '').strip()
    relationship = data.get('relationship', '').strip()
    claimant_phone = data.get('claimant_phone', '').strip()
    claimant_ghana_card = data.get('claimant_ghana_card', '').strip()
    permanent_address = data.get('permanent_address', '').strip()

    if not reference or not record_id:
        return JsonResponse({'status': 'error', 'message': 'Missing payment reference or record ID.'}, status=400)

    audit_id = data.get('audit_id')
    if not audit_id:
        return JsonResponse({'status': 'error', 'message': 'Security audit reference required.'}, status=403)

    with transaction.atomic():
        policy = get_object_or_404(
            PolicyRecord.objects.select_for_update().select_related('policyholder', 'insurer'),
            id=record_id
        )

        audit_entry = ClaimSecurityAuditLog.objects.filter(
            id=audit_id,
            policy=policy,
            is_matched=True
        ).first()

        if not audit_entry:
            return JsonResponse({
                'status': 'error',
                'message': 'Unauthorized: Identity credentials did not pass next-of-kin verification. Vault cannot be unlocked.'
            }, status=403)

        if policy.is_claim_locked:
            return JsonResponse({
                'status': 'error',
                'message': 'This policy has already been unlocked by a verified relative and a claim filing is in progress.'
            }, status=400)

    paystack_url = f"https://api.paystack.co/transaction/verify/{reference}"
    headers = {
        "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
        "Content-Type": "application/json",
    }

    payment_verified = False
    platform_config = PlatformConfiguration.get_solo()

    try:
        resp = requests.get(paystack_url, headers=headers, timeout=10)
        resp_data = resp.json()
        data_payload = resp_data.get('data', {})
        if resp_data.get('status') and data_payload.get('status') == 'success':
            amount_paid_pesewas = data_payload.get('amount')
            if amount_paid_pesewas and int(amount_paid_pesewas) >= platform_config.unlock_fee_pesewas:
                payment_verified = True
    except Exception:
        if settings.DEBUG and reference.startswith('LT-'):
            payment_verified = True
        else:
            payment_verified = False

    if not payment_verified:
        return JsonResponse({'status': 'error', 'message': 'Payment verification failed.'}, status=400)

    with transaction.atomic():
        policy = get_object_or_404(
            PolicyRecord.objects.select_for_update().select_related('policyholder', 'insurer'),
            id=record_id
        )

        if policy.is_claim_locked:
            return JsonResponse({
                'status': 'error',
                'message': 'This policy was already locked by another completed transaction.'
            }, status=400)

        policyholder = policy.policyholder
        access_token = secrets.token_urlsafe(24)

        while True:
            claimant_username = f"claimant_{secrets.token_hex(6)}"
            if not CustomUser.objects.filter(username=claimant_username).exists():
                break

        temp_password = f"LT-{secrets.token_hex(4).upper()}"
        name_parts = claimant_name.split(' ', 1) if claimant_name else ['Verified', 'Claimant']
        first_name = name_parts[0]
        last_name = name_parts[1] if len(name_parts) > 1 else ''

        claimant_user = CustomUser.objects.create(
            username=claimant_username,
            email=None,
            first_name=first_name,
            last_name=last_name,
            phone_number=claimant_phone,
            ghana_card_number=None,
            permanent_address=permanent_address,
            user_type='POLICYHOLDER',
        )
        claimant_user.set_password(temp_password)
        claimant_user.save()

        if audit_id:
            ClaimSecurityAuditLog.objects.filter(id=audit_id).update(disclaimer_acknowledged=True)

        cert_file = audit_entry.death_certificate if audit_entry else None

        grant, _ = ClaimantAccessGrant.objects.update_or_create(
            payment_reference=reference,
            defaults={
                'policyholder': policyholder,
                'policy': policy,
                'claimant_user': claimant_user,
                'claimant_name': claimant_name or claimant_user.get_full_name() or claimant_username,
                'relationship_to_deceased': relationship,
                'claimant_phone': claimant_phone,
                'claimant_ghana_card': claimant_ghana_card,
                'permanent_address': permanent_address,
                'claimant_email': claimant_email,
                'death_certificate': cert_file,
                'access_token': access_token,
                'is_active': True,
                'is_team_verified': False,
                'verified_at': None,
                'verified_by': None,
            },
        )

        policy.policy_status = 'CLAIM_IN_PROGRESS'
        policy.save(update_fields=['policy_status'])

    request.session[f'claimant_vault_{access_token}'] = {
        'grant_id': grant.id,
        'policyholder_id': policyholder.id,
        'policy_id': policy.id,
        'reference': reference,
        'claimant_username': claimant_username,
        'claimant_name': grant.claimant_name,
        'relationship': grant.relationship_to_deceased,
        'claimant_phone': grant.claimant_phone,
        'claimant_ghana_card': grant.claimant_ghana_card,
        'permanent_address': grant.permanent_address,
        'claimant_email': grant.claimant_email,
    }
    request.session['active_claimant_token'] = access_token

    login(request, claimant_user)

    return JsonResponse({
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
    })


def claimant_dashboard_view(request):
    """
    Resolves the authenticated claimant's unlocked vault, or directs to claimant login.
    """
    token = request.session.get('active_claimant_token')
    if token and f'claimant_vault_{token}' in request.session:
        return redirect('vault:claimant_vault', access_token=token)

    if request.user.is_authenticated:
        grant = ClaimantAccessGrant.objects.filter(
            claimant_user=request.user, 
            is_active=True
        ).first()
        if grant:
            request.session[f'claimant_vault_{grant.access_token}'] = {
                'grant_id': grant.id,
                'policyholder_id': grant.policyholder_id,
                'policy_id': grant.policy_id,
                'reference': grant.payment_reference,
                'claimant_username': request.user.username,
                'claimant_name': grant.claimant_name,
                'relationship': grant.relationship_to_deceased,
                'claimant_phone': grant.claimant_phone,
                'claimant_ghana_card': grant.claimant_ghana_card,
                'permanent_address': grant.permanent_address,
                'claimant_email': grant.claimant_email,
            }
            request.session['active_claimant_token'] = grant.access_token
            return redirect('vault:claimant_vault', access_token=grant.access_token)

        messages.info(request, "You are logged in as a citizen vault owner. Redirected to your personal dashboard.")
        return redirect('vault:dashboard')

    return redirect('vault:claimant_login')


@never_cache
def claimant_login_view(request):
    """
    Dedicated claimant login portal shielded by the 4-ring IP/Hardware/Device lockout,
    VPN blocker, invisible bot honeypot, and 'We Are Seeing You' callback capture.
    """
    if request.user.is_authenticated:
        has_grant = ClaimantAccessGrant.objects.filter(claimant_user=request.user, is_active=True).exists()
        if has_grant:
            return redirect('vault:claimant_dashboard')
        return redirect('vault:dashboard')

    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)
    hardware_hash = get_hardware_fingerprint_hash(request)
    client_tz = get_client_timezone(request)

    if request.method == 'POST' and request.POST.get('action') == 'submit_lockout_callback':
        submitted_id = request.POST.get('incident_id', '').strip()
        phone = request.POST.get('callback_phone', '').strip()
        email = request.POST.get('callback_email', '').strip()
        ok, inc_id, err_msg = record_lockout_callback(
            request=request,
            phone=phone,
            email=email,
            device_hash=device_hash,
            hardware_hash=hardware_hash,
            ip_address=client_ip,
            portal_source='CLAIMANT',
            submitted_incident_id=submitted_id,
        )
        if not ok:
            messages.error(request, err_msg)
        else:
            messages.success(
                request,
                f"Incident {inc_id} verified and logged. Our Security Desk has received your contact details for review."
            )
        return redirect('vault:claimant_login')

    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return render(request, 'registration/claimant_login.html', {
            'vpn_blocked': True,
            'vpn_message': vpn_msg,
        })

    lock_state = evaluate_lockout_state(
        user=None,
        device_hash=device_hash,
        ip_address=client_ip,
        hardware_hash=hardware_hash,
        request=request,
    )
    if lock_state['locked']:
        if request.method == 'POST':
            return redirect('vault:claimant_login')
        return render(request, 'registration/claimant_login.html', {'lockout_state': lock_state})

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        if is_honeypot_triggered(request):
            record_failed_attempt(
                request=request,
                user=None,
                identifier_entered=username or 'BOT_HONEYPOT',
                failure_stage='HONEYPOT',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='CLAIMANT',
                client_timezone=client_tz,
                honeypot_triggered=True,
            )
            return redirect('vault:claimant_login')

        user = authenticate(request, username=username, password=password)
        if user is not None:
            grant = ClaimantAccessGrant.objects.filter(claimant_user=user, is_active=True).first()
            if not grant:
                messages.error(
                    request,
                    "No active claimant docket found for these credentials. "
                    "If you are a citizen vault owner, please sign in via the Citizen Portal."
                )
                return redirect('vault:claimant_login')

            record_successful_login(request, user, device_hash, client_ip, hardware_hash=hardware_hash)
            login(request, user)
            request.session[f'claimant_vault_{grant.access_token}'] = {
                'grant_id': grant.id,
                'policyholder_id': grant.policyholder_id,
                'policy_id': grant.policy_id,
                'reference': grant.payment_reference,
                'claimant_username': user.username,
                'claimant_name': grant.claimant_name,
                'relationship': grant.relationship_to_deceased,
                'claimant_phone': grant.claimant_phone,
                'claimant_ghana_card': grant.claimant_ghana_card,
                'permanent_address': grant.permanent_address,
                'claimant_email': grant.claimant_email,
            }
            request.session['active_claimant_token'] = grant.access_token
            response = redirect('vault:claimant_vault', access_token=grant.access_token)
            attach_trusted_device_cookie(request, response, user)
            return response
        else:
            outcome = record_failed_attempt(
                request=request,
                user=None,
                identifier_entered=username,
                failure_stage='PASSWORD',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='CLAIMANT',
                client_timezone=client_tz,
            )
            if outcome['locked']:
                return redirect('vault:claimant_login')
            messages.error(
                request,
                "Invalid Claimant ID or Access Key. This production portal is actively monitored — verify your details carefully before trying again."
            )
            return redirect('vault:claimant_login')

    return render(request, 'registration/claimant_login.html', {
        'escalation_warning': lock_state.get('escalation_warning', ''),
    })


def claimant_vault_view(request, access_token):
    """
    Dedicated read-only private dashboard. Holds all sensitive estate records
    strictly locked until Lead Admin or Django Admin sets is_team_verified=True.
    """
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
    """
    Lead Admin release switch: approves & releases locked estate details to a
    verified claimant, or re-locks the dossier back into pending team review.
    """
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
def signup_view(request):
    """
    Citizen registration endpoint:
    Atomically creates the citizen account, saves the 20 security recovery keys,
    and redirects cleanly to sign in. Surfaces clear field errors and preserves
    security answers if any duplicate or validation error occurs.
    """
    if request.user.is_authenticated:
        if (
            request.user.is_staff
            or request.user.is_superuser
            or request.user.username.startswith('claimant_')
        ):
            logout(request)
        else:
            return redirect('vault:dashboard')

    if not SecurityQuestion.objects.exists():
        SecurityQuestion.seed_default_questions()
    tiered_pool = SecurityQuestion.get_tiered_pool()

    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)
    hardware_hash = get_hardware_fingerprint_hash(request)
    client_tz = get_client_timezone(request)

    signup_errors = []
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
            'form_render_token': generate_form_render_token('signup'),
            'preserved_sec_keys': preserved_sec_keys,
            'platform_config': platform_config,
            'tiered_pool': tiered_pool,
            'tiers': ['TIER_1', 'TIER_2', 'TIER_3', 'TIER_4'],
            'slots': list(range(1, 6)),
        })

    if request.method == 'POST':
        submitted_email = (request.POST.get('email') or '').strip().lower()
        submitted_username = (request.POST.get('username') or '').strip()

        # 1. Invisible Honeypot or Known Form-Spam Botnet Domain (e.g. formtests.info) -> Instant Permanent Device Seal
        if is_honeypot_triggered(request) or is_known_botnet_email(submitted_email):
            record_failed_attempt(
                request=request,
                user=None,
                identifier_entered=submitted_email or submitted_username or 'SIGNUP_BOT',
                failure_stage='HONEYPOT' if is_honeypot_triggered(request) else 'BOT_DOMAIN',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='SIGNUP',
                client_timezone=client_tz,
                honeypot_triggered=True,
            )
            return redirect('vault:login')

        # 2. Server-Signed Render Timestamp Check (Catches raw script POSTs & sub-second bursts)
        timer_ok, timer_status = validate_form_render_token(
            request, 'signup', min_human_seconds=1.5, bot_ban_seconds=0.8
        )
        if not timer_ok:
            if timer_status == 'bot_trap':
                record_failed_attempt(
                    request=request,
                    user=None,
                    identifier_entered=submitted_email or submitted_username or 'SIGNUP_BOT_TIMER',
                    failure_stage='BOT_TIMER',
                    device_hash=device_hash,
                    ip_address=client_ip,
                    hardware_hash=hardware_hash,
                    portal_source='SIGNUP',
                    client_timezone=client_tz,
                    honeypot_triggered=True,
                )
                return redirect('vault:login')
            signup_errors.append(
                "This registration form session expired or was submitted too quickly. Please review your details and submit again."
            )

        for t in range(1, 5):
            for s in range(1, 6):
                q_val = (request.POST.get(f'question_TIER_{t}_{s}') or '').strip()
                a_val = (request.POST.get(f'answer_TIER_{t}_{s}') or '').strip()
                if q_val or a_val:
                    preserved_sec_keys[f'TIER_{t}_{s}'] = {'q': q_val, 'a': a_val}

        form = SignUpForm(request.POST)
        if not signup_errors and form.is_valid():
            with transaction.atomic():
                user = form.save(commit=False)
                user.user_type = 'POLICYHOLDER'
                user.has_paid_registration_fee = False
                user.save()
                form.save_m2m()  # Saves all 20 security keys safely

            method = form.cleaned_data.get('verification_method')

            if method == 'EMAIL':
                uid = urlsafe_base64_encode(force_bytes(user.pk))
                token = default_token_generator.make_token(user)
                activation_url = request.build_absolute_uri(
                    reverse('vault:activate_account', kwargs={'uidb64': uid, 'token': token})
                )

                email_subject = "InheritanceBox | Confirm Your Registration"
                email_message = (
                    f"Hello {user.first_name or user.username},\n\n"
                    f"Thank you for registering your digital estate ibox on InheritanceBox.\n\n"
                    f"Please click the secure statutory link below to activate your account and configure your identity recovery keys:\n"
                    f"{activation_url}\n\n"
                    f"This link is valid for 24 hours. If you did not initiate this registration, please disregard this email.\n\n"
                    f"InheritanceBox National Registry Desk"
                )

                try:
                    send_mail(
                        subject=email_subject,
                        message=email_message,
                        from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'support@inheritancebox.com'),
                        recipient_list=[user.email],
                        fail_silently=False,
                    )
                    messages.success(
                        request,
                        f"Registration successful! An activation link has been sent to {user.email}. Please verify your email to log in."
                    )
                except Exception:
                    messages.warning(
                        request,
                        "ibox created, but email dispatch timed out. Please try signing in."
                    )
                return redirect('vault:login')
            else:
                messages.success(
                    request,
                    f"ibox account created successfully, {user.first_name or user.username}! Please sign in to activate your ibox."
                )
                return redirect('vault:login')
        else:
            field_labels = {
                'username': 'Username',
                'first_name': 'First Name',
                'last_name': 'Last Name',
                'email': 'Email Address',
                'phone_number': 'Phone Number',
                'ghana_card_number': 'Ghana Card ID',
                'permanent_address': 'Residential Address',
                'password1': 'Password',
                'password2': 'Confirm Password',
                'verification_method': 'Verification Method',
            }
            missing_sec_keys = 0
            for field_name, errors in form.errors.items():
                if field_name.startswith(('question_', 'answer_')):
                    missing_sec_keys += 1
                    continue
                label = field_labels.get(field_name, field_name.replace('_', ' ').title())
                for err in errors:
                    prefix = f"{label}: " if field_name != '__all__' else ""
                    signup_errors.append(f"{prefix}{err}")
            if missing_sec_keys > 0:
                signup_errors.append(
                    f"Security Questions: {missing_sec_keys} recovery key(s) were missing or incomplete. Please open the security keys modal and complete all 20."
                )
    else:
        form = SignUpForm()

    platform_config = PlatformConfiguration.get_solo()
    context = {
        'form': form,
        'signup_errors': signup_errors,
        'preserved_sec_keys': preserved_sec_keys,
        'platform_config': platform_config,
        'tiered_pool': tiered_pool,
        'tiers': ['TIER_1', 'TIER_2', 'TIER_3', 'TIER_4'],
        'slots': list(range(1, 6)),
    }
    return render(request, 'registration/signup.html', context)


def activate_account_view(request, uidb64, token):
    """
    Validates email activation token, marks account active, logs in the user,
    and forces redirection to security recovery keys configuration.
    """
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = CustomUser.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, CustomUser.DoesNotExist):
        user = None

    if user is not None and default_token_generator.check_token(user, token):
        user.is_active = True
        user.save(update_fields=['is_active'])
        login(request, user)
        config = PlatformConfiguration.get_solo()
        req_count = config.required_security_questions if config else 3
        messages.success(
            request,
            f"Email verified successfully! Complete setup by selecting {req_count} statutory security questions."
        )
        return redirect('vault:security_questions_setup')
    else:
        messages.error(
            request,
            "The activation link is invalid or has expired. Please register again or contact support."
        )
        return redirect('vault:login')


@login_required
def security_questions_setup_view(request):
    """
    Mandatory security questions setup gate:
    Validates that exactly 5 questions per tier (4 tiers = 20 total answers)
    are selected and cryptographically hashed for the user.
    """
    user = request.user

    if user.has_security_questions_configured and not request.GET.get('force'):
        return redirect('vault:dashboard')

    tiered_pool = SecurityQuestion.get_tiered_pool()
    tier_keys = ['TIER_1', 'TIER_2', 'TIER_3', 'TIER_4']

    if request.method == 'POST':
        has_tiered_submission = any(f"question_{t}_1" in request.POST or f"tier_{t}_q_1" in request.POST for t in tier_keys)

        if has_tiered_submission:
            errors = []
            selected_qa = []
            all_question_ids = set()

            for tier_code in tier_keys:
                tier_label = tiered_pool.get(tier_code, {}).get('label', tier_code)
                for slot in range(1, 6):
                    q_id = request.POST.get(f"question_{tier_code}_{slot}") or request.POST.get(f"tier_{tier_code}_q_{slot}")
                    ans = (request.POST.get(f"answer_{tier_code}_{slot}") or request.POST.get(f"tier_{tier_code}_a_{slot}") or "").strip()

                    if not q_id:
                        errors.append(f"Please select a question for Slot {slot} under {tier_label}.")
                        continue
                    if not ans:
                        errors.append(f"Please enter an answer for Slot {slot} under {tier_label}.")
                        continue

                    if q_id in all_question_ids:
                        errors.append(f"Question in Slot {slot} ({tier_label}) was selected more than once. Every question must be distinct.")
                        continue

                    q_obj = SecurityQuestion.objects.filter(id=q_id, tier=tier_code, is_active=True).first()
                    if not q_obj:
                        errors.append(f"Invalid question selected for Slot {slot} in {tier_label}.")
                        continue

                    all_question_ids.add(q_id)
                    selected_qa.append((q_obj, ans))

            if not errors and len(selected_qa) == 20:
                with transaction.atomic():
                    UserSecurityAnswer.objects.filter(user=user).delete()
                    for q_obj, raw_ans in selected_qa:
                        ans_record = UserSecurityAnswer(user=user, question=q_obj)
                        ans_record.set_answer(raw_ans)
                        ans_record.save()

                messages.success(request, "All 20 security recovery keys (5 per tier) saved successfully!")

                if not user.has_paid_registration_fee and not (user.is_staff or user.is_superuser):
                    messages.info(request, "Please settle the statutory one-time onboarding fee (GHS 10.00) to open your ibox.")
                    return redirect('vault:login')

                return redirect('vault:dashboard')
            else:
                for err in errors[:5]:
                    messages.error(request, err)
        else:
            form = SecurityQuestionsSetupForm(request.POST)
            if form.is_valid():
                form.save(user=user)
                messages.success(request, "Security recovery keys configured successfully!")
                if not user.has_paid_registration_fee and not (user.is_staff or user.is_superuser):
                    messages.info(request, "Please settle the statutory one-time onboarding fee (GHS 10.00) to open your ibox.")
                    return redirect('vault:login')
                return redirect('vault:dashboard')
    else:
        form = SecurityQuestionsSetupForm()

    context = {
        'form': form,
        'tiered_pool': tiered_pool,
        'tiers': tier_keys,
        'slots': list(range(1, 6)),
    }
    return render(request, 'registration/security_questions_setup.html', context)


@never_cache
def login_view(request):
    if request.user.is_authenticated:
        if request.user.is_superuser:
            return redirect('vault:lead_admin_dashboard')
        elif request.user.is_staff or getattr(request.user, 'user_type', None) in ['STAFF', 'INSURER_ADMIN']:
            return redirect('vault:staff_admin_dashboard')
        return redirect('vault:dashboard')

    next_url = request.POST.get('next') or request.GET.get('next') or '/dashboard/'
    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)
    hardware_hash = get_hardware_fingerprint_hash(request)
    client_tz = get_client_timezone(request)

    login_redirect_url = reverse('vault:login')
    if next_url and next_url != '/dashboard/':
        login_redirect_url += f'?next={next_url}'

    # Capture 'We Are Seeing You' modal Incident ID, phone & email submission while locked
    if request.method == 'POST' and request.POST.get('action') == 'submit_lockout_callback':
        submitted_id = request.POST.get('incident_id', '').strip()
        phone = request.POST.get('callback_phone', '').strip()
        email = request.POST.get('callback_email', '').strip()
        ok, inc_id, err_msg = record_lockout_callback(
            request=request,
            phone=phone,
            email=email,
            device_hash=device_hash,
            hardware_hash=hardware_hash,
            ip_address=client_ip,
            portal_source='CITIZEN',
            submitted_incident_id=submitted_id,
        )
        if not ok:
            messages.error(request, err_msg)
        else:
            messages.success(
                request,
                f"Incident {inc_id} verified and logged. Our Security Desk has received your contact details for review."
            )
        return redirect(login_redirect_url)

    def redirect_with_lockout(lock_state, locked_user=None):
        """Post/Redirect/Get guard: clears POST history so reload/timer expiry never resubmits credentials."""
        request.session.pop('login_security_challenge', None)
        request.session.pop('login_pending_user_id', None)
        request.session['login_lockout_email_sent'] = bool(lock_state.get('email_sent'))
        if locked_user and lock_state.get('lock_scope') == 'STRANGER_SHIELD':
            request.session['login_stranger_shield_user_id'] = locked_user.id
        else:
            request.session.pop('login_stranger_shield_user_id', None)
        return redirect(login_redirect_url)

    # 1. VPN / Proxy / Tor Interception
    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return render(request, 'registration/login.html', {
            'vpn_blocked': True,
            'vpn_message': vpn_msg,
            'next': next_url,
        })

    # 2. Strictly Device-Specific + Stranger-Only Shield Check (Never locks innocent owners or shared Wi-Fi)
    shield_user_id = request.session.get('login_stranger_shield_user_id')
    session_shield_user = (
        CustomUser.objects.filter(id=shield_user_id).first()
        if shield_user_id else None
    )
    device_lock_state = evaluate_lockout_state(
        user=session_shield_user,
        device_hash=device_hash,
        ip_address=client_ip,
        hardware_hash=hardware_hash,
        request=request,
    )
    if device_lock_state['locked']:
        if request.session.get('login_lockout_email_sent'):
            device_lock_state['email_sent'] = True
        if request.method == 'POST':
            return redirect(login_redirect_url)
        dev_only_state = evaluate_lockout_state(
            user=None,
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            request=request,
        )
        if not dev_only_state['locked']:
            request.session.pop('login_stranger_shield_user_id', None)
            request.session.pop('login_lockout_email_sent', None)
        return render(request, 'registration/login.html', {
            'lockout_state': device_lock_state,
            'next': next_url,
        })
    else:
        request.session.pop('login_stranger_shield_user_id', None)
        request.session.pop('login_lockout_email_sent', None)

    def prompt_single_saved_question(target_user):
        """Fetches 1 random question exclusively from the questions answered during registration."""
        saved_answers = list(target_user.security_answers.select_related('question').filter(question__is_active=True))
        user_state = evaluate_lockout_state(
            user=target_user,
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            request=request,
        )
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

        record_successful_login(request, target_user, device_hash, client_ip, hardware_hash=hardware_hash)
        login(request, target_user)
        messages.success(request, f"Welcome back, {target_user.first_name or target_user.username}!")
        response = redirect(next_url)
        attach_trusted_device_cookie(request, response, target_user)
        return response

    if request.method == 'GET':
        request.session.pop('login_security_challenge', None)
        request.session.pop('login_pending_user_id', None)
        return render(request, 'registration/login.html', {
            'next': next_url,
            'escalation_warning': device_lock_state.get('escalation_warning', ''),
        })

    # Invisible Automated Bot Honeypot Interception -> Instant Permanent Seal
    if is_honeypot_triggered(request):
        outcome = record_failed_attempt(
            request=request,
            user=None,
            identifier_entered=(request.POST.get('username') or 'BOT_HONEYPOT').strip(),
            failure_stage='HONEYPOT',
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            portal_source='CITIZEN',
            client_timezone=client_tz,
            honeypot_triggered=True,
        )
        return redirect_with_lockout(outcome)

    action = request.POST.get('action')

    if action == 'verify_security_challenge':
        challenge_data = request.session.get('login_security_challenge')
        if not challenge_data:
            messages.error(request, "Session expired or invalid. Please sign in again.")
            return redirect('vault:login')

        user = get_object_or_404(CustomUser, id=challenge_data.get('user_id'))
        acc_lock = evaluate_lockout_state(
            user=user,
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            request=request,
        )
        if acc_lock['locked']:
            return redirect_with_lockout(acc_lock, locked_user=user)

        question_key = challenge_data.get('question_key')
        question_prompt = challenge_data.get('question_prompt', 'Security Question')
        next_destination = challenge_data.get('next_url', next_url)
        answer = request.POST.get('security_answer', '').strip()

        if user.verify_security_answer(question_key, answer):
            record_successful_login(request, user, device_hash, client_ip, hardware_hash=hardware_hash)
            request.session.pop('login_security_challenge', None)
            request.session.pop('login_pending_user_id', None)
            login(request, user)
            messages.success(request, f"Identity confirmed. Welcome back, {user.first_name or user.username}!")
            response = redirect(next_destination)
            attach_trusted_device_cookie(request, response, user)
            return response
        else:
            outcome = record_failed_attempt(
                request=request,
                user=user,
                identifier_entered=user.username,
                failure_stage='SECURITY_QUESTION',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='CITIZEN',
                client_timezone=client_tz,
            )
            if outcome['locked']:
                return redirect_with_lockout(outcome, locked_user=user)

            messages.error(
                request,
                "Incorrect security answer. This is a live production estate vault — verify your answer carefully before attempting again."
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

    matched_user, ambiguity_error = resolve_login_identifier(username_or_card)
    if ambiguity_error:
        messages.warning(request, ambiguity_error)
        return redirect(login_redirect_url)

    if matched_user and not (matched_user.is_superuser or matched_user.is_staff):
        acc_lock = evaluate_lockout_state(
            user=matched_user,
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            request=request,
        )
        if acc_lock['locked']:
            return redirect_with_lockout(acc_lock, locked_user=matched_user)

    if matched_user and not matched_user.is_active:
        messages.error(
            request,
            "This account is pending email activation or suspended. Please check your email or contact support."
        )
        return redirect(login_redirect_url)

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

    tracked_user = matched_user if (matched_user and not (matched_user.is_superuser or matched_user.is_staff)) else None
    outcome = record_failed_attempt(
        request=request,
        user=tracked_user,
        identifier_entered=username_or_card,
        failure_stage='PASSWORD',
        device_hash=device_hash,
        ip_address=client_ip,
        hardware_hash=hardware_hash,
        portal_source='CITIZEN',
        client_timezone=client_tz,
    )

    if outcome['locked']:
        return redirect_with_lockout(outcome, locked_user=tracked_user)

    messages.error(
        request,
        "Invalid credentials. This is a live production national estate system — verify your details carefully. Repeated unsuccessful attempts immediately restrict access and preserve your network trace."
    )
    return redirect(login_redirect_url)


def forgot_password_view(request):
    """
    Dual-Path Password Recovery Flow.
    """
    if request.user.is_authenticated:
        return redirect('vault:dashboard')

    if request.method == 'GET':
        if request.GET.get('reset'):
            request.session.pop('pwd_recovery_user_id', None)
            request.session.pop('pwd_reset_questions', None)
            request.session.pop('pwd_reset_attempts', None)
            return redirect('vault:forgot_password')

        user_id = request.session.get('pwd_recovery_user_id')
        if user_id:
            user = CustomUser.objects.filter(id=user_id, is_active=True).first()
            if user:
                questions = request.session.get('pwd_reset_questions')
                if questions:
                    return render(request, 'registration/forgot_password.html', {
                        'stage': 'questions',
                        'questions': questions,
                        'attempts': request.session.get('pwd_reset_attempts', 0),
                        'target_user': user,
                    })

                masked_email = None
                if user.email:
                    parts = user.email.split('@')
                    user_part = parts[0]
                    domain_part = parts[1] if len(parts) > 1 else ''
                    masked_email = f"{user_part[:2]}***@{domain_part}"

                return render(request, 'registration/forgot_password.html', {
                    'stage': 'select_path',
                    'target_user': user,
                    'masked_email': masked_email,
                    'has_questions': bool(user.get_security_questions()),
                })

        return render(request, 'registration/forgot_password.html', {'stage': 'lookup'})

    action = request.POST.get('action')

    if action == 'lookup_citizen':
        identifier = request.POST.get('identifier', '').strip()
        user = CustomUser.find_by_identifier(identifier)

        if not user or not user.is_active:
            messages.error(request, "No registered citizen vault matches that identifier. Check for typos or re-enter your registered details.")
            return render(request, 'registration/forgot_password.html', {'stage': 'lookup', 'identifier': identifier})

        if user.is_superuser or user.is_staff or getattr(user, 'user_type', None) in ['STAFF', 'INSURER_ADMIN']:
            messages.error(request, "Administrative accounts cannot use citizen recovery. Please contact registry operations.")
            return redirect('vault:admin_login')

        request.session['pwd_recovery_user_id'] = user.id
        request.session.pop('pwd_reset_questions', None)
        request.session.pop('pwd_reset_attempts', None)

        masked_email = None
        if user.email:
            parts = user.email.split('@')
            user_part = parts[0]
            domain_part = parts[1] if len(parts) > 1 else ''
            masked_email = f"{user_part[:2]}***@{domain_part}"

        return render(request, 'registration/forgot_password.html', {
            'stage': 'select_path',
            'target_user': user,
            'masked_email': masked_email,
            'has_questions': bool(user.get_security_questions()),
        })

    elif action == 'send_email_link':
        user_id = request.session.get('pwd_recovery_user_id')
        user = get_object_or_404(CustomUser, id=user_id) if user_id else None

        if not user or not user.email:
            messages.error(request, "No email address on file for this vault. Please use the Statutory Questions path.")
            return redirect('vault:forgot_password')

        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        reset_url = request.build_absolute_uri(
            reverse('vault:reset_password_confirm', kwargs={'uidb64': uid, 'token': token})
        )

        email_subject = "InheritanceBox | Password Reset Confirmation"
        email_message = (
            f"Hello {user.first_name or user.username},\n\n"
            f"A password reset request was initiated for your InheritanceBox digital vault.\n\n"
            f"Click the link below to set your new password:\n"
            f"{reset_url}\n\n"
            f"This link is valid for 24 hours. If you did not request a password reset, you can safely ignore this email.\n\n"
            f"InheritanceBox National Registry Desk"
        )

        try:
            send_mail(
                subject=email_subject,
                message=email_message,
                from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'support@inheritancebox.com'),
                recipient_list=[user.email],
                fail_silently=False,
            )
            messages.success(request, f"A secure reset link has been dispatched to {user.email}.")
        except Exception:
            messages.warning(request, "Reset link prepared, but delivery timed out. Please check your email inbox shortly.")

        request.session.pop('pwd_recovery_user_id', None)
        return render(request, 'registration/forgot_password.html', {
            'stage': 'email_sent',
            'user_email': user.email,
        })

    elif action == 'start_security_questions':
        user_id = request.session.get('pwd_recovery_user_id')
        user = get_object_or_404(CustomUser, id=user_id) if user_id else None

        if not user:
            messages.error(request, "Session expired. Please enter your account identifier again.")
            return redirect('vault:forgot_password')

        questions = user.get_security_questions()
        if not questions:
            messages.error(request, "No statutory questions are configured on this account. Please use the email reset option.")
            return redirect('vault:forgot_password')

        request.session['pwd_reset_questions'] = questions
        request.session['pwd_reset_attempts'] = 0

        return render(request, 'registration/forgot_password.html', {
            'stage': 'questions',
            'questions': questions,
            'attempts': 0,
            'target_user': user,
        })

    elif action == 'verify_all_security_answers':
        user_id = request.session.get('pwd_recovery_user_id')
        questions = request.session.get('pwd_reset_questions', [])
        attempts = request.session.get('pwd_reset_attempts', 0)

        if not user_id or not questions:
            messages.error(request, "Session expired. Please enter your account identifier to begin.")
            return redirect('vault:forgot_password')

        user = get_object_or_404(CustomUser, id=user_id)

        all_passed = True
        for q in questions:
            user_input = request.POST.get(f"answer_{q['id']}", '').strip()
            if not user.verify_security_answer(q['id'], user_input):
                all_passed = False
                break

        if all_passed:
            request.session.pop('pwd_recovery_user_id', None)
            request.session.pop('pwd_reset_questions', None)
            request.session.pop('pwd_reset_attempts', None)
            request.session['can_reset_password_user_id'] = user.id
            messages.success(request, "Statutory questions verified! Please enter your new password.")
            return redirect('vault:reset_password_direct')

        attempts += 1
        request.session['pwd_reset_attempts'] = attempts
        request.session.modified = True

        if attempts >= 3:
            if user.email:
                uid = urlsafe_base64_encode(force_bytes(user.pk))
                token = default_token_generator.make_token(user)
                reset_url = request.build_absolute_uri(
                    reverse('vault:reset_password_confirm', kwargs={'uidb64': uid, 'token': token})
                )
                email_subject = "InheritanceBox | Password Reset (Question Attempts Exceeded)"
                email_message = (
                    f"Hello {user.first_name or user.username},\n\n"
                    f"Three consecutive incorrect security answer attempts (3/3) were recorded for your vault.\n\n"
                    f"To restore your account securely, click the link below:\n"
                    f"{reset_url}\n\n"
                    f"InheritanceBox National Registry Desk"
                )
                try:
                    send_mail(
                        subject=email_subject,
                        message=email_message,
                        from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'support@inheritancebox.com'),
                        recipient_list=[user.email],
                        fail_silently=False,
                    )
                except Exception:
                    pass

            request.session.pop('pwd_recovery_user_id', None)
            request.session.pop('pwd_reset_questions', None)
            request.session.pop('pwd_reset_attempts', None)

            return render(request, 'registration/forgot_password.html', {
                'stage': 'email_sent',
                'user_email': user.email,
                'max_attempts_exceeded': True,
            })

        remaining = 3 - attempts
        messages.error(
            request,
            f"One or more security answers are incorrect. Attempt {attempts} of 3 ({remaining} attempt{'s' if remaining != 1 else ''} remaining)."
        )
        return render(request, 'registration/forgot_password.html', {
            'stage': 'questions',
            'questions': questions,
            'attempts': attempts,
            'target_user': user,
        })

    return redirect('vault:forgot_password')


def reset_password_direct_view(request):
    """
    Direct password reset screen unlocked immediately after passing all security questions.
    """
    user_id = request.session.get('can_reset_password_user_id')
    if not user_id:
        messages.error(request, "Unauthorized password reset session. Please verify your identity first.")
        return redirect('vault:login')

    user = get_object_or_404(CustomUser, id=user_id)

    if request.method == 'POST':
        new_password = request.POST.get('new_password', '').strip()
        confirm_password = request.POST.get('confirm_password', '').strip()

        if len(new_password) < 6:
            messages.error(request, "Password must be at least 6 characters long.")
        elif new_password != confirm_password:
            messages.error(request, "Passwords do not match. Please re-enter.")
        else:
            user.set_password(new_password)
            user.save()
            request.session.pop('can_reset_password_user_id', None)
            messages.success(request, "Password updated successfully! Please sign in with your new password.")
            return redirect('vault:login')

    return render(request, 'registration/reset_password.html', {'user_obj': user, 'is_direct': True})


def reset_password_confirm_view(request, uidb64, token):
    """
    Password reset screen reached via the automated fallback email link after 3 failed attempts.
    """
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = CustomUser.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, CustomUser.DoesNotExist):
        user = None

    if user is None or not default_token_generator.check_token(user, token):
        messages.error(request, "The password reset link is invalid or has expired. Please request a new one.")
        return redirect('vault:login')

    if request.method == 'POST':
        new_password = request.POST.get('new_password', '').strip()
        confirm_password = request.POST.get('confirm_password', '').strip()

        if len(new_password) < 6:
            messages.error(request, "Password must be at least 6 characters long.")
        elif new_password != confirm_password:
            messages.error(request, "Passwords do not match. Please re-enter.")
        else:
            user.set_password(new_password)
            user.save()
            messages.success(request, "Password updated successfully! Please sign in with your new password.")
            return redirect('vault:login')

    return render(request, 'registration/reset_password.html', {
        'user_obj': user,
        'uidb64': uidb64,
        'token': token,
        'is_direct': False,
    })


@login_required
def verify_registration_fee_view(request):
    """
    Verifies one-time GHS 10.00 statutory onboarding fee paid via Paystack
    and immediately activates the citizen profile.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST

    reference = data.get('reference')
    if not reference:
        return JsonResponse({'status': 'error', 'message': 'Payment reference required.'}, status=400)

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
        return JsonResponse({'status': 'error', 'message': 'Payment verification failed.'}, status=400)

    with transaction.atomic():
        request.user.has_paid_registration_fee = True
        request.user.registration_payment_reference = reference
        request.user.save(update_fields=['has_paid_registration_fee', 'registration_payment_reference'])

    messages.success(request, "Statutory registration fee of GHS 10.00 settled! Your citizen account is now verified.")
    return JsonResponse({'status': 'success', 'message': 'Registration fee verified successfully.'})


@login_required
def dashboard_view(request):
    user = request.user

    if user.is_superuser:
        messages.warning(request, "Lead Admins cannot hold personal estate vaults in this session. Please register or log in with a citizen account.")
        return redirect('vault:lead_admin_dashboard')
    elif user.is_staff or getattr(user, 'user_type', None) in ['STAFF', 'INSURER_ADMIN']:
        messages.warning(request, "Operations staff cannot hold personal estate vaults in this session. Please register or log in with a citizen account.")
        return redirect('vault:staff_admin_dashboard')

    if user.username.startswith('claimant_'):
        return redirect('vault:claimant_dashboard')

    if not user.has_security_questions_configured and not (user.is_staff or user.is_superuser):
        messages.warning(
            request,
            "Security configuration incomplete: Please configure your security recovery keys to enter your vault."
        )
        return redirect('vault:security_questions_setup')

    if not user.has_paid_registration_fee and not (user.is_staff or user.is_superuser):
        messages.info(request, "Please settle the statutory one-time onboarding fee (GHS 10.00) to open your vault.")
        return redirect('vault:login')

    contact_query = request.GET.get('contact_q', '').strip()
    policy_query = request.GET.get('policy_q', '').strip()

    emergency_contacts = EmergencyContact.objects.filter(user=user)
    if contact_query:
        emergency_contacts = emergency_contacts.filter(
            Q(full_name__icontains=contact_query)
            | Q(relationship__icontains=contact_query)
            | Q(phone_number__icontains=contact_query)
            | Q(email__icontains=contact_query)
        )

    policies = PolicyRecord.objects.filter(policyholder=user).select_related('insurer')
    if policy_query:
        policies = policies.filter(
            Q(policy_number__icontains=policy_query)
            | Q(insurer__name__icontains=policy_query)
            | Q(policy_type__icontains=policy_query)
        )

    assets = AssetRecord.objects.filter(user=user)
    documents = EstateDocument.objects.filter(user=user)
    bank_accounts = BankAccount.objects.filter(user=user)
    investments = InvestmentHolding.objects.filter(user=user)

    search_query = request.GET.get('search_q', '').strip()
    search_results = []
    has_searched = False
    is_self_search = False

    if search_query:
        has_searched = True
        clean_digits = re.sub(r'\D', '', search_query)
        user_digits = user.clean_card_digits

        if (
            (user.ghana_card_number and user.ghana_card_number.upper() == search_query.upper())
            or (clean_digits and user_digits and clean_digits == user_digits)
            or search_query.lower() in [user.username.lower(), user.first_name.lower(), user.last_name.lower()]
        ):
            is_self_search = True
        else:
            user_q = (
                Q(first_name__icontains=search_query)
                | Q(last_name__icontains=search_query)
                | Q(username__icontains=search_query)
                | Q(ghana_card_number__icontains=search_query)
            )
            if clean_digits:
                user_q |= Q(ghana_card_number__icontains=clean_digits)

            matched_users = CustomUser.objects.filter(user_q).exclude(id=user.id)

            policy_q = (
                Q(policyholder__in=matched_users)
                | Q(policyholder__first_name__icontains=search_query)
                | Q(policyholder__last_name__icontains=search_query)
                | Q(policyholder__username__icontains=search_query)
                | Q(policyholder__ghana_card_number__icontains=search_query)
            )
            if clean_digits:
                policy_q |= Q(policyholder__ghana_card_number__icontains=clean_digits)

            search_results = list(
                PolicyRecord.objects.filter(policy_q, is_active=True)
                .exclude(policyholder=user)
                .select_related('policyholder', 'insurer')
            )

    platform_config = PlatformConfiguration.get_solo()

    if request.method == 'POST':
        action = request.POST.get('action')

        if action == 'update_profile':
            profile_form = ProfileUpdateForm(request.POST, instance=user)
            if profile_form.is_valid():
                profile_form.save()
                messages.success(request, 'Profile details updated successfully.')
                return redirect('vault:dashboard')

        elif action == 'add_emergency_contact':
            contact_form = EmergencyContactForm(request.POST)
            if contact_form.is_valid():
                contact = contact_form.save(commit=False)
                contact.user = user
                contact.save()
                messages.success(request, 'Emergency contact added.')
                return redirect('vault:dashboard')
            else:
                for errors in contact_form.errors.values():
                    for err in errors:
                        messages.error(request, err)
                return redirect('vault:dashboard')

        elif action == 'edit_emergency_contact':
            contact_id = request.POST.get('contact_id')
            contact = get_object_or_404(EmergencyContact, id=contact_id, user=user)
            edit_form = EmergencyContactForm(request.POST, instance=contact)
            if edit_form.is_valid():
                edit_form.save()
                messages.success(request, f'Emergency contact "{contact.full_name}" updated successfully.')
            else:
                for errors in edit_form.errors.values():
                    for err in errors:
                        messages.error(request, err)
            return redirect('vault:dashboard')

        elif action == 'delete_emergency_contact':
            contact_id = request.POST.get('contact_id')
            contact = get_object_or_404(EmergencyContact, id=contact_id, user=user)
            contact_name = contact.full_name
            contact.delete()
            messages.success(request, f'Emergency contact "{contact_name}" removed from your vault.')
            return redirect('vault:dashboard')

        elif action in ['add_policy', 'edit_policy']:
            if not platform_config.module_policies_enabled:
                messages.warning(request, "The Insurance Policies module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            has_subscription = hasattr(user, 'subscription') and user.subscription and user.subscription.is_valid
            if not has_subscription:
                messages.error(
                    request,
                    "An active estate vault subscription is required to link and manage insurance policies. Please choose a protection plan."
                )
                return redirect('vault:pricing')

            policy_form = PolicyRecordForm(request.POST)
            if policy_form.is_valid():
                policy = policy_form.save(commit=False)
                policy.policyholder = user
                policy.save()
                messages.success(request, 'Insurance policy linked to your vault.')
                return redirect('vault:dashboard')
            else:
                for errors in policy_form.errors.values():
                    for err in errors:
                        messages.error(request, err)
                return redirect('vault:dashboard')

        elif action == 'edit_policy':
            policy_id = request.POST.get('policy_id')
            policy = get_object_or_404(PolicyRecord, id=policy_id, policyholder=user)
            edit_policy_form = PolicyRecordForm(request.POST, instance=policy)
            if edit_policy_form.is_valid():
                edit_policy_form.save()
                messages.success(request, f'Policy "{policy.policy_number}" updated successfully.')
            else:
                for errors in edit_policy_form.errors.values():
                    for err in errors:
                        messages.error(request, err)
            return redirect('vault:dashboard')

        elif action == 'delete_policy':
            policy_id = request.POST.get('policy_id')
            policy = get_object_or_404(PolicyRecord, id=policy_id, policyholder=user)
            num = policy.policy_number
            policy.delete()
            messages.success(request, f'Policy "{num}" removed from your vault.')
            return redirect('vault:dashboard')

        elif action == 'add_asset':
            if not platform_config.module_assets_enabled:
                messages.warning(request, "Property & Assets module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            asset_form = AssetRecordForm(request.POST, request.FILES)
            if asset_form.is_valid():
                asset = asset_form.save(commit=False)
                asset.user = user
                asset.save()
                messages.success(request, 'Property/Asset record secured.')
                return redirect('vault:dashboard')

        elif action == 'add_document':
            if not platform_config.module_wills_enabled:
                messages.warning(request, "Digital Wills & Deeds module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            doc_form = EstateDocumentForm(request.POST, request.FILES)
            if doc_form.is_valid():
                doc = doc_form.save(commit=False)
                doc.user = user
                doc.save()
                messages.success(request, 'Digital Will / Legal Document deposited.')
                return redirect('vault:dashboard')

        elif action == 'add_bank_account':
            if not platform_config.module_banks_enabled:
                messages.warning(request, "Bank Accounts module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')
            bank_name = request.POST.get('bank_name', '').strip()
            branch_name = request.POST.get('branch_name', '').strip()
            account_number = request.POST.get('account_number', '').strip()
            account_type = request.POST.get('account_type', 'SAVINGS').strip()
            currency = request.POST.get('currency', 'GHS').strip()
            estimated_balance = request.POST.get('estimated_balance') or None
            instructions = request.POST.get('instructions', '').strip()
            document_proof = request.FILES.get('document_proof')

            if bank_name and account_number:
                BankAccount.objects.create(
                    user=user,
                    bank_name=bank_name,
                    branch_name=branch_name,
                    account_number=account_number,
                    account_type=account_type,
                    currency=currency,
                    estimated_balance=estimated_balance,
                    instructions=instructions,
                    document_proof=document_proof,
                )
                messages.success(request, f"Bank record for {bank_name} secured in vault.")
            else:
                messages.error(request, "Bank Name and Account Number are required.")
            return redirect('vault:dashboard')

        elif action == 'delete_bank_account':
            bank_id = request.POST.get('bank_id')
            account = get_object_or_404(BankAccount, id=bank_id, user=user)
            account.delete()
            messages.success(request, "Bank account record deleted.")
            return redirect('vault:dashboard')

        elif action == 'add_investment':
            if not platform_config.module_investments_enabled:
                messages.warning(request, "Investments & T-Bills module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            institution_or_broker = request.POST.get('institution_or_broker', '').strip()
            investment_type = request.POST.get('investment_type', 'TREASURY_BILL').strip()
            portfolio_reference = request.POST.get('portfolio_reference', '').strip()
            title = request.POST.get('title', '').strip()
            face_or_invested_value = request.POST.get('face_or_invested_value') or None
            maturity_date = request.POST.get('maturity_date') or None
            notes = request.POST.get('notes', '').strip()
            document_proof = request.FILES.get('document_proof')

            if institution_or_broker and title and portfolio_reference:
                InvestmentHolding.objects.create(
                    user=user,
                    institution_or_broker=institution_or_broker,
                    investment_type=investment_type,
                    portfolio_reference=portfolio_reference,
                    title=title,
                    face_or_invested_value=face_or_invested_value,
                    maturity_date=maturity_date,
                    notes=notes,
                    document_proof=document_proof,
                )
                messages.success(request, f"Investment '{title}' secured in ledger.")
            else:
                messages.error(request, "Institution, Asset Title, and Reference Number are required.")
            return redirect('vault:dashboard')

        elif action == 'delete_investment':
            inv_id = request.POST.get('investment_id')
            holding = get_object_or_404(InvestmentHolding, id=inv_id, user=user)
            holding.delete()
            messages.success(request, "Investment record deleted.")
            return redirect('vault:dashboard')

        elif action == 'cancel_subscription':
            sub = getattr(user, 'subscription', None)
            if sub and sub.status == 'ACTIVE':
                if sub.paystack_subscription_code:
                    headers = {
                        "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
                        "Content-Type": "application/json",
                    }
                    payload = {
                        "code": sub.paystack_subscription_code,
                        "token": sub.paystack_authorization_code or "",
                    }
                    try:
                        requests.post(
                            "https://api.paystack.co/subscription/disable",
                            headers=headers,
                            json=payload,
                            timeout=8
                        )
                    except Exception:
                        pass

                sub.status = 'CANCELLED'
                sub.auto_renew = False
                sub.save(update_fields=['status', 'auto_renew'])
                messages.success(
                    request,
                    'Your active subscription has been cancelled. You can now select and activate a new plan on the pricing page.'
                )
            return redirect('vault:dashboard')

        elif action == 'add_memory':
            if not platform_config.module_memories_enabled:
                messages.warning(request, "Memory Lane & Keepsakes module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            mem_form = CitizenMemoryForm(request.POST, request.FILES)
            if mem_form.is_valid():
                memory = mem_form.save(commit=False)
                memory.user = user
                memory.save()
                messages.success(request, f"Keepsake for '{memory.prompt.title}' deposited in your digital time capsule.")
            else:
                for error in mem_form.errors.values():
                    messages.error(request, error)
            return redirect('vault:dashboard')

        elif action == 'delete_memory':
            mem_id = request.POST.get('memory_id')
            memory = get_object_or_404(CitizenMemory, id=mem_id, user=user)
            prompt_name = memory.prompt.title
            memory.delete()
            messages.success(request, f"Milestone entry for '{prompt_name}' removed from your vault.")
            return redirect('vault:dashboard')

        elif action == 'suggest_milestone':
            if not platform_config.module_memories_enabled:
                messages.warning(request, "Milestone suggestions are currently unavailable.")
                return redirect('vault:dashboard')

            sug_form = MilestoneSuggestionForm(request.POST)
            if sug_form.is_valid():
                milestone = sug_form.save(commit=False)
                milestone.status = 'PENDING_REVIEW'
                milestone.suggested_by = user
                milestone.is_active = True
                milestone.save()
                messages.success(
                    request,
                    f"Milestone '{milestone.title}' submitted for administrative review. It will appear in the vault once approved."
                )
            else:
                for error in sug_form.errors.values():
                    messages.error(request, error)
            return redirect('vault:dashboard')

        elif action == 'add_family_member':
            if not platform_config.module_family_tree_enabled:
                messages.warning(request, "Family Tree module is currently in Coming Soon mode.")
                return redirect('vault:dashboard')

            fam_form = FamilyMemberForm(request.POST, request.FILES, user=user)
            if fam_form.is_valid():
                relative = fam_form.save(commit=False)
                relative.user = user
                relative.save()
                messages.success(request, f"{relative.full_name} ({relative.get_relationship_display()}) registered on your family tree.")
            else:
                for error in fam_form.errors.values():
                    messages.error(request, error)
            return redirect('vault:dashboard')

        elif action == 'delete_family_member':
            member_id = request.POST.get('member_id')
            relative = get_object_or_404(FamilyMember, id=member_id, user=user)
            name = relative.full_name
            relative.delete()
            messages.success(request, f"{name} removed from your family lineage.")
            return redirect('vault:dashboard')

    has_active_subscription = hasattr(user, 'subscription') and user.subscription and user.subscription.is_valid

    memories = user.memories.select_related('prompt').order_by('-created_at')
    family_members = user.family_tree_members.select_related('linked_emergency_contact').order_by('relationship', 'full_name')

    cutoff_24h = timezone.now() - timedelta(hours=24)
    my_suggestions = user.suggested_milestones.filter(
        Q(status='PENDING_REVIEW') |
        Q(status='APPROVED') |
        Q(status='REJECTED', updated_at__gte=cutoff_24h)
    ).order_by('-created_at')

    if not MilestonePrompt.objects.exists():
        MilestonePrompt.seed_default_prompts()

    approved_prompts_count = MilestonePrompt.objects.filter(status='APPROVED', is_active=True).count()

    security_answers = (
        user.security_answers.select_related('question')
        .order_by('question__tier', 'question__display_order', 'id')
    )

    # Map which folder modules the current user has active recurring access to
    user_active_modules = set(
        user.module_subscriptions.filter(
            status='ACTIVE',
            current_period_end__gte=timezone.now()
        ).values_list('module__slug', flat=True)
    )

    context = {
        'profile_form': ProfileUpdateForm(instance=user),
        'contact_form': EmergencyContactForm(),
        'policy_form': PolicyRecordForm(),
        'asset_form': AssetRecordForm(),
        'doc_form': EstateDocumentForm(),
        'memory_form': CitizenMemoryForm(),
        'milestone_suggestion_form': MilestoneSuggestionForm(),
        'family_member_form': FamilyMemberForm(user=user),
        'emergency_contacts': emergency_contacts,
        'policies': policies,
        'assets': assets,
        'documents': documents,
        'bank_accounts': bank_accounts,
        'investments': investments,
        'memories': memories,
        'family_members': family_members,
        'my_suggestions': my_suggestions,
        'approved_prompts_count': approved_prompts_count,
        'security_answers': security_answers,
        'total_sq_count': security_answers.count(),
        'contact_query': contact_query,
        'policy_query': policy_query,
        'search_query': search_query,
        'search_results': search_results,
        'has_searched': has_searched,
        'is_self_search': is_self_search,
        'has_active_subscription': has_active_subscription,
        'user_active_modules': user_active_modules,
        'platform_config': platform_config,
        'paystack_public_key': getattr(settings, 'PAYSTACK_PUBLIC_KEY', 'pk_test_f74c99ee13063ecc39fd9af4be16f23de21a11b3'),
    }
    return render(request, 'dashboard.html', context)


# ====================================================
# Administrative Portals & National Oversight
# ====================================================

@login_required
@lead_admin_required
def lead_admin_dashboard_view(request):
    """
    Lead Admin Dashboard: National telemetry oversight, fraud investigations,
    3-angle biometric audit inspections, full policyholder estate inventories,
    and verified next-of-kin claimant dossiers.
    """
    active_role = request.session.get('active_admin_role')
    
    if active_role == 'STAFF':
        return redirect('/portal/admin/dashboard/?conflict=lead')

    request.session['active_admin_role'] = 'LEAD'

    platform_config = PlatformConfiguration.get_solo()

    if request.method == 'POST' and request.POST.get('action') == 'update_platform_config':
        new_fee = request.POST.get('unlock_fee', '').strip()
        annual_fee = request.POST.get('annual_subscription_fee', '').strip()
        reg_fee = (request.POST.get('registration_fee') or request.POST.get('quarterly_subscription_fee') or '').strip()
        annual_plan_code = request.POST.get('paystack_annual_plan_code', '').strip()
        req_questions = request.POST.get('required_security_questions', '').strip()

        updated_fields = []
        paystack_sync_notes = []

        if req_questions:
            try:
                parsed_q = int(req_questions)
                if parsed_q > 0:
                    platform_config.required_security_questions = parsed_q
                    updated_fields.append('required security questions count')
            except ValueError:
                pass

        headers = {
            "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
            "Content-Type": "application/json",
        }

        try:
            if new_fee:
                parsed_fee = float(new_fee)
                if parsed_fee > 0:
                    platform_config.unlock_fee = parsed_fee
                    updated_fields.append('unlock fee')

            if reg_fee:
                parsed_reg = float(reg_fee)
                if parsed_reg > 0:
                    platform_config.registration_fee = parsed_reg
                    updated_fields.append('statutory registration fee')

            if annual_plan_code:
                platform_config.paystack_annual_plan_code = annual_plan_code
                updated_fields.append('annual plan code')

            if annual_fee:
                parsed_annual = float(annual_fee)
                if parsed_annual > 0:
                    platform_config.annual_subscription_fee = parsed_annual
                    updated_fields.append('annual retainer fee')

                    if platform_config.paystack_annual_plan_code:
                        try:
                            put_resp = requests.put(
                                f"https://api.paystack.co/plan/{platform_config.paystack_annual_plan_code}",
                                headers=headers,
                                json={"amount": int(parsed_annual * 100)},
                                timeout=8
                            )
                            put_data = put_resp.json()
                            if put_data.get('status'):
                                paystack_sync_notes.append("Paystack Annual plan updated")
                            else:
                                paystack_sync_notes.append(f"Paystack Annual: {put_data.get('message', 'Update failed')}")
                        except Exception as err:
                            paystack_sync_notes.append(f"Paystack Annual sync offline ({str(err)})")

            if updated_fields:
                platform_config.save()
                success_msg = f"Dashboard updated: {', '.join(updated_fields)}."
                if paystack_sync_notes:
                    success_msg += f" [{'; '.join(paystack_sync_notes)}]"
                messages.success(request, success_msg)
            else:
                messages.error(request, "No valid pricing or configuration changes were submitted.")
        except (ValueError, TypeError):
            messages.error(request, "Invalid numeric value submitted for statutory fees.")

        request.session.modified = True

    elif request.method == 'POST' and request.POST.get('action') == 'sync_paystack_plans':
        headers = {
            "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
            "Content-Type": "application/json",
        }
        synced_plans = []
        errors = []

        if platform_config.paystack_annual_plan_code:
            try:
                resp = requests.get(
                    f"https://api.paystack.co/plan/{platform_config.paystack_annual_plan_code}",
                    headers=headers,
                    timeout=8
                )
                res_data = resp.json()
                if res_data.get('status') and 'data' in res_data:
                    plan_data = res_data['data']
                    platform_config.annual_subscription_fee = float(plan_data.get('amount', 0)) / 100.0
                    synced_plans.append(f"Annual: GHS {platform_config.annual_subscription_fee:.2f}")
                else:
                    errors.append(f"Annual Plan ({platform_config.paystack_annual_plan_code}): {res_data.get('message', 'Failed')}")
            except Exception as e:
                errors.append(f"Annual Plan network error: {str(e)}")

        if synced_plans:
            platform_config.save()
            messages.success(request, f"Synced live from Paystack: {' | '.join(synced_plans)}.")
        if errors:
            messages.error(request, f"Paystack sync alerts: {', '.join(errors)}")

        request.session.modified = True

    elif request.method == 'POST' and request.POST.get('action') == 'approve_milestone':
        prompt_id = request.POST.get('prompt_id')
        prompt = get_object_or_404(MilestonePrompt, id=prompt_id)
        prompt.status = 'APPROVED'
        prompt.is_active = True
        prompt.save(update_fields=['status', 'is_active'])
        messages.success(request, f"Milestone '{prompt.title}' approved! It is now live across citizen dashboards.")
        return redirect('vault:lead_admin_dashboard')

    elif request.method == 'POST' and request.POST.get('action') == 'reject_milestone':
        prompt_id = request.POST.get('prompt_id')
        prompt = get_object_or_404(MilestonePrompt, id=prompt_id)
        prompt.status = 'REJECTED'
        prompt.updated_at = timezone.now()
        prompt.save(update_fields=['status', 'updated_at'])
        messages.warning(request, f"Milestone suggestion '{prompt.title}' was rejected.")
        return redirect('vault:lead_admin_dashboard')

    elif request.method == 'POST' and request.POST.get('action') == 'delete_prohibited_memory':
        memory_id = request.POST.get('memory_id')
        memory = get_object_or_404(CitizenMemory, id=memory_id)
        violator = memory.user
        memory.delete()
        messages.success(request, f"Prohibited keepsake asset from {violator.username} permanently deleted.")
        return redirect('vault:lead_admin_dashboard')

    elif request.method == 'POST' and request.POST.get('action') == 'ban_violator_vault':
        user_id = request.POST.get('user_id')
        violator = get_object_or_404(CustomUser, id=user_id)
        violator.is_active = False
        violator.save(update_fields=['is_active'])
        messages.error(
            request,
            f"VAULT REVOKED: Account for {violator.username} ({violator.ghana_card_number}) has been permanently suspended for content policy violations."
        )
        return redirect('vault:lead_admin_dashboard')

    base_policyholders = CustomUser.objects.filter(
        user_type='POLICYHOLDER',
        is_staff=False,
        is_superuser=False
    )
    total_users = base_policyholders.count()
    total_policies = PolicyRecord.objects.filter(is_active=True).count()
    total_claims = PolicyClaim.objects.count()
    total_audits = ClaimSecurityAuditLog.objects.count()
    flagged_audits_count = ClaimSecurityAuditLog.objects.filter(is_matched=False).count()

    settled_policies = PolicyRecord.objects.filter(policy_status='SETTLED').prefetch_related('claims')
    total_disbursed = sum(p.statutory_disbursement_value for p in settled_policies)

    telemetry_q = request.GET.get('telemetry_q', '').strip()
    telemetry_status = request.GET.get('telemetry_status', '').strip()
    policyholder_q = request.GET.get('policyholder_q', '').strip()
    claimant_q = request.GET.get('claimant_q', '').strip()

    recent_audits = ClaimSecurityAuditLog.objects.select_related(
        'policy', 'policyholder'
    ).order_by('-created_at')

    if telemetry_q:
        clean_digits = re.sub(r'\D', '', telemetry_q)
        q_telemetry = (
            Q(claimant_name__icontains=telemetry_q)
            | Q(claimant_ghana_card__icontains=telemetry_q)
            | Q(relationship_stated__icontains=telemetry_q)
            | Q(policy__policy_number__icontains=telemetry_q)
            | Q(ip_address__icontains=telemetry_q)
        )
        if clean_digits:
            q_telemetry |= Q(claimant_ghana_card__icontains=clean_digits)
        recent_audits = recent_audits.filter(q_telemetry)

    if telemetry_status == 'MATCH':
        recent_audits = recent_audits.filter(is_matched=True)
    elif telemetry_status == 'FLAGGED':
        recent_audits = recent_audits.filter(is_matched=False)

    recent_audits = recent_audits[:50]

    recent_claims = PolicyClaim.objects.select_related(
        'policy', 'policy__insurer', 'policy__policyholder'
    ).order_by('-created_at')[:20]

    insurers = InsuranceCompany.objects.annotate(
        active_policies_count=Count('issued_policies')
    ).order_by('-is_verified', 'name')

    policyholders = base_policyholders

    if policyholder_q:
        clean_digits = re.sub(r'\D', '', policyholder_q)
        q_ph = (
            Q(first_name__icontains=policyholder_q)
            | Q(last_name__icontains=policyholder_q)
            | Q(username__icontains=policyholder_q)
            | Q(ghana_card_number__icontains=policyholder_q)
            | Q(email__icontains=policyholder_q)
            | Q(phone_number__icontains=policyholder_q)
        )
        if clean_digits:
            q_ph |= Q(ghana_card_number__icontains=clean_digits)
        policyholders = policyholders.filter(q_ph)

    policyholders = policyholders.prefetch_related(
        'policies__insurer',
        'assets',
        'estate_documents',
        'emergency_contacts',
        'bank_accounts',
        'investments',
        'family_tree_members',
    ).order_by('-date_joined')

    claimants = ClaimantAccessGrant.objects.select_related(
        'policyholder',
        'policy',
        'policy__insurer',
        'claimant_user'
    )

    if claimant_q:
        clean_digits = re.sub(r'\D', '', claimant_q)
        q_cl = (
            Q(claimant_name__icontains=claimant_q)
            | Q(claimant_ghana_card__icontains=claimant_q)
            | Q(claimant_phone__icontains=claimant_q)
            | Q(claimant_email__icontains=claimant_q)
            | Q(payment_reference__icontains=claimant_q)
            | Q(policyholder__first_name__icontains=claimant_q)
            | Q(policyholder__last_name__icontains=claimant_q)
            | Q(policyholder__username__icontains=claimant_q)
            | Q(policy__policy_number__icontains=claimant_q)
        )
        if clean_digits:
            q_cl |= Q(claimant_ghana_card__icontains=clean_digits)
        claimants = claimants.filter(q_cl)

    claimants = claimants.order_by('-unlocked_at')

    conflict_param = request.GET.get('conflict')

    inquiries = ContactInquiry.objects.all().order_by('-created_at')[:40]
    new_inquiries_count = ContactInquiry.objects.filter(status='NEW').count()

    pending_milestones = MilestonePrompt.objects.filter(status='PENDING_REVIEW').select_related('suggested_by').order_by('-created_at')
    recent_memories = CitizenMemory.objects.select_related('user', 'prompt').order_by('-created_at')[:30]
    all_family_members = FamilyMember.objects.select_related('user', 'linked_emergency_contact').order_by('-created_at')

    context = {
        'total_users': total_users,
        'total_policies': total_policies,
        'total_claims': total_claims,
        'total_audits': total_audits,
        'flagged_audits_count': flagged_audits_count,
        'total_disbursed': total_disbursed,
        'recent_audits': recent_audits,
        'recent_claims': recent_claims,
        'insurers': insurers,
        'policyholders': policyholders,
        'claimants': claimants,
        'all_family_members': all_family_members,
        'inquiries': inquiries,
        'new_inquiries_count': new_inquiries_count,
        'pending_milestones': pending_milestones,
        'pending_milestones_count': pending_milestones.count(),
        'recent_memories': recent_memories,
        'telemetry_q': telemetry_q,
        'telemetry_status': telemetry_status,
        'policyholder_q': policyholder_q,
        'claimant_q': claimant_q,
        'active_admin_role': 'LEAD',
        'conflict_target': conflict_param,
        'platform_config': platform_config,
        'locked_users': CustomUser.objects.filter(
            Q(stranger_shield_until__gt=timezone.now())
            | Q(stranger_failed_attempts__gte=1)
            | Q(is_permanently_locked=True)
            | Q(login_locked_until__gt=timezone.now())
        ).exclude(is_superuser=True).exclude(is_staff=True).order_by('-stranger_shield_until', '-stranger_failed_attempts', '-is_permanently_locked'),
        'locked_users_count': CustomUser.objects.filter(
            Q(stranger_shield_until__gt=timezone.now())
            | Q(is_permanently_locked=True)
            | Q(login_locked_until__gt=timezone.now())
        ).exclude(is_superuser=True).exclude(is_staff=True).count(),
        'locked_devices': DeviceLockout.objects.filter(
            Q(is_permanently_locked=True) | Q(locked_until__gt=timezone.now()) | Q(lockout_strikes__gte=1) | Q(honeypot_triggered=True) | Q(failed_attempts__gte=2)
        ).order_by('-updated_at')[:50],
        'locked_devices_count': DeviceLockout.objects.filter(
            Q(is_permanently_locked=True) | Q(locked_until__gt=timezone.now())
        ).count(),
        'recent_login_logs': LoginSecurityLog.objects.select_related('user').order_by('-created_at')[:50],
    }
    return render(request, 'admin/lead_dashboard.html', context)


@login_required
@lead_admin_required
def developer_unlock_account_view(request, user_id):
    """Strictly Master Key Holder (Wolf) endpoint — Lead Admins are read-only."""
    if not is_master_key_holder(request.user):
        return JsonResponse({'status': 'error', 'message': 'Strictly Master Key Holder clearance required via Django Admin.'}, status=403)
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
    """Strictly Master Key Holder (Wolf) endpoint — Lead Admins are read-only."""
    if not is_master_key_holder(request.user):
        return JsonResponse({'status': 'error', 'message': 'Strictly Master Key Holder clearance required via Django Admin.'}, status=403)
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
    """Strictly Master Key Holder (Wolf) endpoint — Lead Admins are read-only."""
    if not is_master_key_holder(request.user):
        return JsonResponse({'status': 'error', 'message': 'Strictly Master Key Holder clearance required via Django Admin.'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    cfg = PlatformConfiguration.get_solo()
    cfg.security_block_vpn_enabled = not cfg.security_block_vpn_enabled
    cfg.save(update_fields=['security_block_vpn_enabled'])
    state_label = "ENABLED" if cfg.security_block_vpn_enabled else "DISABLED"
    messages.success(request, f"VPN / Proxy Blocker is now {state_label} across Signup, Login & Discovery.")
    return redirect('vault:lead_admin_dashboard')


@login_required
def staff_admin_dashboard_view(request):
    """
    Normal Administrator Dashboard: Policy synchronization, next-of-kin verification,
    operational claim audits, and full policyholder / claimant registry access.
    """
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Staff clearance required to access the operations desk.")
        return redirect('vault:admin_login')

    active_role = request.session.get('active_admin_role')

    if active_role == 'LEAD':
        return redirect('/portal/lead-admin/?conflict=staff')

    request.session['active_admin_role'] = 'STAFF'

    claim_q = request.GET.get('claim_q', '').strip()
    claim_status = request.GET.get('claim_status', '').strip()
    policyholder_q = request.GET.get('policyholder_q', '').strip()
    claimant_q = request.GET.get('claimant_q', '').strip()
    telemetry_q = request.GET.get('telemetry_q', '').strip()
    telemetry_status = request.GET.get('telemetry_status', '').strip()

    recent_claims = PolicyClaim.objects.select_related(
        'policy', 'policy__insurer', 'policy__policyholder'
    ).order_by('-created_at')

    if claim_q:
        recent_claims = recent_claims.filter(
            Q(claim_reference__icontains=claim_q)
            | Q(policy__insurer__name__icontains=claim_q)
            | Q(policy__policyholder__first_name__icontains=claim_q)
            | Q(policy__policyholder__last_name__icontains=claim_q)
            | Q(policy__policyholder__username__icontains=claim_q)
            | Q(claimant_filer_name__icontains=claim_q)
        )

    if claim_status and claim_status != 'ALL':
        if claim_status == 'PENDING':
            recent_claims = recent_claims.filter(status__in=['PENDING_REVIEW', 'DOCS_VERIFIED'])
        else:
            recent_claims = recent_claims.filter(status=claim_status)

    recent_claims = recent_claims[:40]

    recent_audits = ClaimSecurityAuditLog.objects.select_related(
        'policy', 'policyholder'
    ).order_by('-created_at')

    if telemetry_q:
        clean_digits = re.sub(r'\D', '', telemetry_q)
        q_telemetry = (
            Q(claimant_name__icontains=telemetry_q)
            | Q(claimant_ghana_card__icontains=telemetry_q)
            | Q(relationship_stated__icontains=telemetry_q)
            | Q(policy__policy_number__icontains=telemetry_q)
            | Q(ip_address__icontains=telemetry_q)
        )
        if clean_digits:
            q_telemetry |= Q(claimant_ghana_card__icontains=clean_digits)
        recent_audits = recent_audits.filter(q_telemetry)

    if telemetry_status == 'MATCH':
        recent_audits = recent_audits.filter(is_matched=True)
    elif telemetry_status == 'DISCREPANCY':
        recent_audits = recent_audits.filter(is_matched=False)

    recent_audits = recent_audits[:30]

    total_policies = PolicyRecord.objects.filter(is_active=True).count()
    pending_claims_count = PolicyClaim.objects.filter(status='PENDING_REVIEW').count()
    total_audits_count = ClaimSecurityAuditLog.objects.count()

    policyholders = CustomUser.objects.filter(
        user_type='POLICYHOLDER',
        is_staff=False,
        is_superuser=False
    )
    if policyholder_q:
        clean_digits = re.sub(r'\D', '', policyholder_q)
        q_ph = (
            Q(first_name__icontains=policyholder_q)
            | Q(last_name__icontains=policyholder_q)
            | Q(username__icontains=policyholder_q)
            | Q(ghana_card_number__icontains=policyholder_q)
            | Q(email__icontains=policyholder_q)
        )
        if clean_digits:
            q_ph |= Q(ghana_card_number__icontains=clean_digits)
        policyholders = policyholders.filter(q_ph)

    policyholders = policyholders.prefetch_related(
        'policies__insurer',
        'assets',
        'estate_documents',
        'emergency_contacts',
        'bank_accounts',
        'investments',
        'family_tree_members',
    ).order_by('-date_joined')

    claimants = ClaimantAccessGrant.objects.select_related(
        'policyholder',
        'policy',
        'policy__insurer',
        'claimant_user'
    )

    if claimant_q:
        clean_digits = re.sub(r'\D', '', claimant_q)
        q_cl = (
            Q(claimant_name__icontains=claimant_q)
            | Q(claimant_ghana_card__icontains=claimant_q)
            | Q(claimant_phone__icontains=claimant_q)
            | Q(claimant_email__icontains=claimant_q)
            | Q(payment_reference__icontains=claimant_q)
            | Q(policyholder__first_name__icontains=claimant_q)
            | Q(policyholder__last_name__icontains=claimant_q)
            | Q(policyholder__username__icontains=claimant_q)
        )
        if clean_digits:
            q_cl |= Q(claimant_ghana_card__icontains=clean_digits)
        claimants = claimants.filter(q_cl)

    claimants = claimants.order_by('-unlocked_at')

    conflict_param = request.GET.get('conflict')

    inquiries = ContactInquiry.objects.all().order_by('-created_at')[:40]
    new_inquiries_count = ContactInquiry.objects.filter(status='NEW').count()
    platform_config = PlatformConfiguration.get_solo()

    context = {
        'recent_claims': recent_claims,
        'recent_audits': recent_audits,
        'total_policies': total_policies,
        'pending_claims_count': pending_claims_count,
        'total_audits_count': total_audits_count,
        'policyholders': policyholders,
        'claimants': claimants,
        'inquiries': inquiries,
        'new_inquiries_count': new_inquiries_count,
        'claim_q': claim_q,
        'claim_status': claim_status,
        'policyholder_q': policyholder_q,
        'claimant_q': claimant_q,
        'telemetry_q': telemetry_q,
        'telemetry_status': telemetry_status,
        'active_admin_role': 'STAFF',
        'conflict_target': conflict_param,
        'platform_config': platform_config,
    }
    return render(request, 'admin/staff_dashboard.html', context)


@login_required
def update_claim_status_view(request, claim_id):
    """
    Updates statutory claim state (APPROVED, DISBURSED, REJECTED) with desk review notes.
    """
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'status': 'error', 'message': 'Administrative privileges required.'}, status=403)

    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    new_status = request.POST.get('status')
    amount_disbursed = request.POST.get('amount_disbursed')
    insurer_notes = request.POST.get('insurer_notes', '').strip()

    valid_statuses = [choice[0] for choice in PolicyClaim.CLAIM_STATUS_CHOICES]
    if new_status not in valid_statuses:
        messages.error(request, 'Invalid claim status option.')
        return redirect('vault:staff_admin_dashboard')

    with transaction.atomic():
        claim = get_object_or_404(
            PolicyClaim.objects.select_for_update().select_related('policy'), 
            id=claim_id
        )
        claim.status = new_status
        if insurer_notes:
            claim.insurer_notes = insurer_notes

        if new_status == 'DISBURSED' and amount_disbursed:
            try:
                claim.amount_disbursed = float(amount_disbursed)
                claim.policy.policy_status = 'SETTLED'
                claim.policy.save(update_fields=['policy_status'])
            except ValueError:
                pass

        claim.save()

    messages.success(request, f"Claim {claim.claim_reference} updated to {claim.get_status_display()}.")
    return redirect('vault:staff_admin_dashboard')


@login_required
def update_inquiry_status_view(request, inquiry_id):
    """
    Updates operational review state for inbound public contact inquiries.
    """
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'status': 'error', 'message': 'Staff privileges required.'}, status=403)

    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    inquiry = get_object_or_404(ContactInquiry, id=inquiry_id)
    new_status = request.POST.get('status', '').strip().upper()

    valid_statuses = ['NEW', 'IN_REVIEW', 'RESOLVED']
    if new_status in valid_statuses:
        inquiry.status = new_status
        inquiry.save(update_fields=['status'])
        messages.success(request, f"Inquiry from {inquiry.full_name} updated to {inquiry.get_status_display()}.")
    else:
        messages.error(request, "Invalid status choice submitted.")

    return redirect(request.META.get('HTTP_REFERER', 'vault:staff_admin_dashboard'))


@login_required
def update_policy_status_view(request, policy_id):
    """
    Desk control for Lead and Staff Admins to switch policy lifecycle status
    (ACTIVE, CLAIM_IN_PROGRESS, SETTLED). Instantly reflects on the National Search Registry.
    """
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'status': 'error', 'message': 'Administrative privileges required.'}, status=403)

    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    policy = get_object_or_404(PolicyRecord, id=policy_id)
    new_status = request.POST.get('policy_status', '').strip().upper()

    valid_statuses = ['ACTIVE', 'CLAIM_IN_PROGRESS', 'SETTLED']
    if new_status not in valid_statuses:
        messages.error(request, 'Invalid policy status option.')
        return redirect(request.META.get('HTTP_REFERER', 'vault:staff_admin_dashboard'))

    policy.policy_status = new_status
    policy.save(update_fields=['policy_status'])

    messages.success(
        request,
        f"Policy {policy.policy_number} set to {policy.get_policy_status_display()}. Status is now live on the National Search Registry."
    )
    return redirect(request.META.get('HTTP_REFERER', 'vault:staff_admin_dashboard'))


# ====================================================
# Dedicated Admin Authentication Views
# ====================================================

@never_cache
def admin_login_view(request):
    """
    Unified toggleable administration login portal for Lead Admin and Normal Admin,
    shielded by the 4-ring IP/Hardware/Device lockout, VPN blocker, and bot honeypot.
    """
    requested_role = request.GET.get('role', '').strip().lower()

    if request.user.is_authenticated:
        if requested_role:
            logout(request)
        else:
            active_role = request.session.get('active_admin_role')
            if active_role == 'LEAD' and request.user.is_superuser:
                return redirect('vault:lead_admin_dashboard')
            elif active_role == 'STAFF' and (request.user.is_staff or request.user.is_superuser):
                return redirect('vault:staff_admin_dashboard')
            elif request.user.is_superuser:
                request.session['active_admin_role'] = 'LEAD'
                return redirect('vault:lead_admin_dashboard')
            elif request.user.is_staff:
                request.session['active_admin_role'] = 'STAFF'
                return redirect('vault:staff_admin_dashboard')

    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)
    hardware_hash = get_hardware_fingerprint_hash(request)
    client_tz = get_client_timezone(request)

    if request.method == 'POST' and request.POST.get('action') == 'submit_lockout_callback':
        submitted_id = request.POST.get('incident_id', '').strip()
        phone = request.POST.get('callback_phone', '').strip()
        email = request.POST.get('callback_email', '').strip()
        ok, inc_id, err_msg = record_lockout_callback(
            request=request,
            phone=phone,
            email=email,
            device_hash=device_hash,
            hardware_hash=hardware_hash,
            ip_address=client_ip,
            portal_source='ADMIN',
            submitted_incident_id=submitted_id,
        )
        if not ok:
            messages.error(request, err_msg)
        else:
            messages.success(
                request,
                f"Incident {inc_id} verified and logged. Our Security Desk has received your contact details for review."
            )
        return redirect('vault:admin_login')

    is_vpn, vpn_msg = check_vpn_or_proxy(request)
    if is_vpn:
        return render(request, 'admin_login.html', {
            'target_role': requested_role or 'lead',
            'vpn_blocked': True,
            'vpn_message': vpn_msg,
        })

    lock_state = evaluate_lockout_state(
        user=None,
        device_hash=device_hash,
        ip_address=client_ip,
        hardware_hash=hardware_hash,
        request=request,
    )
    if lock_state['locked']:
        if request.method == 'POST':
            return redirect('vault:admin_login')
        return render(request, 'admin_login.html', {
            'target_role': requested_role or 'lead',
            'lockout_state': lock_state,
        })

    if request.method == 'POST':
        admin_role = request.POST.get('admin_role', 'lead').strip()
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        if is_honeypot_triggered(request):
            record_failed_attempt(
                request=request,
                user=None,
                identifier_entered=username or 'BOT_HONEYPOT',
                failure_stage='HONEYPOT',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='ADMIN',
                client_timezone=client_tz,
                honeypot_triggered=True,
            )
            return redirect('vault:admin_login')

        user = authenticate(request, username=username, password=password)

        if user is not None:
            if admin_role == 'lead':
                if user.is_superuser:
                    record_successful_login(request, user, device_hash, client_ip, hardware_hash=hardware_hash)
                    login(request, user)
                    request.session['active_admin_role'] = 'LEAD'
                    response = redirect('vault:lead_admin_dashboard')
                    attach_trusted_device_cookie(request, response, user)
                    return response
                else:
                    messages.error(request, "Access Denied: Superuser root privileges required for Lead Admin.")
            else:
                if user.is_staff or user.is_superuser:
                    record_successful_login(request, user, device_hash, client_ip, hardware_hash=hardware_hash)
                    login(request, user)
                    request.session['active_admin_role'] = 'STAFF'
                    response = redirect('vault:staff_admin_dashboard')
                    attach_trusted_device_cookie(request, response, user)
                    return response
                else:
                    messages.error(request, "Access Denied: Staff clearance required for Normal Admin.")

        outcome = record_failed_attempt(
            request=request,
            user=None,
            identifier_entered=username,
            failure_stage='PASSWORD',
            device_hash=device_hash,
            ip_address=client_ip,
            hardware_hash=hardware_hash,
            portal_source='ADMIN',
            client_timezone=client_tz,
        )
        if outcome['locked']:
            return redirect('vault:admin_login')

        if user is None:
            messages.error(
                request,
                "Invalid administrator credentials. Unauthorized access attempts to this restricted gateway are actively traced and logged."
            )
        return redirect('vault:admin_login')

    context = {
        'target_role': requested_role or 'lead',
        'escalation_warning': lock_state.get('escalation_warning', ''),
    }
    return render(request, 'admin_login.html', context)


@login_required
def delete_audit_log_view(request, log_id):
    """
    Allows Lead and Staff admins to purge stale or test forensic audit logs.
    """
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'status': 'error', 'message': 'Administrative privileges required.'}, status=403)

    if request.method == 'POST':
        log = get_object_or_404(ClaimSecurityAuditLog, id=log_id)
        claimant_name = log.claimant_name
        card = log.claimant_ghana_card
        log.delete()
        messages.success(request, f"Forensic audit record for {claimant_name} ({card}) permanently purged.")

    return redirect(request.META.get('HTTP_REFERER', 'vault:lead_admin_dashboard'))


def contact_view(request):
    """
    Public Contact and Support Desk for policyholders, claimants, and underwriters.
    Protected by VPN screening, invisible bot honeypot, signed render timer, and disposable domain filtering.
    """
    client_ip = get_real_client_ip(request)
    device_hash = get_device_fingerprint_hash(request)
    hardware_hash = get_hardware_fingerprint_hash(request)
    client_tz = get_client_timezone(request)

    if request.method == 'POST':
        is_vpn, vpn_msg = check_vpn_or_proxy(request)
        if is_vpn:
            messages.error(request, vpn_msg)
            return redirect('vault:contact')

        full_name = request.POST.get('full_name', '').strip()
        email = request.POST.get('email', '').strip().lower()
        phone = request.POST.get('phone', '').strip()
        category = request.POST.get('category', 'GENERAL').strip()
        message = request.POST.get('message', '').strip()

        if is_honeypot_triggered(request) or is_known_botnet_email(email):
            record_failed_attempt(
                request=request,
                user=None,
                identifier_entered=email or full_name or 'CONTACT_BOT',
                failure_stage='HONEYPOT' if is_honeypot_triggered(request) else 'BOT_DOMAIN',
                device_hash=device_hash,
                ip_address=client_ip,
                hardware_hash=hardware_hash,
                portal_source='CONTACT',
                client_timezone=client_tz,
                honeypot_triggered=True,
            )
            return redirect('vault:login')

        timer_ok, timer_status = validate_form_render_token(
            request, 'contact', min_human_seconds=1.5, bot_ban_seconds=0.8
        )
        if not timer_ok:
            if timer_status == 'bot_trap':
                record_failed_attempt(
                    request=request,
                    user=None,
                    identifier_entered=email or full_name or 'CONTACT_BOT_TIMER',
                    failure_stage='BOT_TIMER',
                    device_hash=device_hash,
                    ip_address=client_ip,
                    hardware_hash=hardware_hash,
                    portal_source='CONTACT',
                    client_timezone=client_tz,
                    honeypot_triggered=True,
                )
                return redirect('vault:login')
            messages.error(request, "Form session expired or submitted too quickly. Please review your message and submit again.")
            return redirect('vault:contact')

        is_blocked_domain, _ = is_disposable_or_bot_email(email)
        if is_blocked_domain:
            messages.error(request, "Disposable or temporary email addresses are not accepted. Please use your active email address.")
            return redirect('vault:contact')

        if full_name and email and message:
            inquiry = ContactInquiry.objects.create(
                full_name=full_name,
                email=email,
                phone=phone,
                category=category,
                message=message,
                status='NEW'
            )

            subject = f"[InheritanceBox Desk] {inquiry.get_category_display()} - {full_name}"
            email_body = (
                f"A new inquiry has been lodged through the contact portal:\n\n"
                f"Full Name: {full_name}\n"
                f"Email: {email}\n"
                f"Phone: {phone or 'Not provided'}\n"
                f"Category: {inquiry.get_category_display()}\n"
                f"Submitted At: {timezone.now().strftime('%Y-%m-%d %H:%M:%S')} GMT\n\n"
                f"Message Content:\n"
                f"{message}\n\n"
                f"Manage in Admin Portal: /admin/vault/contactinquiry/{inquiry.id}/change/"
            )

            try:
                send_mail(
                    subject=subject,
                    message=email_body,
                    from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'support@inheritancebox.com'),
                    recipient_list=['support@inheritancebox.com'],
                    fail_silently=True,
                )
            except Exception:
                pass

            messages.success(
                request,
                f"Thank you, {full_name}. Your inquiry has been securely registered and routed to our operations desk."
            )
            return redirect('vault:contact')
        else:
            messages.error(request, "Please fill out all required fields before submitting.")

    return render(request, 'contact.html', {'form_render_token': generate_form_render_token('contact')})


def terms_view(request):
    """
    Public statutory Terms of Service and Platform Governance Agreement.
    """
    return render(request, 'terms.html')


@csrf_exempt
def paystack_webhook_view(request):
    """
    Cryptographically authenticated Paystack webhook listener.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    paystack_signature = request.META.get('HTTP_X_PAYSTACK_SIGNATURE', '')
    secret_key = (getattr(settings, 'PAYSTACK_SECRET_KEY', None) or PAYSTACK_SECRET_KEY or '').strip()

    if not paystack_signature or not secret_key:
        return JsonResponse({'status': 'error', 'message': 'Missing signature or secret key.'}, status=400)

    computed_signature = hmac.new(
        secret_key.encode('utf-8'),
        request.body,
        hashlib.sha512
    ).hexdigest()

    if not hmac.compare_digest(computed_signature, paystack_signature):
        return JsonResponse({'status': 'error', 'message': 'Invalid signature.'}, status=400)

    try:
        payload = json.loads(request.body)
    except Exception:
        return JsonResponse({'status': 'error', 'message': 'Invalid JSON payload.'}, status=400)

    event = payload.get('event')
    data = payload.get('data', {}) or {}

    if event in ['plan.update', 'plan.create']:
        plan_code = data.get('plan_code', '').strip()
        amount_pesewas = data.get('amount')

        if plan_code and amount_pesewas is not None:
            platform_config = PlatformConfiguration.get_solo()
            if platform_config.paystack_annual_plan_code == plan_code:
                platform_config.annual_subscription_fee = float(amount_pesewas) / 100.0
                platform_config.save(update_fields=['annual_subscription_fee'])

    elif event == 'subscription.disable':
        sub_code = data.get('subscription_code')
        if sub_code:
            # Check base account subscriptions
            UserSubscription.objects.filter(
                paystack_subscription_code=sub_code
            ).update(status='CANCELLED', auto_renew=False)

            # Check individual folder module subscriptions
            UserModuleSubscription.objects.filter(
                paystack_subscription_code=sub_code
            ).update(status='CANCELLED', auto_renew=False)

    return JsonResponse({'status': 'success', 'message': 'Webhook processed successfully.'})


@csrf_exempt
def verify_claimant_security_questions_view(request):
    """
    Stage 2 Gate: Verifies that the claimant correctly answered all 3 
    security questions randomly drawn from the policyholder's 20 keys.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    client_ip = get_client_ip(request)
    throttle_key = f"throttle_claimant_sq_{client_ip}"
    fails = cache.get(throttle_key, 0)

    if fails >= 5:
        return JsonResponse({
            'status': 'error',
            'message': 'Too many failed security question attempts. Access locked for 15 minutes.'
        }, status=429)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST

    policyholder_id = data.get('policyholder_id')
    answers = data.get('answers', {})

    if not policyholder_id or not answers or len(answers) < 3:
        return JsonResponse({
            'status': 'error',
            'message': 'All 3 security question answers are strictly required.'
        }, status=400)

    policyholder = get_object_or_404(CustomUser, id=policyholder_id, user_type='POLICYHOLDER')

    all_passed = True
    for q_id, raw_answer in answers.items():
        if not policyholder.verify_security_answer(q_id, raw_answer):
            all_passed = False
            break

    if not all_passed:
        cache.set(throttle_key, fails + 1, timeout=900)
        return JsonResponse({
            'status': 'error',
            'message': 'One or more security answers are incorrect. Verification failed.'
        }, status=400)

    cache.delete(throttle_key)
    return JsonResponse({
        'status': 'success',
        'message': 'Security keys confirmed. Please provide the policyholder\'s Ghana Card ID.'
    })


@csrf_exempt
def verify_policyholder_ghana_card_view(request):
    """
    Stage 3 Gate: Verifies that the claimant possesses physical documentation of the
    deceased policyholder's official Ghana Card ID before intake dossier is unlocked.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    client_ip = get_client_ip(request)
    throttle_key = f"throttle_claimant_card_{client_ip}"
    fails = cache.get(throttle_key, 0)

    if fails >= 5:
        return JsonResponse({
            'status': 'error',
            'message': 'Too many failed Ghana Card attempts. Access locked for 15 minutes.'
        }, status=429)

    try:
        data = json.loads(request.body)
    except Exception:
        data = request.POST

    policyholder_id = data.get('policyholder_id')
    input_card = data.get('ghana_card_number', '').strip().upper()

    if not policyholder_id or not input_card:
        return JsonResponse({'status': 'error', 'message': 'Ghana Card ID is required.'}, status=400)

    policyholder = get_object_or_404(CustomUser, id=policyholder_id, user_type='POLICYHOLDER')

    clean_input_digits = re.sub(r'\D', '', input_card)
    stored_digits = policyholder.clean_card_digits

    is_card_matched = False
    if policyholder.ghana_card_number and policyholder.ghana_card_number.upper() == input_card:
        is_card_matched = True
    elif len(clean_input_digits) == 10 and clean_input_digits == stored_digits:
        is_card_matched = True

    if not is_card_matched:
        cache.set(throttle_key, fails + 1, timeout=900)
        return JsonResponse({
            'status': 'error',
            'message': 'The provided Ghana Card ID does not match our records for this policyholder.'
        }, status=400)

    cache.delete(throttle_key)
    return JsonResponse({
        'status': 'success',
        'message': 'Policyholder Ghana Card verified. Intake dossier unlocked.'
    })


from django.core.paginator import Paginator


def insurers_directory_view(request):
    """
    Public searchable directory of licensed underwriting partners in Ghana.
    Automatically self-heals and seeds the 26 verified institutions if
    stale dummy data or an incomplete catalog is detected on production.
    """
    # 1. Production Database Auto-Seeder Guard
    has_dummy_record = InsuranceCompany.objects.filter(
        Q(license_number='2313') | Q(contact_email__icontains='yahoo.com')
    ).exists()

    if has_dummy_record or InsuranceCompany.objects.filter(is_verified=True).count() < 26:
        # Purge stale test records
        InsuranceCompany.objects.filter(contact_email__icontains='yahoo.com').delete()
        InsuranceCompany.objects.filter(license_number__in=['2313', '3456789']).delete()
        InsuranceCompany.objects.filter(slug='glico-group').delete()

        comprehensive_insurers = [
            # --- Life Assurance Underwriters ---
            {"name": "GLICO Life Assurance", "slug": "glico-life", "license_number": "NIC/LF/004", "contact_email": "customerservices@glicogroup.com", "claims_hotline": "+233 30 221 8500", "is_verified": True},
            {"name": "Enterprise Life Assurance", "slug": "enterprise-life", "license_number": "NIC/LF/001", "contact_email": "info.life@enterprisegroup.com.gh", "claims_hotline": "+233 30 263 4777", "is_verified": True},
            {"name": "SIC Life Company", "slug": "sic-life", "license_number": "NIC/LF/002", "contact_email": "enquiries@siclife.com.gh", "claims_hotline": "+233 30 274 2450", "is_verified": True},
            {"name": "StarLife Assurance", "slug": "starlife-assurance", "license_number": "NIC/LF/003", "contact_email": "info@starlife.com.gh", "claims_hotline": "+233 30 273 9300", "is_verified": True},
            {"name": "Hollard Life Assurance", "slug": "hollard-life", "license_number": "NIC/LF/005", "contact_email": "info@hollard.com.gh", "claims_hotline": "+233 80 044 4999", "is_verified": True},
            {"name": "Prudential Life Insurance Ghana", "slug": "prudential-life", "license_number": "NIC/LF/006", "contact_email": "customercare@prudentiallife.com.gh", "claims_hotline": "+233 30 220 8888", "is_verified": True},
            {"name": "Sanlam Life Insurance Ghana", "slug": "sanlam-life", "license_number": "NIC/LF/007", "contact_email": "clientcare@sanlam.com.gh", "claims_hotline": "+233 30 276 9623", "is_verified": True},
            {"name": "Old Mutual Life Assurance Ghana", "slug": "old-mutual-life", "license_number": "NIC/LF/008", "contact_email": "contactus@oldmutual.com.gh", "claims_hotline": "+233 30 700 0600", "is_verified": True},
            {"name": "Metropolitan Life Insurance Ghana", "slug": "metropolitan-life", "license_number": "NIC/LF/009", "contact_email": "info@metropolitan.com.gh", "claims_hotline": "+233 30 263 3999", "is_verified": True},
            {"name": "miLife Insurance", "slug": "milife-insurance", "license_number": "NIC/LF/010", "contact_email": "info@milifeghana.com", "claims_hotline": "+233 30 221 3400", "is_verified": True},
            {"name": "Vanguard Life Assurance", "slug": "vanguard-life", "license_number": "NIC/LF/011", "contact_email": "info@vanguardlife.com", "claims_hotline": "+233 30 223 5212", "is_verified": True},
            {"name": "Quality Life Assurance Company (QLAC)", "slug": "qlac-insurance", "license_number": "NIC/LF/012", "contact_email": "info@qlaclife.com", "claims_hotline": "+233 30 277 5612", "is_verified": True},
            {"name": "First National Life Insurance", "slug": "first-national-life", "license_number": "NIC/LF/013", "contact_email": "info@firstnationallife.com", "claims_hotline": "+233 30 225 8920", "is_verified": True},
            {"name": "Donewell Life Company", "slug": "donewell-life", "license_number": "NIC/LF/014", "contact_email": "info@donewelllife.com.gh", "claims_hotline": "+233 30 277 1774", "is_verified": True},

            # --- General / Non-Life Underwriters ---
            {"name": "SIC Insurance PLC", "slug": "sic-insurance", "license_number": "NIC/NL/001", "contact_email": "sicinfo@sic-gh.com", "claims_hotline": "+233 30 228 0600", "is_verified": True},
            {"name": "Enterprise Insurance", "slug": "enterprise-insurance", "license_number": "NIC/NL/002", "contact_email": "info.insurance@enterprisegroup.com.gh", "claims_hotline": "+233 30 263 4700", "is_verified": True},
            {"name": "Star Assurance Company", "slug": "star-assurance", "license_number": "NIC/NL/003", "contact_email": "starassurance@starassurance.com", "claims_hotline": "+233 30 224 0632", "is_verified": True},
            {"name": "GLICO General Insurance", "slug": "glico-general", "license_number": "NIC/NL/004", "contact_email": "info@glicogroup.com", "claims_hotline": "+233 30 221 8555", "is_verified": True},
            {"name": "Vanguard Assurance", "slug": "vanguard-assurance", "license_number": "NIC/NL/005", "contact_email": "info@vanguardassurance.com", "claims_hotline": "+233 30 221 3444", "is_verified": True},
            {"name": "Hollard Insurance Ghana", "slug": "hollard-general", "license_number": "NIC/NL/006", "contact_email": "info@hollard.com.gh", "claims_hotline": "+233 30 222 0085", "is_verified": True},
            {"name": "Activa International Insurance", "slug": "activa-ghana", "license_number": "NIC/NL/007", "contact_email": "info@activa-ghana.com", "claims_hotline": "+233 30 268 7338", "is_verified": True},
            {"name": "Quality Insurance Company (QIC)", "slug": "quality-insurance", "license_number": "NIC/NL/008", "contact_email": "info@qicghana.com", "claims_hotline": "+233 30 225 8295", "is_verified": True},
            {"name": "Priority Insurance", "slug": "priority-insurance", "license_number": "NIC/NL/009", "contact_email": "info@priorityinsurancegh.com", "claims_hotline": "+233 30 224 8833", "is_verified": True},
            {"name": "Serene Insurance", "slug": "serene-insurance", "license_number": "NIC/NL/010", "contact_email": "info@sereneinsurance.com.gh", "claims_hotline": "+233 30 281 9283", "is_verified": True},
            {"name": "Sunu Assurances Ghana", "slug": "sunu-assurances", "license_number": "NIC/NL/011", "contact_email": "ghana@sunu-group.com", "claims_hotline": "+233 30 222 1903", "is_verified": True},
            {"name": "Prime Insurance Company", "slug": "prime-insurance", "license_number": "NIC/NL/012", "contact_email": "info@primeinsuranceghana.com", "claims_hotline": "+233 30 223 9308", "is_verified": True},
        ]

        for item in comprehensive_insurers:
            comp = InsuranceCompany.objects.filter(
                Q(slug=item["slug"]) | Q(name=item["name"])
            ).first()
            if comp:
                for k, v in item.items():
                    setattr(comp, k, v)
                comp.save()
            else:
                InsuranceCompany.objects.create(**item)

    insurers_qs = InsuranceCompany.objects.filter(is_verified=True).order_by('name')

    context = {
        'insurers': insurers_qs,
        'total_unfiltered_count': insurers_qs.count(),
    }
    return render(request, 'insurers.html', context)

    if search_q:
        insurers_qs = insurers_qs.filter(
            Q(name__icontains=search_q) |
            Q(license_number__icontains=search_q) |
            Q(claims_hotline__icontains=search_q) |
            Q(contact_email__icontains=search_q)
        )

    if category == 'LIFE':
        insurers_qs = insurers_qs.filter(
            Q(name__icontains='Life') | Q(license_number__icontains='/LF/')
        )
    elif category == 'GENERAL':
        insurers_qs = insurers_qs.filter(
            Q(license_number__icontains='/NL/') | ~Q(name__icontains='Life')
        )

    total_unfiltered_count = InsuranceCompany.objects.filter(is_verified=True).count()
    total_matching_count = insurers_qs.count()

    context = {
        'insurers': insurers_qs,
        'total_unfiltered_count': InsuranceCompany.objects.filter(is_verified=True).count(),
    }
    return render(request, 'insurers.html', context)


def insurers_directory_view(request):
    """
    Public searchable directory of licensed underwriting partners in Ghana,
    complete with official portal links and direct claims hotlines.
    """
    # Seed default Ghanaian underwriters if catalog is empty
    if not InsuranceCompany.objects.exists():
        default_insurers = [
            ("Enterprise Life Assurance", "enterprise-life", "NIC/LF/001", "info.life@enterprisegroup.com.gh", "+233 30 263 4777", "https://enterprisegroup.com.gh/life/"),
            ("SIC Insurance PLC", "sic-insurance", "NIC/NL/002", "sicinfo@sic-gh.com", "+233 30 228 0600", "https://sic-gh.com/"),
            ("StarLife Assurance", "starlife-assurance", "NIC/LF/003", "info@starlife.com.gh", "+233 30 273 9300", "https://starlife.com.gh/"),
            ("GLICO Life / General", "glico-group", "NIC/LF/004", "info@glicogroup.com", "+233 30 221 8500", "https://glicogroup.com/"),
            ("Hollard Insurance Ghana", "hollard-ghana", "NIC/LF/005", "info@hollard.com.gh", "+233 80 044 4999", "https://www.hollard.com.gh/"),
            ("Vanguard Assurance", "vanguard-assurance", "NIC/LF/006", "info@vanguardassurance.com", "+233 30 221 3444", "https://vanguardassurance.com/"),
            ("Metropolitan Life Insurance", "metropolitan-life", "NIC/LF/007", "info@metropolitan.com.gh", "+233 30 263 3999", "https://www.metropolitan.com.gh/"),
            ("Old Mutual Life Assurance", "old-mutual", "NIC/LF/008", "contactus@oldmutual.com.gh", "+233 30 700 0600", "https://www.oldmutual.com.gh/"),
            ("Prudential Life Insurance", "prudential-life", "NIC/LF/009", "customercare@prudentiallife.com.gh", "+233 30 220 8888", "https://www.prudentiallife.com.gh/"),
        ]
        for name, slug, lic, email, hotline, _site in default_insurers:
            InsuranceCompany.objects.get_or_create(
                slug=slug,
                defaults={
                    'name': name,
                    'license_number': lic,
                    'contact_email': email,
                    'claims_hotline': hotline,
                    'is_verified': True,
                }
            )

    search_q = request.GET.get('q', '').strip()
    insurers_qs = InsuranceCompany.objects.filter(is_verified=True).order_by('name')

    if search_q:
        insurers_qs = insurers_qs.filter(
            Q(name__icontains=search_q) |
            Q(license_number__icontains=search_q) |
            Q(claims_hotline__icontains=search_q)
        )

    context = {
        'insurers': insurers_qs,
        'search_q': search_q,
        'total_count': insurers_qs.count(),
    }
    return render(request, 'insurers.html', context)