import os
import re
import secrets
import uuid
from datetime import timedelta
import requests
from django.db import models
from django.contrib.auth.models import AbstractUser
from django.contrib.auth.hashers import make_password, check_password
from django.conf import settings
from django.db.models import Sum
from django.utils import timezone


def secure_vault_upload_path(instance, filename):
    """
    Cryptographically randomizes uploaded file paths to prevent
    filename enumeration, path traversal, and malicious file overwrites.
    """
    ext = filename.split('.')[-1].lower() if '.' in filename else 'bin'
    random_filename = f"{uuid.uuid4().hex}_{secrets.token_hex(6)}.{ext}"
    model_folder = instance.__class__.__name__.lower()
    return os.path.join(f"vault_sec/{model_folder}/", random_filename)


# 1. Custom User Model with Profile Fields & Vault Discovery Helpers
class CustomUser(AbstractUser):
    USER_TYPE_CHOICES = (
        ('POLICYHOLDER', 'Policyholder'),
        ('STAFF', 'Staff Member'),
        ('INSURER_ADMIN', 'Insurer Administrator'),
    )

    ACCOUNT_STATUS_CHOICES = (
        ('ACTIVE', 'Active & In Good Standing'),
        ('SUSPENDED', 'Suspended (Temporary Review / Lock)'),
        ('TERMINATED', 'Terminated (Permanent Revocation / Ban)'),
    )

    # Email unique constraint dropped at database level to allow family reuse on settled/claimed estates.
    # Uniqueness is enforced dynamically in forms/views, excluding settled accounts.
    email = models.EmailField(blank=True, null=True, db_index=True)
    user_type = models.CharField(max_length=20, choices=USER_TYPE_CHOICES, default='POLICYHOLDER')
    account_status = models.CharField(
        max_length=20,
        choices=ACCOUNT_STATUS_CHOICES,
        default='ACTIVE',
        db_index=True,
        help_text="Administrative access clearance state: Active, Suspended, or Terminated."
    )
    suspension_reason = models.TextField(
        blank=True,
        null=True,
        help_text="Reason for administrative suspension or termination displayed to the user upon login."
    )
    phone_number = models.CharField(max_length=20, blank=True, null=True, db_index=True)
    ghana_card_number = models.CharField(max_length=30, unique=True, blank=True, null=True, db_index=True)
    permanent_address = models.TextField(blank=True, null=True)

# Phone-First OTP Verification for Non-Email / Elderly Users
    phone_otp = models.CharField(max_length=6, blank=True, null=True)
    otp_created_at = models.DateTimeField(blank=True, null=True)
    otp_failed_attempts = models.PositiveSmallIntegerField(
        default=0,
        help_text="Tracks consecutive invalid attempts to halt brute-force attacks."
    )

    # Statutory Registration Fee Tracking (One-Time GHS 10.00)
    has_paid_registration_fee = models.BooleanField(
        default=False,
        help_text="Designates whether the citizen has paid the one-time statutory registration fee."
    )
    registration_payment_reference = models.CharField(
        max_length=150,
        blank=True,
        null=True,
        help_text="Paystack transaction reference for the one-time registration fee."
    )

    # 3-Tier Security Question Recovery Keys
    security_birth_city = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Where were you born?"
    )
    security_mother_maiden_name = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="What is your mother's maiden name?"
    )
    security_high_school_crush = models.CharField(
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
    last_known_hardware_hash = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    last_known_ip = models.GenericIPAddressField(blank=True, null=True)
    last_failed_device_hash = models.CharField(max_length=64, blank=True, null=True)
    last_failed_ip = models.GenericIPAddressField(blank=True, null=True)
    last_failed_attempt_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="Timestamp of the last failed attempt (used for 1-hour auto-refresh on attempts 1-4)."
    )

    # OWASP Trusted Device Cookie Version & Stranger-Only Shield (Never Locks Innocent Owners)
    trusted_device_version = models.PositiveIntegerField(
        default=1,
        help_text="Increment to instantly revoke all signed Trusted Device cookies for this user (e.g. if a phone is lost or stolen)."
    )
    stranger_failed_attempts = models.PositiveSmallIntegerField(
        default=0,
        help_text="Consecutive failed attempts from unrecognized stranger devices targeting this account."
    )
    stranger_shield_until = models.DateTimeField(
        blank=True,
        null=True,
        help_text="When active, blocks unrecognized stranger devices from guessing on this account while keeping the owner's Trusted Device 100% unlocked."
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['ghana_card_number', 'phone_number']),
            models.Index(fields=['first_name', 'last_name']),
        ]

    def generate_phone_otp(self):
        """Generates a cryptographically secure 6-digit numeric OTP and stamps creation time."""
        code = f"{secrets.randbelow(900000) + 100000}"
        self.phone_otp = code
        self.otp_created_at = timezone.now()
        self.save(update_fields=['phone_otp', 'otp_created_at'])
        return code

    def verify_phone_otp(self, candidate_code, max_valid_minutes=10, max_attempts=5):
        """
        Validates the candidate OTP using constant-time comparison.
        Terminates the code immediately if failed attempts exceed max_attempts.
        """
        if not self.phone_otp or not self.otp_created_at:
            return False

        # Expire code after timeout window
        if timezone.now() > self.otp_created_at + timedelta(minutes=max_valid_minutes):
            self.phone_otp = None
            self.otp_created_at = None
            self.otp_failed_attempts = 0
            self.save(update_fields=['phone_otp', 'otp_created_at', 'otp_failed_attempts'])
            return False

        # Lock out if maximum attempts exceeded
        if self.otp_failed_attempts >= max_attempts:
            self.phone_otp = None
            self.otp_created_at = None
            self.otp_failed_attempts = 0
            self.save(update_fields=['phone_otp', 'otp_created_at', 'otp_failed_attempts'])
            return False

        candidate_clean = str(candidate_code).strip()
        stored_clean = self.phone_otp.strip()

        if secrets.compare_digest(candidate_clean, stored_clean):
            self.phone_otp = None
            self.otp_created_at = None
            self.otp_failed_attempts = 0
            self.is_active = True
            self.save(update_fields=['phone_otp', 'otp_created_at', 'otp_failed_attempts', 'is_active'])
            return True
        else:
            self.otp_failed_attempts += 1
            if self.otp_failed_attempts >= max_attempts:
                self.phone_otp = None
                self.otp_created_at = None
            self.save(update_fields=['phone_otp', 'otp_created_at', 'otp_failed_attempts'])
            return False

    def save(self, *args, **kwargs):
        # Auto-normalize Ghana Card format to uppercase before saving
        if self.ghana_card_number:
            self.ghana_card_number = self.ghana_card_number.strip().upper()
        if self.email:
            self.email = self.email.strip().lower()
        else:
            self.email = None

        # Automatically hash legacy recovery keys if passed as raw plaintext
        for field in ['security_birth_city', 'security_mother_maiden_name', 'security_high_school_crush']:
            val = getattr(self, field, None)
            if val and not val.startswith(('pbkdf2_', 'argon2', 'bcrypt')):
                setattr(self, field, make_password(val.strip().lower()))

        # Enforce instant session/auth lockout if account status is Suspended or Terminated
        if self.account_status in ['SUSPENDED', 'TERMINATED']:
            self.is_active = False
 
        super().save(*args, **kwargs)

    @property
    def is_estate_claimed(self):
        """
        Returns True if this citizen's vault policies are completely claimed and settled,
        releasing their email and phone number for reuse by living family members.
        """
        user_policies = self.policies.all()
        return user_policies.exists() and not user_policies.exclude(policy_status='SETTLED').exists()

    @classmethod
    def find_by_identifier(cls, identifier):
        """Resolves user by username, email, or Ghana Card ID with format normalization."""
        if not identifier:
            return None
        cleaned = str(identifier).strip()
        card_variant = cleaned.upper()
        
        return cls.objects.filter(
            models.Q(username__iexact=cleaned) |
            models.Q(email__iexact=cleaned.lower()) |
            models.Q(ghana_card_number__iexact=card_variant)
        ).first()

    def get_security_questions(self):
        """Returns the list of security questions configured for this user."""
        answers = self.security_answers.select_related('question').all()
        if answers.exists():
            return [
                {'id': str(ans.question.id), 'prompt': ans.question.question_text}
                for ans in answers
            ]
        # Legacy fields fallback
        legacy = []
        if self.security_birth_city:
            legacy.append({'id': 'birth_city', 'prompt': 'Where were you born?'})
        if self.security_mother_maiden_name:
            legacy.append({'id': 'mother_maiden_name', 'prompt': "What is your mother's maiden name?"})
        if self.security_high_school_crush:
            legacy.append({'id': 'high_school_crush', 'prompt': 'Who was your first high school crush?'})
        return legacy

    @property
    def has_security_questions_configured(self):
        """Returns True if the user has answered the required number of security questions."""
        if not self.pk:
            return False
        config = PlatformConfiguration.get_solo()
        required_count = config.required_security_questions if config else 20
        if self.security_answers.count() >= required_count:
            return True
        if required_count <= 3:
            return bool(
                self.security_birth_city
                and self.security_mother_maiden_name
                and self.security_high_school_crush
            )
        return False

    def verify_security_answer(self, question_identifier, raw_answer):
        """Constant-time, hash-protected verification supporting dynamic questions and legacy fallback."""
        if not raw_answer:
            return False
        cleaned = raw_answer.strip().lower()

        def verify_and_upgrade(stored_val, record=None):
            if not stored_val:
                return False
            # Check if stored answer is a PBKDF2/Argon2 salted hash
            if stored_val.startswith(('pbkdf2_', 'argon2', 'bcrypt')):
                return check_password(cleaned, stored_val)
            # Constant-time comparison for legacy plaintext; auto-upgrades to hash on successful match
            is_match = secrets.compare_digest(cleaned, stored_val.strip().lower())
            if is_match and record:
                record.set_answer(cleaned)
                record.save(update_fields=['answer'])
            return is_match

        # 1. Match against dynamic UserSecurityAnswer records
        try:
            q_id = int(question_identifier)
            ans_record = self.security_answers.filter(question_id=q_id).first()
            if ans_record:
                return verify_and_upgrade(ans_record.answer, record=ans_record)
        except (ValueError, TypeError):
            pass

        ans_record = self.security_answers.filter(
            question__question_text__iexact=str(question_identifier).strip()
        ).first()
        if ans_record:
            return verify_and_upgrade(ans_record.answer, record=ans_record)

        # 2. Legacy fallback
        mapping = { 
            'birth_city': self.security_birth_city,
            'mother_maiden_name': self.security_mother_maiden_name,
            'high_school_crush': self.security_high_school_crush,
        }
        stored = mapping.get(question_identifier)
        if not stored:
            return False
        return verify_and_upgrade(stored)

    @property
    def masked_ghana_card(self):
        """Returns masked card for public search privacy: GHA-XXXXX688-8"""
        if not self.ghana_card_number:
            return "Not Registered"
        card = self.ghana_card_number
        if len(card) >= 10:
            return f"{card[:6]}*"
        return card

    @property
    def clean_card_digits(self):
        """Returns pure digits from the Ghana Card ID for matching algorithms"""
        if not self.ghana_card_number:
            return ""
        return re.sub(r'\D', '', self.ghana_card_number)

    @property
    def total_policies_count(self):
        return self.policies.filter(is_active=True).count()

    @property
    def total_assets_count(self):
        return self.assets.count()

    @property
    def total_documents_count(self):
        return self.estate_documents.count()

    @property
    def total_bank_accounts_count(self):
        return self.bank_accounts.filter(is_active=True).count()

    @property
    def total_investments_count(self):
        return self.investments.filter(is_active=True).count()

    @property
    def total_memories_count(self):
        return self.memories.count()

    @property
    def total_family_members_count(self):
        return self.family_tree_members.count()

    @property
    def primary_emergency_contact(self):
        return self.emergency_contacts.filter(is_primary=True).first() or self.emergency_contacts.first()

    def has_module_access(self, module_slug):
        """
        Verifies if the citizen has active access to a specific folder module.
        Core Insurance Discovery ('POLICIES') is included with the base active subscription.
        Folders 02-07 require an active recurring add-on subscription.
        """
        if self.is_superuser or self.user_type in ['STAFF', 'INSURER_ADMIN']:
            return True

        # Folder 01: Core Insurance Discovery
        if module_slug.upper() in ['POLICIES', 'FOLDER_01']:
            sub = getattr(self, 'subscription', None)
            return bool(sub and sub.is_valid)

        # Folders 02 through 07: Recurring Add-on Subscriptions
        return self.module_subscriptions.filter(
            module__slug=module_slug.lower(),
            status='ACTIVE',
            current_period_end__gte=timezone.now()
        ).exists()

    def __str__(self):
        return f"{self.get_full_name() or self.username} ({self.get_user_type_display()})"


# 2. Insurance Company / Multi-Insurer Entity
class InsuranceCompany(models.Model):
    name = models.CharField(max_length=255, unique=True)
    slug = models.SlugField(unique=True)
    license_number = models.CharField(max_length=100, unique=True)
    contact_email = models.EmailField()
    claims_hotline = models.CharField(max_length=50)
    logo = models.ImageField(upload_to='insurer_logos/', blank=True, null=True)
    is_verified = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "Insurance Companies"
        ordering = ['name']

    def __str__(self):
        return self.name


# 3. Emergency Contact / Next of Kin
class EmergencyContact(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="emergency_contacts"
    )
    full_name = models.CharField(max_length=255)
    relationship = models.CharField(max_length=100)
    phone_number = models.CharField(max_length=20)
    email = models.EmailField(blank=True, null=True)
    is_primary = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-is_primary', '-created_at']

    def __str__(self):
        return f"{self.full_name} ({self.relationship}) - for {self.user.username}"


# 4. Relational Policy Record (Lock Enforcement, Financials & Telemetry)
class PolicyRecord(models.Model):
    POLICY_TYPES = (
        ('LIFE', 'Life Insurance'),
        ('HEALTH', 'Health Insurance'),
        ('MOTOR', 'Vehicle Insurance'),
        ('PROPERTY', 'Property / Home Insurance'),
        ('GROUP', 'Group / Corporate Policy'),
    )

    POLICY_STATUS_CHOICES = (
        ('ACTIVE', 'Active & Current'),
        ('GRACE_PERIOD', 'In Grace Period'),
        ('CLAIM_IN_PROGRESS', 'Claim In Progress'),
        ('SETTLED', 'Fully Settled / Claim Paid'),
        ('LAPSED', 'Lapsed / Inactive'),
    )

    PAYMENT_FREQUENCY_CHOICES = (
        ('MONTHLY', 'Monthly Contribution'),
        ('QUARTERLY', 'Quarterly Contribution'),
        ('ANNUALLY', 'Annual Contribution'),
        ('ONE_TIME', 'Single Lump Sum'),
    )

    policyholder = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="policies"
    )
    insurer = models.ForeignKey(
        InsuranceCompany,
        on_delete=models.PROTECT,
        related_name="issued_policies"
    )
    policy_number = models.CharField(max_length=100, unique=True, db_index=True)
    policy_type = models.CharField(max_length=20, choices=POLICY_TYPES)
    policy_status = models.CharField(max_length=30, choices=POLICY_STATUS_CHOICES, default='ACTIVE')
    
    # Financial Telemetry & Contributions
    sum_assured = models.DecimalField(
        max_digits=14, 
        decimal_places=2, 
        default=50000.00,
        help_text="Guaranteed statutory payout benefit (GHS)"
    )
    total_premiums_paid = models.DecimalField(
        max_digits=14, 
        decimal_places=2, 
        default=6400.00,
        help_text="Cumulative contributions paid by policyholder to date (GHS)"
    )
    monthly_premium = models.DecimalField(
        max_digits=12, 
        decimal_places=2, 
        default=250.00,
        help_text="Regular recurring premium obligation (GHS)"
    )
    payment_frequency = models.CharField(
        max_length=30, 
        choices=PAYMENT_FREQUENCY_CHOICES, 
        default='MONTHLY'
    )
    
    policy_start_date = models.DateField(blank=True, null=True)
    maturity_date = models.DateField(blank=True, null=True)
    
    group_admin = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="managed_group_policies"
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    @property
    def is_claim_locked(self):
        """
        True if this policy has already been unlocked/paid for by a relative or is actively
        under settlement, locking out subsequent paid unlocks by third parties.
        """
        return (
            self.policy_status in ['CLAIM_IN_PROGRESS', 'SETTLED']
            or self.unlock_grants.filter(is_active=True).exists()
            or self.claims.exclude(status='REJECTED').exists()
        )

    @property
    def active_claimant_grant(self):
        """Returns the active verified unlock grant for this policy, if present."""
        return self.unlock_grants.filter(is_active=True).first()

    @property
    def total_disbursed_claims(self):
        """Calculates total amount disbursed for claims under this policy"""
        return self.claims.filter(status='DISBURSED').aggregate(
            total=Sum('amount_disbursed')
        )['total'] or 0.00

    @property
    def total_claimed_amount(self):
        """Calculates total claims filed under this policy"""
        return self.claims.aggregate(
            total=Sum('amount_claimed')
        )['total'] or 0.00

    @property
    def statutory_disbursement_value(self):
        """
        Returns the live payout figure for statutory tracking:
        1. If formal claim disbursements exist, uses that exact amount.
        2. If the policy is marked SETTLED directly, uses the guaranteed sum_assured.
        3. If ACTIVE, GRACE_PERIOD, or LAPSED, contributes 0.00.
        """
        if self.policy_status != 'SETTLED':
            return 0.00
        disbursed = float(self.total_disbursed_claims or 0.00)
        if disbursed > 0:
            return disbursed
        return float(self.sum_assured or 0.00)

    @property
    def net_estimated_benefit(self):
        """Calculates remaining statutory payout after existing disbursements"""
        return max(float(self.sum_assured) - float(self.total_disbursed_claims), 0.00)

    def __str__(self):
        return f"{self.policy_number} - {self.insurer.name} ({self.policyholder.username})"

# 5. Claims History & Statutory Disbursement Ledger
class PolicyClaim(models.Model):
    CLAIM_STATUS_CHOICES = (
        ('PENDING_REVIEW', 'Under Desk Review'),
        ('DOCS_VERIFIED', 'Statutory Documents Verified'),
        ('APPROVED', 'Claim Approved for Settlement'),
        ('DISBURSED', 'Funds Disbursed to Claimant'),
        ('REJECTED', 'Claim Declined / Ineligible'),
    )

    CLAIM_TYPE_CHOICES = (
        ('DEATH_BENEFIT', 'Death Benefit / Next-of-Kin Payout'),
        ('SURVIVOR_SETTLEMENT', 'Survivor Legacy Transfer'),
        ('CRITICAL_ILLNESS', 'Critical Care Support Payout'),
        ('MATURITY_DISBURSEMENT', 'Maturity Liquidation'),
    )

    policy = models.ForeignKey(
        PolicyRecord,
        on_delete=models.CASCADE,
        related_name="claims"
    )
    claim_reference = models.CharField(max_length=100, unique=True, db_index=True)
    claim_type = models.CharField(max_length=30, choices=CLAIM_TYPE_CHOICES, default='DEATH_BENEFIT')
    claimant_filer_name = models.CharField(max_length=255, blank=True, null=True)
    amount_claimed = models.DecimalField(max_digits=14, decimal_places=2)
    amount_disbursed = models.DecimalField(max_digits=14, decimal_places=2, default=0.00)
    status = models.CharField(max_length=30, choices=CLAIM_STATUS_CHOICES, default='PENDING_REVIEW')
    filing_date = models.DateField(auto_now_add=True)
    settlement_date = models.DateField(blank=True, null=True)
    insurer_notes = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-filing_date', '-created_at']

    def __str__(self):
        return f"{self.claim_reference} ({self.get_status_display()}) - {self.policy.policy_number}"


# 6. Asset & Property Tracking
class AssetRecord(models.Model):
    ASSET_TYPES = (
        ('REAL_ESTATE', 'Real Estate / Land / Building'),
        ('VEHICLE', 'Vehicle / Automobile'),
        ('BANK_ACCOUNT', 'Bank Account / Treasury / Investment'),
        ('BUSINESS', 'Business Ownership / Equity'),
        ('OTHER', 'Other Physical Asset'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="assets"
    )
    asset_type = models.CharField(max_length=30, choices=ASSET_TYPES)
    title = models.CharField(max_length=255)
    description = models.TextField(blank=True, null=True)
    estimated_value = models.DecimalField(max_digits=14, decimal_places=2, blank=True, null=True)
    location_or_identifier = models.CharField(max_length=255, blank=True, null=True)
    document_proof = models.FileField(upload_to=secure_vault_upload_path, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.title} ({self.get_asset_type_display()}) - {self.user.username}"


# 7. Digital Wills & Estate Documents
class EstateDocument(models.Model):
    DOC_TYPES = (
        ('WILL', 'Last Will & Testament'),
        ('CODICIL', 'Will Amendment / Codicil'),
        ('TITLE_DEED', 'Title Deed / Indenture'),
        ('CERTIFICATE', 'Official Certificate'),
        ('OTHER', 'Other Legal Estate Document'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="estate_documents"
    )
    document_type = models.CharField(max_length=30, choices=DOC_TYPES)
    title = models.CharField(max_length=255)
    document_file = models.FileField(upload_to=secure_vault_upload_path)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    notes = models.TextField(blank=True, null=True)

    class Meta:
        ordering = ['-uploaded_at']

    def __str__(self):
        return f"{self.title} ({self.get_document_type_display()}) - {self.user.username}"


# 8. Claimant Unlock & Access Grant Audit (Captured Intake & Verified Dossier)
class ClaimantAccessGrant(models.Model):
    policyholder = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="granted_claimant_accesses"
    )
    policy = models.ForeignKey(
        PolicyRecord,
        on_delete=models.CASCADE,
        related_name="unlock_grants"
    )
    claimant_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="received_vault_grants"
    )
    claimant_name = models.CharField(max_length=255, blank=True, null=True)
    relationship_to_deceased = models.CharField(max_length=100, blank=True, null=True)
    claimant_phone = models.CharField(max_length=20, blank=True, null=True)
    claimant_ghana_card = models.CharField(max_length=30, blank=True, null=True)
    permanent_address = models.TextField(blank=True, null=True)
    claimant_email = models.EmailField(blank=True, null=True)
    death_certificate = models.FileField(
        upload_to=secure_vault_upload_path,
        blank=True,
        null=True,
        help_text="Official scanned statutory death certificate or certificate of death extract."
    )
    payment_reference = models.CharField(max_length=150, unique=True, blank=True, db_index=True)
    access_token = models.CharField(max_length=100, unique=True, blank=True, db_index=True)
    is_active = models.BooleanField(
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
    unlocked_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_token_valid(self):
        """
        Grants continuous access to verified next-of-kin throughout
        the active claim and estate settlement lifecycle.
        """
        return self.is_active

    class Meta:
        ordering = ['-unlocked_at']

    def save(self, *args, **kwargs):
        # Auto-sync policyholder from policy if not explicitly selected
        if self.policy and not self.policyholder_id:
            self.policyholder = self.policy.policyholder

        # Auto-generate administrative payment reference if missing
        if not self.payment_reference:
            self.payment_reference = f"ADM-LT-{secrets.token_hex(4).upper()}"

        # Auto-generate secure 24-byte access token if missing
        if not self.access_token:
            self.access_token = secrets.token_urlsafe(24)

        super().save(*args, **kwargs)

    def __str__(self):
        holder_name = self.policyholder.username if self.policyholder else "Unassigned"
        state = "RELEASED" if self.is_team_verified else "PENDING REVIEW"
        return f"Grant {self.access_token[:8]}... [{state}] - {holder_name} to {self.claimant_name or self.claimant_email or 'Claimant'}"


# 9. Security & Tamper-Proof Audit Logging (Next-of-Kin Forensic Trace, Biometric Capture & IP Logging)
class ClaimSecurityAuditLog(models.Model):
    AUDIT_STATUS_CHOICES = (
        ('VERIFIED_MATCH', 'Verified Next-of-Kin Match'),
        ('UNMATCHED_FLAGGED', 'Unmatched Identity - Audit Flagged'),
        ('ABANDONED_EXIT', 'Abandoned / Cancelled Early'),
        ('INVESTIGATION_PENDING', 'Under Desk Fraud Review'),
    )

    policy = models.ForeignKey(
        PolicyRecord,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="security_audit_logs"
    )
    policyholder = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="targeted_audit_logs"
    )
    claimant_name = models.CharField(max_length=255, blank=True, null=True)
    relationship_stated = models.CharField(max_length=100, blank=True, null=True)
    claimant_phone = models.CharField(max_length=20, blank=True, null=True)
    claimant_ghana_card = models.CharField(max_length=30, blank=True, null=True)
    claimant_email = models.EmailField(blank=True, null=True)
    permanent_address = models.TextField(blank=True, null=True)
    death_certificate = models.FileField(
        upload_to=secure_vault_upload_path,
        blank=True,
        null=True,
        help_text="Uploaded statutory death certificate captured during forensic intake audit."
    )

    # Multi-Stage Forensic Capture Data
    sq_answers_captured = models.TextField(
        blank=True,
        null=True,
        help_text="JSON payload of security questions and answers submitted during intake."
    )
    custody_ghana_card_captured = models.CharField(
        max_length=30,
        blank=True,
        null=True,
        help_text="Policyholder Ghana Card ID entered by claimant during custody check."
    )
    cancelled_stage = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Stage at which the user cancelled or exited the verification funnel."
    )

    # Forensic Network Telemetry & Device Fingerprinting
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    user_agent = models.TextField(blank=True, null=True)

    # 3-Angle Biometric Facial Snapshots & Audit Telemetry
    biometric_front_photo = models.ImageField(
        upload_to='security_audits/biometrics/front/%Y/%m/',
        blank=True,
        null=True,
        help_text="Straight-angle facial verification snapshot"
    )
    biometric_left_photo = models.ImageField(
        upload_to='security_audits/biometrics/left/%Y/%m/',
        blank=True,
        null=True,
        help_text="Left profile facial verification snapshot"
    )
    biometric_right_photo = models.ImageField(
        upload_to='security_audits/biometrics/right/%Y/%m/',
        blank=True,
        null=True,
        help_text="Right profile facial verification snapshot"
    )
    biometric_consent_granted = models.BooleanField(
        default=True,
        help_text="Records statutory consent granted for 3-angle biometric capture"
    )
    camera_permission_granted = models.BooleanField(
        default=True,
        help_text="Records whether hardware camera permission was allowed"
    )

    # Identity Validation & Fraud Review State
    is_matched = models.BooleanField(default=False)
    status = models.CharField(max_length=30, choices=AUDIT_STATUS_CHOICES, default='UNMATCHED_FLAGGED')
    disclaimer_acknowledged = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Claim Security & Forensic Audit Log"
        verbose_name_plural = "Claim Security & Forensic Audit Logs"

    def __str__(self):
        match_label = "MATCHED" if self.is_matched else "UNMATCHED_FLAGGED"
        policy_num = self.policy.policy_number if self.policy else "Archived/Deleted Policy"
        card = self.claimant_ghana_card or "No-Card-Provided"
        name = self.claimant_name or "Anonymous-Exit"
        return f"[{match_label}] {card} ({name}) -> Policy {policy_num} [{self.ip_address}]"


# 10. Commercial Bank Accounts & Cash Vault Depository
class BankAccount(models.Model):
    ACCOUNT_TYPE_CHOICES = (
        ('SAVINGS', 'Savings Account'),
        ('CURRENT', 'Current / Checking Account'),
        ('FIXED_DEPOSIT', 'Fixed Deposit Account'),
        ('FOREIGN_CURRENCY', 'Foreign Currency Account (FCA/FEA)'),
        ('TREASURY_CASH', 'Call / Treasury Account'),
        ('OTHER', 'Other Bank Account'),
    )

    CURRENCY_CHOICES = (
        ('GHS', 'Ghanaian Cedi (GHS)'),
        ('USD', 'US Dollar (USD)'),
        ('GBP', 'British Pound (GBP)'),
        ('EUR', 'Euro (EUR)'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="bank_accounts"
    )
    bank_name = models.CharField(
        max_length=150,
        help_text="e.g. GCB Bank, Ecobank Ghana, Stanbic Bank, Absa, Fidelity Bank"
    )
    branch_name = models.CharField(
        max_length=150,
        blank=True,
        null=True,
        help_text="e.g. High Street, Ring Road Central, Spintex"
    )
    account_number = models.CharField(
        max_length=50,
        db_index=True,
        help_text="Bank account number or IBAN"
    )
    account_type = models.CharField(
        max_length=30,
        choices=ACCOUNT_TYPE_CHOICES,
        default='SAVINGS'
    )
    currency = models.CharField(
        max_length=10,
        choices=CURRENCY_CHOICES,
        default='GHS'
    )
    estimated_balance = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        blank=True,
        null=True,
        help_text="Optional rough balance or deposit balance for executor tracking"
    )
    document_proof = models.FileField(
        upload_to=secure_vault_upload_path,
        blank=True,
        null=True,
        help_text="Account statement, deposit certificate, or passbook copy"
    )
    instructions = models.TextField(
        blank=True,
        null=True,
        help_text="Claim guidance or special instructions for family and executors"
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Bank Account"
        verbose_name_plural = "Bank Accounts"

    @property
    def masked_account_number(self):
        """Returns masked format for security: *******1234"""
        if len(self.account_number) > 4:
            return f"{'*' * (len(self.account_number) - 4)}{self.account_number[-4:]}"
        return self.account_number

    def __str__(self):
        return f"{self.bank_name} ({self.masked_account_number}) - {self.user.username}"


# 11. Investments, Securities & Asset Portfolio Ledger
class InvestmentHolding(models.Model):
    INVESTMENT_TYPE_CHOICES = (
        ('TREASURY_BILL', 'Government of Ghana Treasury Bill (91/182/364-Day)'),
        ('MUTUAL_FUND', 'Mutual Fund / Collective Investment Scheme'),
        ('EQUITY_SHARES', 'Listed Equities / GSE Shares'),
        ('TIER3_PENSION', 'Tier-3 Provident / Voluntary Private Pension'),
        ('GOVT_BOND', 'Government / Corporate Bond'),
        ('OTHER', 'Other Investment Asset'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="investments"
    )
    institution_or_broker = models.CharField(
        max_length=150,
        help_text="Fund manager, issuing bank, or brokerage firm (e.g. Databank, EDC, CalBank Brokerage)"
    )
    investment_type = models.CharField(
        max_length=30,
        choices=INVESTMENT_TYPE_CHOICES,
        default='TREASURY_BILL'
    )
    portfolio_reference = models.CharField(
        max_length=100,
        db_index=True,
        help_text="CSD account number, investor ID, or mutual fund portfolio number"
    )
    title = models.CharField(
        max_length=255,
        help_text="e.g. Databank MFund, 182-Day GoG T-Bill, MTN Ghana Shares"
    )
    face_or_invested_value = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        blank=True,
        null=True,
        help_text="Initial investment amount or principal face value (GHS)"
    )
    maturity_date = models.DateField(
        blank=True,
        null=True,
        help_text="Maturity date if applicable (e.g. for T-Bills or fixed bonds)"
    )
    document_proof = models.FileField(
        upload_to=secure_vault_upload_path,
        blank=True,
        null=True,
        help_text="CSD statement, investment contract certificate, or purchase slip"
    )
    notes = models.TextField(
        blank=True,
        null=True,
        help_text="Special instructions, rollover directives, or broker contacts"
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Investment Holding"
        verbose_name_plural = "Investment Holdings"

    def __str__(self):
        return f"{self.title} - {self.institution_or_broker} ({self.user.username})"


# 12. Global Platform Configuration & Statutory Fee Settings
class PlatformConfiguration(models.Model):
    unlock_fee = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=50.00,
        help_text="Claimant dossier unlock fee charged via Paystack (GHS)"
    )
    registration_fee = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=10.00,
        help_text="One-time statutory citizen vault registration fee charged via Paystack (GHS)"
    )
    annual_subscription_fee = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=1200.00,
        help_text="Annual digital estate vault retainer fee (GHS)"
    )
    paystack_annual_plan_code = models.CharField(
        max_length=100,
        default="PLN_14xz26jx9j3gakp",
        help_text="Paystack Plan Code for Annual Retainer"
    )
    required_security_questions = models.PositiveIntegerField(
        default=20,
        help_text="Number of security questions a citizen must select and answer during registration or setup (e.g. 3, 5, 10, or 20)."
    )

    # Master Developer Anti-Inspect & DevTools Lockout Switch (Controlled via Django Admin)
    security_anti_inspect_enabled = models.BooleanField(
        default=True,
        verbose_name="Enable Anti-Inspect & DevTools Lockout",
        help_text="Developer Master Toggle: When enabled, suppresses right-click menus, shortcuts (F12, Ctrl+Shift+I/J/C, Ctrl+U), and active debuggers site-wide. Uncheck to inspect elements during development and debugging."
    )
    security_dom_poisoning_enabled = models.BooleanField(
        default=True,
        verbose_name="Enable Hardcore DOM Memory Poisoning",
        help_text="When active, wipes the DOM tree clean upon inspection and floods the Elements tab with simulated kernel panics and forensic honeypot memory dumps."
    )
    security_poison_density = models.PositiveIntegerField(
        default=30,
        verbose_name="Poison Decoy Density",
        help_text="Number of simulated hex memory sectors, register dumps, and audit traps to inject."
    )
    security_block_vpn_enabled = models.BooleanField(
        default=True,
        verbose_name="Block VPNs, Proxies & Tor (Signup, Login & Discovery)",
        help_text="When enabled, blocks commercial VPNs, Tor exit nodes, and anonymous proxies on Signup, Login, and Claimant Discovery."
    )

    # Modular Vault Feature Switches (Checked = Active | Unchecked = Coming Soon)
    module_policies_enabled = models.BooleanField(
        default=True,
        verbose_name="Enable Insurance Policies Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_memories_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Memory Lane & Keepsakes Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_family_tree_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Family Tree & Lineage Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_banks_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Bank Accounts Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_investments_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Investments & T-Bills Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_assets_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Property, Land & Assets Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )
    module_wills_enabled = models.BooleanField(
        default=False,
        verbose_name="Enable Digital Wills & Deeds Module",
        help_text="Unchecking locks this module as 'Coming Soon' across home and dashboard."
    )

    TEXT_SCALE_CHOICES = (
        ('100%', 'Standard (100% - Original)'),
        ('104%', 'Subtle Boost (104%)'),
        ('106%', 'Comfortable (106% - Recommended)'),
        ('110%', 'Medium-Large (110%)'),
        ('114%', 'Large (114%)'),
    )
    ui_text_scale = models.CharField(
        max_length=10,
        choices=TEXT_SCALE_CHOICES,
        default='106%',
        verbose_name="Site-Wide Text Size",
        help_text="Adjusts typography scale across all public and dashboard pages."
    )

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Platform Configuration"
        verbose_name_plural = "Platform Configuration"

    @property
    def unlock_fee_pesewas(self):
        return int(self.unlock_fee * 100)

    @property
    def registration_fee_pesewas(self):
        return int(self.registration_fee * 100)

    @property
    def annual_fee_pesewas(self):
        return int(self.annual_subscription_fee * 100)

    # Backward-compatibility alias to prevent runtime errors before template/views update
    @property
    def quarterly_subscription_fee(self):
        return self.registration_fee

    @property
    def quarterly_fee_pesewas(self):
        return self.registration_fee_pesewas

    @classmethod
    def get_solo(cls):
        """
        Thread-safe singleton retriever using atomic get_or_create.
        Prevents IntegrityError crashes across concurrent Gunicorn workers.
        """
        config, _ = cls.objects.get_or_create(
            id=1,
            defaults={
                'unlock_fee': 50.00,
                'registration_fee': 10.00,
                'annual_subscription_fee': 1200.00,
                'paystack_annual_plan_code': 'PLN_14xz26jx9j3gakp',
                'required_security_questions': 20,
                'security_anti_inspect_enabled': True,
                'security_dom_poisoning_enabled': True,
                'security_poison_density': 30,
                'module_policies_enabled': True,
                'module_memories_enabled': False,
                'module_family_tree_enabled': False,
                'module_banks_enabled': False,
                'module_investments_enabled': False,
                'module_assets_enabled': False,
                'module_wills_enabled': False,
            }
        )
        return config

    def save(self, *args, **kwargs):
        # Automated Push Sync to Paystack (Fires from both Django Admin and Lead Admin)
        secret_key = (
            getattr(settings, "PAYSTACK_SECRET_KEY", None)
            or os.environ.get("PAYSTACK_SECRET_KEY", "")
            or ""
        ).strip()

        if secret_key and self.annual_subscription_fee:
            amount_pesewas = int(float(self.annual_subscription_fee) * 100)
            headers = {
                "Authorization": f"Bearer {secret_key}",
                "Content-Type": "application/json",
            }
            plan_code = (self.paystack_annual_plan_code or "").strip()
            synced = False

            # 1. Attempt to update existing plan on Paystack
            if plan_code:
                try:
                    resp = requests.put(
                        f"https://api.paystack.co/plan/{plan_code}",
                        headers=headers,
                        json={
                            "name": f"Annual Vault Protection - GHS {self.annual_subscription_fee:.2f}",
                            "amount": amount_pesewas,
                            "interval": "annually",
                            "currency": "GHS",
                            "update_existing_subscriptions": True,
                        },
                        timeout=8,
                    )
                    data = resp.json()
                    if resp.status_code == 200 and data.get("status"):
                        synced = True
                except Exception:
                    pass

            # 2. If update is rejected (e.g. locked by existing charges) or code is blank, auto-create a new plan
            if not synced:
                try:
                    create_resp = requests.post(
                        "https://api.paystack.co/plan",
                        headers=headers,
                        json={
                            "name": f"Annual Vault Protection - GHS {self.annual_subscription_fee:.2f}",
                            "amount": amount_pesewas,
                            "interval": "annually",
                            "currency": "GHS",
                        },
                        timeout=8,
                    )
                    create_data = create_resp.json()
                    if create_resp.status_code in [200, 201] and create_data.get("status"):
                        new_code = create_data.get("data", {}).get("plan_code")
                        if new_code:
                            self.paystack_annual_plan_code = new_code
                except Exception:
                    pass

        super().save(*args, **kwargs)

    def __str__(self):
        return f"Global Configuration (Unlock: GHS {self.unlock_fee}, Registration: GHS {self.registration_fee})"


# 13. Policyholder Subscription & Paystack Recurring Retainer
class UserSubscription(models.Model):
    TIER_CHOICES = (
        ('STANDARD', 'Individual Custody'),
        ('SOVEREIGN', 'Sovereign Family Vault'),
    )

    BILLING_CYCLE_CHOICES = (
        ('QUARTERLY', 'Quarterly Contribution'),
        ('ANNUALLY', 'Annual Contribution'),
    )

    STATUS_CHOICES = (
        ('ACTIVE', 'Active & Current'),
        ('PAST_DUE', 'Past Due (Grace Period)'),
        ('EXPIRED', 'Expired / Locked'),
        ('CANCELLED', 'Cancelled'),
    )

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="subscription"
    )
    tier = models.CharField(max_length=20, choices=TIER_CHOICES, default='STANDARD')
    billing_cycle = models.CharField(max_length=20, choices=BILLING_CYCLE_CHOICES, default='ANNUALLY')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ACTIVE')

    # Paystack Subscription & Customer Identifiers
    paystack_customer_code = models.CharField(max_length=100, blank=True, null=True)
    paystack_plan_code = models.CharField(max_length=100, blank=True, null=True)
    paystack_subscription_code = models.CharField(max_length=100, blank=True, null=True)
    paystack_email_token = models.CharField(max_length=100, blank=True, null=True)
    paystack_authorization_code = models.CharField(max_length=100, blank=True, null=True)

    # Billing Telemetry & Validity Windows
    amount_paid = models.DecimalField(max_digits=10, decimal_places=2, default=0.00)
    current_period_start = models.DateTimeField(default=timezone.now)
    current_period_end = models.DateTimeField()
    auto_renew = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "User Subscription"
        verbose_name_plural = "User Subscriptions"

    @property
    def is_valid(self):
        """Returns True if subscription status is active and not past the current end date."""
        return self.status == 'ACTIVE' and self.current_period_end >= timezone.now()

    def __str__(self):
        return f"{self.user.username} - {self.get_tier_display()} ({self.get_billing_cycle_display()}) [{self.status}]"


# 13B. Add-on Module Directory (Folders 02 through 07)
class VaultModuleCatalog(models.Model):
    MODULE_SLUGS = (
        ('memories', 'Folder 02: Memory Lane & Keepsakes'),
        ('family_tree', 'Folder 03: Family Tree & Lineage'),
        ('bank_accounts', 'Folder 04: Commercial Bank Accounts'),
        ('investments', 'Folder 05: Investments & T-Bills'),
        ('wills_deeds', 'Folder 06: Digital Wills & Deeds'),
        ('properties_assets', 'Folder 07: Properties & Physical Assets'),
    )

    name = models.CharField(max_length=150)
    slug = models.CharField(max_length=50, choices=MODULE_SLUGS, unique=True, db_index=True)
    folder_number = models.CharField(max_length=10, help_text="e.g. '02', '03', '04', '05', '06', '07'")
    description = models.TextField(help_text="Marketing and discovery summary displayed on pricing page.")
    
    # Add-on Recurring Pricing Structure
    annual_price_ghs = models.DecimalField(
        max_digits=10, 
        decimal_places=2, 
        default=250.00,
        help_text="Recurring annual add-on fee in GHS"
    )
    paystack_plan_code = models.CharField(
        max_length=100, 
        blank=True, 
        null=True,
        help_text="Paystack Plan Code for this specific recurring add-on (e.g. PLN_xxxx)"
    )
    is_released = models.BooleanField(
        default=False,
        help_text="False = Display as 'Coming Soon' / Waitlist. True = Unlocked for active purchase."
    )
    display_order = models.PositiveSmallIntegerField(default=1)

    class Meta:
        ordering = ['display_order']
        verbose_name = "Vault Module Catalog"
        verbose_name_plural = "Vault Module Catalogs"

    def __str__(self):
        status = "Live" if self.is_released else "Coming Soon"
        return f"Folder {self.folder_number}: {self.name} (GHS {self.annual_price_ghs}/yr) [{status}]"


# 13C. Citizen Recurring Add-on Entitlements
class UserModuleSubscription(models.Model):
    STATUS_CHOICES = (
        ('ACTIVE', 'Active & Current'),
        ('PAST_DUE', 'Past Due'),
        ('EXPIRED', 'Expired / Locked'),
        ('CANCELLED', 'Cancelled'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="module_subscriptions"
    )
    module = models.ForeignKey(
        VaultModuleCatalog,
        on_delete=models.CASCADE,
        related_name="active_subscribers"
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ACTIVE')
    
    # Paystack Subscription Identifiers for this Add-on
    paystack_subscription_code = models.CharField(max_length=100, blank=True, null=True)
    paystack_email_token = models.CharField(max_length=100, blank=True, null=True)
    amount_paid = models.DecimalField(max_digits=10, decimal_places=2, default=0.00)
    
    current_period_start = models.DateTimeField(default=timezone.now)
    current_period_end = models.DateTimeField()
    auto_renew = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ('user', 'module')
        ordering = ['-created_at']
        verbose_name = "User Module Subscription"
        verbose_name_plural = "User Module Subscriptions"

    @property
    def is_valid(self):
        return self.status == 'ACTIVE' and self.current_period_end >= timezone.now()

    def __str__(self):
        return f"{self.user.username} -> {self.module.name} [{self.status}]"


# 14. Inbound Contact Inquiries & Support Tickets
class ContactInquiry(models.Model):
    CATEGORY_CHOICES = (
        ('SECURITY_LOCKOUT', 'Security Lockout / Appeal'),
        ('GENERAL', 'General Support'),
        ('POLICY_LINKING', 'Policy Linking & Sync'),
        ('CLAIMANT_VERIFY', 'Next-of-Kin Verification'),
        ('SUBSCRIPTION', 'Vault Protection Plans'),
        ('UNDERWRITER', 'Insurer Integration'),
    )

    STATUS_CHOICES = (
        ('NEW', 'New / Unread'),
        ('IN_REVIEW', 'In Desk Review'),
        ('RESOLVED', 'Resolved / Closed'),
    )

    full_name = models.CharField(max_length=255)
    email = models.EmailField()
    phone = models.CharField(max_length=30, blank=True, null=True)
    category = models.CharField(max_length=30, choices=CATEGORY_CHOICES, default='GENERAL')
    incident_id = models.CharField(
        max_length=40,
        blank=True,
        null=True,
        db_index=True,
        help_text="Sealed Security Incident ID (IBOX-SEC-YYYY-XXXXXX) linked to a lockout trace."
    )
    message = models.TextField()
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='NEW')
    admin_notes = models.TextField(blank=True, null=True, help_text="Internal desk notes regarding resolution")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Contact Inquiry"
        verbose_name_plural = "Contact Inquiries"

    def __str__(self):
        return f"[{self.get_status_display()}] {self.full_name} - {self.get_category_display()} ({self.created_at.strftime('%Y-%m-%d')})"


# 15. Admin-Controlled Statutory Security Questions Pool
class SecurityQuestion(models.Model):
    TIER_CHOICES = (
        ('TIER_1', 'Tier 1: Identity & Origins'),
        ('TIER_2', 'Tier 2: Family & Ancestral Lineage'),
        ('TIER_3', 'Tier 3: Education & Formative Years'),
        ('TIER_4', 'Tier 4: Personal Lore & Traditions'),
    )

    question_text = models.CharField(
        max_length=255,
        unique=True,
        help_text="Statutory identity verification question prompt"
    )
    tier = models.CharField(
        max_length=20,
        choices=TIER_CHOICES,
        default='TIER_1',
        db_index=True,
        help_text="Statutory security tier classification"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Active questions appear in citizen registration and setup forms"
    )
    display_order = models.PositiveIntegerField(
        default=0,
        help_text="Ordering rank in dropdown selectors"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['tier', 'display_order', 'id']
        verbose_name = "Security Question"
        verbose_name_plural = "Security Questions"

    @classmethod
    def get_tiered_pool(cls):
        """Returns 10 active questions grouped by tier for the pop-up modal picker."""
        pool = {}
        for tier_code, tier_label in cls.TIER_CHOICES:
            pool[tier_code] = {
                'label': tier_label,
                'questions': list(
                    cls.objects.filter(tier=tier_code, is_active=True).order_by('display_order', 'id')[:10]
                )
            }
        return pool

    @classmethod
    def seed_default_questions(cls):
        """Seeds 40 tier-isolated recovery questions (exactly 10 distinct questions per tier)."""
        tiered_prompts = {
            'TIER_1': [
                "Where were you born? (City / Town / Hospital)",
                "What was your childhood nickname among close family?",
                "What is the name of your maternal ancestral hometown?",
                "What is the name of your paternal ancestral hometown?",
                "What was the street name or neighborhood of your childhood home?",
                "In which town or village did your parents first meet?",
                "What was the name of your favorite childhood pet?",
                "What was the registration number or color of your family's first car or TV?",
                "What was the name of the hospital or clinic where you were born?",
                "What is the day name or traditional soul name given to you at birth?",
            ],
            'TIER_2': [
                "What is your mother's maiden surname?",
                "What was your maternal grandmother's first name?",
                "What was your paternal grandfather's first name?",
                "What is the middle name of your oldest sibling or cousin?",
                "In which town, hospital, or clinic was your first child or sibling born?",
                "What is the traditional name or title of your family's elder/clan house?",
                "What was the profession or trade of your favorite uncle or aunt?",
                "What was the maiden surname of your paternal grandmother?",
                "What was the occupation or business of your maternal grandfather?",
                "What is the traditional clan, totem, or stool name of your family?",
            ],
            'TIER_3': [
                "What was the name of your first primary or elementary school?",
                "What was the name of your first secondary or high school?",
                "Who was your first high school crush?",
                "What was the house or dormitory name you stayed in during school?",
                "Who was your favorite childhood teacher, headmaster, or mentor?",
                "What was your favorite subject or course in basic school?",
                "What was the name of your best childhood friend before age 12?",
                "What was the first musical instrument or sport you practiced in school?",
                "What was the name of the first sports team or school club you joined?",
                "What was the nickname of your favorite teacher in junior high?",
            ],
            'TIER_4': [
                "What was your favorite traditional meal growing up?",
                "What was your first official job or apprenticeship?",
                "What was the name of the church, mosque, or religious place attended in youth?",
                "What was the first music concert, festival, or live event you attended?",
                "What is the destination of your first trip outside your home region?",
                "What was the make or model of your very first bicycle or vehicle?",
                "What was the title of the first book or story that influenced you?",
                "What was the traditional family festival or celebration you looked forward to most?",
                "What was the first market, store, or commercial center you visited alone?",
                "What was the name of your favorite childhood outdoor game?",
            ],
        }

        order = 1
        for tier_code, questions in tiered_prompts.items():
            for prompt in questions:
                obj, created = cls.objects.get_or_create(
                    question_text=prompt,
                    defaults={'tier': tier_code, 'display_order': order, 'is_active': True}
                )
                if not created:
                    if obj.tier != tier_code or obj.display_order != order:
                        obj.tier = tier_code
                        obj.display_order = order
                        obj.is_active = True
                        obj.save(update_fields=['tier', 'display_order', 'is_active'])
                order += 1

    def __str__(self):
        status = "Active" if self.is_active else "Disabled"
        return f"[{self.get_tier_display()}] {self.question_text} [{status}]"

# 16. Citizen-Bound Security Question Answers
class UserSecurityAnswer(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="security_answers"
    )
    question = models.ForeignKey(
        SecurityQuestion,
        on_delete=models.PROTECT,
        related_name="answered_by_users"
    )
    answer = models.CharField(
        max_length=255,
        help_text="Cryptographically salted one-way hash (PBKDF2/SHA256)"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['question__display_order', 'created_at']
        unique_together = ('user', 'question')
        verbose_name = "User Security Answer"
        verbose_name_plural = "User Security Answers"

    def set_answer(self, raw_answer):
        """Normalizes and hashes raw answer using Django's cryptographically salted hasher."""
        if raw_answer:
            cleaned = raw_answer.strip().lower()
            self.answer = make_password(cleaned)

    def save(self, *args, **kwargs):
        # Automatically hash answers before writing to disk if passed as raw text
        if self.answer and not self.answer.startswith(('pbkdf2_', 'argon2', 'bcrypt')):
            self.set_answer(self.answer)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user.username} -> {self.question.question_text[:35]}..."


# 17. Milestone Prompts Directory & Citizen Suggestion Pool
class MilestonePrompt(models.Model):
    CATEGORY_CHOICES = (
        ('FIRSTS', 'Firsts & Early Milestones'),
        ('FAMILY_LEGACY', 'Family Heritage & Lineage'),
        ('ACHIEVEMENTS', 'Achievements & Career'),
        ('TRIVIA', 'Personal Trivia & Favorites'),
        ('OTHER', 'Other Memories'),
    )

    STATUS_CHOICES = (
        ('APPROVED', 'Approved & Live'),
        ('PENDING_REVIEW', 'Pending Admin Review'),
        ('REJECTED', 'Rejected / Ineligible'),
    )

    title = models.CharField(
        max_length=255,
        unique=True,
        help_text="Milestone title (e.g. First Car, First Kiss, Childhood Nickname)"
    )
    category = models.CharField(
        max_length=30,
        choices=CATEGORY_CHOICES,
        default='FIRSTS'
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='APPROVED',
        help_text="Only APPROVED milestones appear for citizens to select on their dashboard."
    )
    suggested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suggested_milestones",
        help_text="Citizen who suggested this milestone (blank if created by administrator)."
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Toggle switch to hide or show without deleting."
    )
    display_order = models.PositiveIntegerField(
        default=0,
        help_text="Ordering rank in dropdown selectors."
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['display_order', 'title']
        verbose_name = "Milestone Prompt"
        verbose_name_plural = "Milestone Prompts"

    @classmethod
    def seed_default_prompts(cls):
        """Seeds standard milestone categories if catalog is empty."""
        defaults = [
            ("First Car / Vehicle", "FIRSTS", 1),
            ("First Job / Apprenticeship", "FIRSTS", 2),
            ("First High School Crush / Kiss", "FIRSTS", 3),
            ("First Family Home / Childhood Residence", "FAMILY_LEGACY", 4),
            ("Favorite Traditional Meal Growing Up", "TRIVIA", 5),
            ("Childhood Family Nickname", "TRIVIA", 6),
            ("Major Personal Milestone / Career Breakthrough", "ACHIEVEMENTS", 7),
            ("Favorite Family Tradition or Vacation", "FAMILY_LEGACY", 8),
        ]
        for title, cat, order in defaults:
            cls.objects.get_or_create(
                title=title,
                defaults={
                    'category': cat,
                    'display_order': order,
                    'status': 'APPROVED',
                    'is_active': True,
                }
            )

    def __str__(self):
        return f"{self.title} ({self.get_category_display()}) [{self.get_status_display()}]"


# 18. Citizen Keepsakes & Digital Time Capsule (The Memory Dump)
class CitizenMemory(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="memories"
    )
    prompt = models.ForeignKey(
        MilestonePrompt,
        on_delete=models.PROTECT,
        related_name="citizen_memories"
    )
    story_or_answer = models.TextField(
        help_text="Personal story, trivia details, or milestone narrative."
    )
    photo = models.ImageField(
        upload_to='vault_memories/%Y/%m/',
        blank=True,
        null=True,
        help_text="Memorable picture attached to this milestone."
    )
    approximate_year_or_era = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="e.g. Circa 1994, Summer 2005, Class of 2010"
    )
    is_flagged = models.BooleanField(
        default=False,
        help_text="Flagged for administrative review if reported or prohibited."
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Citizen Memory & Keepsake"
        verbose_name_plural = "Citizen Memories & Keepsakes"

    def __str__(self):
        return f"{self.user.username} - {self.prompt.title}"


# 19. Interactive Family Lineage & Ancestral Tree
class FamilyMember(models.Model):
    RELATIONSHIP_CHOICES = (
        ('GRANDPARENT', 'Grandparent'),
        ('FATHER', 'Father'),
        ('MOTHER', 'Mother'),
        ('SPOUSE', 'Spouse / Partner'),
        ('SIBLING', 'Sibling (Brother / Sister)'),
        ('CHILD', 'Child (Son / Daughter)'),
        ('GRANDCHILD', 'Grandchild'),
        ('OTHER', 'Other Relative'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="family_tree_members"
    )
    relationship = models.CharField(
        max_length=30,
        choices=RELATIONSHIP_CHOICES
    )
    full_name = models.CharField(
        max_length=255,
        help_text="Full legal or ancestral name"
    )
    maiden_name = models.CharField(
        max_length=150,
        blank=True,
        null=True,
        help_text="Maiden name (if applicable)"
    )
    birth_year = models.CharField(
        max_length=50,
        blank=True,
        null=True,
        help_text="e.g. 1954, or exact birth date"
    )
    birth_place = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="Town / City of birth (e.g. Kumasi, Mampong, Accra)"
    )
    photo = models.ImageField(
        upload_to='family_tree/%Y/%m/',
        blank=True,
        null=True,
        help_text="Portrait or vintage photograph"
    )
    bio_notes = models.TextField(
        blank=True,
        null=True,
        help_text="Biographical notes, ancestral clan, or memorable anecdotes"
    )
    linked_emergency_contact = models.ForeignKey(
        EmergencyContact,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="family_tree_nodes",
        help_text="Link to existing statutory next-of-kin contact if applicable"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['relationship', 'full_name']
        verbose_name = "Family Tree Member"
        verbose_name_plural = "Family Tree Members"

    def __str__(self):
        return f"{self.full_name} ({self.get_relationship_display()}) - {self.user.username}'s Lineage"


# 20. Persistent 4-Ring Device, Hardware Silicon & IP Lockout Table
class DeviceLockout(models.Model):
    device_hash = models.CharField(max_length=64, unique=True, db_index=True)
    hardware_hash = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True, db_index=True)
    incident_id = models.CharField(max_length=40, blank=True, null=True, db_index=True)
    user_agent = models.TextField(blank=True, null=True)
    last_target_identifier = models.CharField(max_length=150, blank=True, null=True)
    failed_attempts = models.PositiveSmallIntegerField(default=0)
    last_failed_attempt_at = models.DateTimeField(blank=True, null=True)
    lockout_strikes = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(blank=True, null=True)
    is_permanently_locked = models.BooleanField(default=False, db_index=True)
    honeypot_triggered = models.BooleanField(default=False)
    geo_country = models.CharField(max_length=80, blank=True, null=True)
    geo_region = models.CharField(max_length=100, blank=True, null=True)
    geo_city = models.CharField(max_length=100, blank=True, null=True)
    geo_isp = models.CharField(max_length=150, blank=True, null=True)
    geo_asn = models.CharField(max_length=80, blank=True, null=True)
    geo_lat = models.CharField(max_length=30, blank=True, null=True)
    geo_lon = models.CharField(max_length=30, blank=True, null=True)
    client_timezone = models.CharField(max_length=80, blank=True, null=True)
    timezone_spoof_suspected = models.BooleanField(default=False)
    possible_known_identity = models.CharField(max_length=255, blank=True, null=True)
    callback_phone = models.CharField(max_length=40, blank=True, null=True)
    callback_email = models.EmailField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-updated_at']
        verbose_name = "Device / IP Lockout"
        verbose_name_plural = "Device / IP Lockouts"

    @property
    def geo_location_display(self):
        parts = [p for p in [self.geo_city, self.geo_region, self.geo_country] if p]
        return ", ".join(parts) if parts else "Trace Pending"

    @property
    def maps_url(self):
        if self.geo_lat and self.geo_lon:
            return f"https://www.google.com/maps?q={self.geo_lat},{self.geo_lon}"
        return ""

    def __str__(self):
        state = "PERMANENT" if self.is_permanently_locked else f"Strike {self.lockout_strikes} ({self.failed_attempts} fails)"
        return f"{self.ip_address or 'Unknown IP'} [{self.incident_id or self.device_hash[:10]}] - {state}"


# 21. Forensic Login Failure Audit Log (Global Attribution, Lie-Detector & Identity Cross-Match)
class LoginSecurityLog(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="login_security_logs"
    )
    incident_id = models.CharField(max_length=40, blank=True, null=True, db_index=True)
    portal_source = models.CharField(max_length=30, default="CITIZEN")
    identifier_entered = models.CharField(max_length=150, blank=True, null=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    device_hash = models.CharField(max_length=64, blank=True, null=True)
    hardware_hash = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    user_agent = models.TextField(blank=True, null=True)
    failure_stage = models.CharField(max_length=30, default="PASSWORD")
    is_known_device = models.BooleanField(default=False)
    resulting_action = models.CharField(max_length=40, default="ATTEMPT_FAILED")
    honeypot_triggered = models.BooleanField(default=False)
    geo_location = models.CharField(max_length=200, blank=True, null=True)
    geo_isp = models.CharField(max_length=150, blank=True, null=True)
    geo_coords = models.CharField(max_length=60, blank=True, null=True)
    client_timezone = models.CharField(max_length=80, blank=True, null=True)
    timezone_spoof_suspected = models.BooleanField(default=False)
    possible_known_identity = models.CharField(max_length=255, blank=True, null=True)
    callback_phone = models.CharField(max_length=40, blank=True, null=True)
    callback_email = models.EmailField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "Login Security Log"
        verbose_name_plural = "Login Security Logs"

    def __str__(self):
        target = self.user.username if self.user else (self.identifier_entered or "Unknown")
        return f"[{self.resulting_action}] {target} ({self.ip_address}) - {self.portal_source}/{self.failure_stage}"


# 22. Cached IP Reputation & Geolocation Lookup (24h PostgreSQL Cache)
class IPReputationCache(models.Model):
    ip_address = models.GenericIPAddressField(unique=True, db_index=True)
    is_vpn_or_proxy = models.BooleanField(default=False)
    provider_type = models.CharField(max_length=60, blank=True, null=True)
    country_code = models.CharField(max_length=10, blank=True, null=True)
    country_name = models.CharField(max_length=80, blank=True, null=True)
    region_name = models.CharField(max_length=100, blank=True, null=True)
    city_name = models.CharField(max_length=100, blank=True, null=True)
    isp_name = models.CharField(max_length=150, blank=True, null=True)
    asn = models.CharField(max_length=80, blank=True, null=True)
    latitude = models.CharField(max_length=30, blank=True, null=True)
    longitude = models.CharField(max_length=30, blank=True, null=True)
    ip_timezone = models.CharField(max_length=80, blank=True, null=True)
    checked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ['-checked_at']
        verbose_name = "IP Reputation Cache"
        verbose_name_plural = "IP Reputation Caches"

    def __str__(self):
        flag = "VPN/PROXY" if self.is_vpn_or_proxy else "CLEAN"
        return f"{self.ip_address} [{flag} - {self.provider_type}]"
