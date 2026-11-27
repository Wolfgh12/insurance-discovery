import os
import re
import subprocess
import sys


def patch_forms():
    path = os.path.join("vault", "forms.py")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    new_signup_form = """class SignUpForm(UserCreationForm):
    VERIFICATION_METHOD_CHOICES = (
        ('QUESTIONS', 'Instant Activation via Security Questions'),
        ('EMAIL', 'Verify via Email Confirmation Link'),
    )

    verification_method = forms.ChoiceField(
        choices=VERIFICATION_METHOD_CHOICES,
        initial='QUESTIONS',
        widget=forms.RadioSelect(attrs={'class': 'verification-radio'}),
        help_text="Select your statutory vault verification and activation protocol."
    )

    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'class': 'auth-input',
            'placeholder': 'kwame.mensah@gmail.com',
            'required': 'required',
        })
    )

    class Meta:
        model = CustomUser
        fields = [
            'username',
            'first_name',
            'last_name',
            'email',
            'phone_number',
            'ghana_card_number',
            'permanent_address',
        ]
        widgets = {
            'username': forms.TextInput(attrs={'class': 'auth-input', 'placeholder': 'Choose username'}),
            'first_name': forms.TextInput(attrs={'class': 'auth-input', 'placeholder': 'First Name'}),
            'last_name': forms.TextInput(attrs={'class': 'auth-input', 'placeholder': 'Last Name'}),
            'phone_number': forms.TextInput(attrs={'class': 'auth-input', 'placeholder': '024 XXX XXXX'}),
            'ghana_card_number': forms.TextInput(attrs={'class': 'auth-input', 'placeholder': 'GHA-XXXXXXXXX-X'}),
            'permanent_address': forms.Textarea(attrs={'class': 'auth-input', 'rows': 2, 'placeholder': 'Digital GPS / Permanent Address'}),
        }

    def __init__(self, *args, **kwargs):
        # Map 4-tier x 5-slot modal inputs (question_TIER_1_1..4_5) to question_1..20 automatically
        raw_data = args[0] if args else kwargs.get('data')
        if raw_data is not None:
            has_tiered_keys = any(
                f'question_TIER_{t}_{s}' in raw_data or f'answer_TIER_{t}_{s}' in raw_data
                for t in range(1, 5)
                for s in range(1, 6)
            )
            if has_tiered_keys:
                mutable_data = raw_data.copy()
                idx = 1
                for t in range(1, 5):
                    for s in range(1, 6):
                        q_val = (mutable_data.get(f'question_TIER_{t}_{s}') or '').strip()
                        a_val = (mutable_data.get(f'answer_TIER_{t}_{s}') or '').strip()
                        if q_val and not mutable_data.get(f'question_{idx}'):
                            mutable_data[f'question_{idx}'] = q_val
                        if a_val and not mutable_data.get(f'answer_{idx}'):
                            mutable_data[f'answer_{idx}'] = a_val
                        idx += 1
                if args:
                    args = (mutable_data,) + args[1:]
                else:
                    kwargs['data'] = mutable_data

        super().__init__(*args, **kwargs)
        if not SecurityQuestion.objects.exists():
            SecurityQuestion.seed_default_questions()

        config = PlatformConfiguration.get_solo()
        self.required_questions_count = config.required_security_questions if config else 20
        active_questions = SecurityQuestion.objects.filter(is_active=True).order_by('display_order', 'id')

        # Dynamically inject all 20 question fields
        for i in range(1, self.required_questions_count + 1):
            self.fields[f'question_{i}'] = forms.ModelChoiceField(
                queryset=active_questions,
                required=False,
                empty_label=f"-- Select Security Key {i} of {self.required_questions_count} --",
                widget=forms.Select(attrs={'class': 'auth-input sec-question-select'})
            )
            self.fields[f'answer_{i}'] = forms.CharField(
                required=False,
                widget=forms.TextInput(attrs={'class': 'auth-input', 'placeholder': f'Confidential Answer for Key {i}'})
            )

        core_fields = [
            'username', 'first_name', 'last_name', 'email',
            'phone_number', 'ghana_card_number', 'permanent_address', 'verification_method'
        ]
        for name in core_fields:
            if name in self.fields:
                self.fields[name].required = True
                self.fields[name].widget.attrs['required'] = 'required'

        if 'password1' in self.fields:
            self.fields['password1'].widget.attrs.update({
                'class': 'auth-input',
                'placeholder': 'Create strong password (min 10 chars)',
                'minlength': '10',
            })
        if 'password2' in self.fields:
            self.fields['password2'].widget.attrs.update({
                'class': 'auth-input',
                'placeholder': 'Confirm password',
                'minlength': '10',
            })

    @property
    def security_question_fields(self):
        \"\"\"Pairs question and answer bound fields with section grouping for clean 4x5 block layout.\"\"\"
        field_pairs = []
        req_count = getattr(self, 'required_questions_count', 20)
        for i in range(1, req_count + 1):
            q_name = f'question_{i}'
            a_name = f'answer_{i}'
            if q_name in self.fields and a_name in self.fields:
                field_pairs.append({
                    'index': i,
                    'section': ((i - 1) // 5) + 1,
                    'question': self[q_name],
                    'answer': self[a_name],
                })
        return field_pairs

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if CustomUser.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError('This username is already taken in the system. Please choose a different username.')
        return username

    def clean_email(self):
        email = self.cleaned_data.get('email')
        if email:
            email = email.strip().lower()
            claimed_policyholder_q = (
                Q(policies__policy_status__in=['CLAIM_IN_PROGRESS', 'SETTLED'])
                | Q(policies__unlock_grants__is_active=True)
                | Q(policies__claims__isnull=False)
            )
            if CustomUser.objects.filter(email__iexact=email).exclude(claimed_policyholder_q).exists():
                raise forms.ValidationError('This email address is already registered to an active account. Please sign in or use a different email.')
            return email
        raise forms.ValidationError('A valid email address is required for vault billing and Paystack receipts.')

    def clean_ghana_card_number(self):
        card = (self.cleaned_data.get('ghana_card_number') or '').strip().upper()
        digits = re.sub(r'\\D', '', card)
        if len(digits) != 10:
            raise forms.ValidationError('Please enter a valid 10-digit Ghana Card ID (GHA-XXXXXXXXX-X).')

        normalized = f'GHA-{digits[:9]}-{digits[9]}'
        compact = f'GHA{digits}'
        if CustomUser.objects.filter(
            Q(ghana_card_number__iexact=normalized)
            | Q(ghana_card_number__iexact=card)
            | Q(ghana_card_number__iexact=compact)
        ).exists():
            raise forms.ValidationError('This Ghana Card ID is already registered in the system. Please sign in to your existing account or verify your ID.')
        return normalized

    def clean_phone_number(self):
        phone = self.cleaned_data.get('phone_number', '').strip()
        cleaned_digits = re.sub(r'\\D', '', phone)

        if not cleaned_digits:
            raise forms.ValidationError('A valid mobile phone number is required.')

        if len(cleaned_digits) < 9 or len(cleaned_digits) > 13:
            raise forms.ValidationError('Please enter a valid mobile number (e.g. 0244123456 or +233244123456).')

        clean_suffix = cleaned_digits[-9:]
        claimed_policyholder_q = (
            Q(policies__policy_status__in=['CLAIM_IN_PROGRESS', 'SETTLED'])
            | Q(policies__unlock_grants__is_active=True)
            | Q(policies__claims__isnull=False)
        )
        if CustomUser.objects.filter(phone_number__endswith=clean_suffix).exclude(claimed_policyholder_q).exists():
            raise forms.ValidationError('This phone number is already registered to an active vault. Please provide a different number.')

        return phone

    def clean(self):
        cleaned_data = super().clean()
        method = cleaned_data.get('verification_method')

        if method == 'QUESTIONS':
            selected_ids = []
            req_count = getattr(self, 'required_questions_count', 20)
            for i in range(1, req_count + 1):
                q = cleaned_data.get(f'question_{i}')
                a = (cleaned_data.get(f'answer_{i}') or '').strip()

                if not q or not a:
                    self.add_error(f'answer_{i}', f'Please select Security Key {i} and provide an answer.')
                if q:
                    selected_ids.append(q.id)

            if len(selected_ids) == req_count:
                if len(set(selected_ids)) < len(selected_ids):
                    raise forms.ValidationError(
                        f'Please choose {req_count} distinct questions. You cannot select the same question twice.'
                    )

        return cleaned_data

    def save(self, commit=True):
        user = super().save(commit=False)
        method = self.cleaned_data.get('verification_method')

        if method == 'QUESTIONS':
            user.is_active = True
        else:
            user.is_active = False

        def save_security_answers():
            if method == 'QUESTIONS':
                req_count = getattr(self, 'required_questions_count', 20)
                for i in range(1, req_count + 1):
                    q = self.cleaned_data.get(f'question_{i}')
                    a = self.cleaned_data.get(f'answer_{i}')
                    if q and a:
                        ans_record, _ = UserSecurityAnswer.objects.get_or_create(
                            user=user,
                            question=q
                        )
                        ans_record.set_answer(a)
                        ans_record.save()

        self.save_m2m = save_security_answers

        if commit:
            user.save()
            save_security_answers()

        return user


"""

    pattern = re.compile(
        r"class SignUpForm\(UserCreationForm\):.*?(?=class SecurityQuestionsSetupForm\(forms\.Form\):)",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise RuntimeError("Could not locate SignUpForm block in vault/forms.py")

    updated = pattern.sub(lambda _: new_signup_form, content, count=1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(updated)
    print("✅ Patched vault/forms.py: fixed 20-key tiered mapping, Ghana Card/username checks & 10-char password.")


def patch_views():
    path = os.path.join("vault", "views.py")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    new_signup_view = """def signup_view(request):
    \"\"\"
    Citizen registration endpoint:
    Atomically creates the citizen account, saves the 20 security recovery keys,
    and redirects cleanly to sign in. Surfaces clear field errors and preserves
    security answers if any duplicate or validation error occurs.
    \"\"\"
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

    signup_errors = []
    preserved_sec_keys = {}

    if request.method == 'POST':
        for t in range(1, 5):
            for s in range(1, 6):
                q_val = (request.POST.get(f'question_TIER_{t}_{s}') or '').strip()
                a_val = (request.POST.get(f'answer_TIER_{t}_{s}') or '').strip()
                if q_val or a_val:
                    preserved_sec_keys[f'TIER_{t}_{s}'] = {'q': q_val, 'a': a_val}

        form = SignUpForm(request.POST)
        if form.is_valid():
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
                    f"Hello {user.first_name or user.username},\\n\\n"
                    f"Thank you for registering your digital estate ibox on InheritanceBox.\\n\\n"
                    f"Please click the secure statutory link below to activate your account and configure your identity recovery keys:\\n"
                    f"{activation_url}\\n\\n"
                    f"This link is valid for 24 hours. If you did not initiate this registration, please disregard this email.\\n\\n"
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


"""

    pattern = re.compile(
        r"def signup_view\(request\):.*?(?=def activate_account_view\(request, uidb64, token\):)",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise RuntimeError("Could not locate signup_view in vault/views.py")

    updated = pattern.sub(lambda _: new_signup_view, content, count=1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(updated)
    print("✅ Patched vault/views.py: surfaced clear signup_errors & preserved 20 security keys.")


def patch_signup_html():
    path = os.path.join("templates", "registration", "signup.html")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    # 1. Replace top non_field_errors block with persistent full error summary card
    new_err_block = """    {% if signup_errors or form.errors %}
      <div id="signup-error-summary" style="background: #FEF2F2; border: 2px solid #DC2626; border-left: 6px solid #DC2626; color: #991B1B; padding: 1rem 1.15rem; border-radius: 14px; font-size: 0.84rem; margin-bottom: 1.35rem; box-shadow: 0 8px 22px rgba(220, 38, 38, 0.14);">
        <div style="font-weight: 900; font-size: 0.92rem; color: #7F1D1D; margin-bottom: 0.45rem; display: flex; align-items: center; gap: 6px;">
          <span>⚠️</span>
          <span>Registration Could Not Be Completed — Please Fix Below:</span>
        </div>
        <ul style="margin: 0; padding-left: 1.2rem; display: flex; flex-direction: column; gap: 5px; font-weight: 700; line-height: 1.45;">
          {% if signup_errors %}
            {% for err in signup_errors %}
              <li>{{ err }}</li>
            {% endfor %}
          {% else %}
            {% for field, errs in form.errors.items %}
              {% for err in errs %}
                <li>{{ err }}</li>
              {% endfor %}
            {% endfor %}
          {% endif %}
        </ul>
      </div>
    {% endif %}"""

    if 'id="signup-error-summary"' not in content:
        err_pattern = re.compile(
            r"\{%\s*if\s+form\.non_field_errors\s*%\}.*?\{%\s*endif\s*%\}",
            re.DOTALL,
        )
        content, count = err_pattern.subn(lambda _: new_err_block, content, count=1)
        if count == 0:
            raise RuntimeError("Could not locate form.non_field_errors block in templates/registration/signup.html")

    # 2. Preserve verification_method radio selection on retry
    content = re.sub(
        r'<label class="verification-card-label selected" id="label-method-questions">\s*<input type="radio" name="verification_method" value="QUESTIONS" checked>',
        '<label class="verification-card-label {% if form.verification_method.value != \'EMAIL\' %}selected{% endif %}" id="label-method-questions">\n            <input type="radio" name="verification_method" value="QUESTIONS" {% if form.verification_method.value != \'EMAIL\' %}checked{% endif %}>',
        content,
        count=1,
    )
    content = re.sub(
        r'<label class="verification-card-label" id="label-method-email">\s*<input type="radio" name="verification_method" value="EMAIL">',
        '<label class="verification-card-label {% if form.verification_method.value == \'EMAIL\' %}selected{% endif %}" id="label-method-email">\n            <input type="radio" name="verification_method" value="EMAIL" {% if form.verification_method.value == \'EMAIL\' %}checked{% endif %}>',
        content,
        count=1,
    )

    # 3. Align password minimum length to 10 characters (matches base.py)
    content = re.sub(r"Min\.\s*8\s*characters", "Min. 10 characters", content)
    content = re.sub(r"p1\.value\.length\s*<\s*8", "p1.value.length < 10", content)
    content = re.sub(r"at least 8 characters", "at least 10 characters", content)

    # 4. Highlight invalid fields, scroll to error summary & restore 20 security keys
    if 'id="preserved-sec-keys-data"' not in content and "preserved-sec-keys-data" not in content:
        tail_injection = """
    // Highlight every field with a backend validation error & scroll straight to summary
    const errorSummary = document.getElementById('signup-error-summary');
    if (errorSummary) {
      document.querySelectorAll('.form-field-errors').forEach(errBox => {
        if (errBox.textContent.trim().length > 0) {
          const group = errBox.closest('.form-group');
          const input = group ? group.querySelector('.auth-input') : null;
          if (input) input.classList.add('field-invalid');
        }
      });
      errorSummary.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    // Restore previously picked 20 security keys & answers after any validation bounce
    const preservedEl = document.getElementById('preserved-sec-keys-data');
    if (preservedEl) {
      try {
        const preserved = JSON.parse(preservedEl.textContent || '{}');
        Object.keys(preserved).forEach(key => {
          const match = key.match(/^(TIER_\\d)_(\\d)$/);
          if (!match) return;
          const tierCode = match[1];
          const slotNum = match[2];
          const entry = preserved[key];
          if (entry.q && TIERED_QUESTIONS[tierCode]) {
            const qObj = TIERED_QUESTIONS[tierCode].questions.find(q => String(q.id) === String(entry.q));
            if (qObj) {
              const hiddenInput = document.getElementById(`input-q-${tierCode}-${slotNum}`);
              const tBtn = document.getElementById(`btn-trigger-${tierCode}-${slotNum}`);
              const sLabel = document.getElementById(`slot-status-${tierCode}-${slotNum}`);
              if (hiddenInput) hiddenInput.value = qObj.id;
              if (tBtn) {
                tBtn.classList.add('has-question');
                tBtn.innerHTML = `<span class="trigger-prompt-text" style="color: #38BDF8;">✓ ${qObj.text}</span><span style="font-size: 0.8rem; color: #06B6D4;">✎ Change</span>`;
              }
              if (sLabel) {
                sLabel.textContent = "Question Selected";
                sLabel.style.color = "#34D399";
              }
            }
          }
          if (entry.a) {
            const aInput = document.getElementById(`input-ans-${tierCode}-${slotNum}`);
            if (aInput) aInput.value = entry.a;
          }
        });
        updateModalProgress();
      } catch (err) {}
    }

    updateProtocolUI();
  });
</script>
{{ preserved_sec_keys|json_script:"preserved-sec-keys-data" }}
{% endblock %}
"""
        tail_pattern = re.compile(r"\}\);\s*</script>\s*\{%\s*endblock\s*%\}\s*$", re.DOTALL)
        content, count = tail_pattern.subn(lambda _: tail_injection, content, count=1)
        if count == 0:
            raise RuntimeError("Could not locate closing script/endblock in templates/registration/signup.html")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ Patched templates/registration/signup.html: persistent error summary, field highlights & key restoration active.")

def verify_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🔍 Running Django system check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing signup fix...")
    subprocess.run(["git", "add", "."], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Fix silent signup bounce-back, map 20 tiered keys, and surface duplicate field errors"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Coolify is deploying your signup fix now.")


if __name__ == "__main__":
    patch_forms()
    patch_views()
    patch_signup_html()
    verify_and_push()