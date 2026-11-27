import os
import re
import subprocess
import sys


def patch_home_html():
    path = os.path.join("templates", "home.html")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    # 1. Replace Identity Discrepancy Modal HTML
    new_modal = """<!-- Step 3: Identity Discrepancy Modal -->
<div id="mismatch-warning-backdrop" class="handover-backdrop" style="display: none; position: fixed; inset: 0; background: rgba(2, 12, 27, 0.88); backdrop-filter: blur(8px); z-index: 99999; align-items: center; justify-content: center; padding: 1rem;">
  <div class="handover-modal" style="max-width: 500px; text-align: center; border-color: #EF4444; background: #0B192C; border: 2px solid #EF4444; border-radius: 20px; padding: 2rem; color: #ffffff; box-shadow: 0 25px 60px rgba(0,0,0,0.8);">
    <div style="font-size: 2.8rem; margin-bottom: 0.3rem;">⚠️</div>
    <div style="display: flex; justify-content: center; margin-bottom: 6px;">
      <span class="handover-badge" style="background: rgba(239, 68, 68, 0.2); border: 1px solid #EF4444; color: #FCA5A5; font-size: 0.75rem; font-weight: 800; padding: 4px 10px; border-radius: 6px;">
        SECURITY WARNING • DISCREPANCY RECORDED
      </span>
    </div>
    <h3 style="margin: 0.4rem 0 0.35rem; font-size: 1.3rem; font-weight: 900; color: #ffffff;">
      Identity Verification Failed
    </h3>
    <p style="margin: 0 0 1.25rem; font-size: 0.82rem; color: #FCA5A5; line-height: 1.5;">
      The credentials submitted do not match the registered next-of-kin records deposited by the policyholder.
    </p>

    <div style="background: rgba(15, 23, 42, 0.95); border: 1.5px solid rgba(239, 68, 68, 0.5); border-radius: 12px; padding: 1rem; margin-bottom: 1.15rem; text-align: left; font-size: 0.76rem; color: #CBD5E1; line-height: 1.5;">
      <div style="color: #F87171; font-weight: 800; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px;">
        🔒 Security Audit Notice:
      </div>
      <div>• Your full identity submission, session details, and 3-angle facial verifications have been permanently recorded into the audit ibox.</div>
      <div style="margin-top: 6px;">• If you hold legitimate Letters of Administration from the High Court, please <a href="{% url 'vault:contact' %}" style="color: #38BDF8; font-weight: 800; text-decoration: underline;">contact InheritanceBox Support</a> or visit our Claims Desk directly with your certified court documents for manual verification.</div>
    </div>

    <div style="margin-bottom: 1.1rem;">
      <button type="button" onclick="playVerificationFailedVoice()" style="background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.45); color: #FCA5A5; font-size: 0.8rem; font-weight: 800; padding: 6px 14px; border-radius: 8px; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; font-family: inherit;">
        🔊 Replay Voice Notice
      </button>
    </div>

    <div style="display: flex; justify-content: center;">
      <button type="button" id="btn-abort-mismatch" class="btn-cancel-modal" style="width: 100%; max-width: 280px; background: rgba(255, 255, 255, 0.08); border: 1px solid rgba(255, 255, 255, 0.2); color: #CBD5E1; padding: 0.85rem; border-radius: 12px; font-weight: 800; font-size: 0.88rem; cursor: pointer; transition: all 0.2s ease;">
        ✕ Acknowledge & Exit
      </button>
    </div>
  </div>
</div>

"""

    modal_pattern = re.compile(
        r"<!-- Step 3: Identity Discrepancy Modal -->.*?(?=<!-- Step 4: Credential Handover Overlay Modal -->)",
        re.DOTALL,
    )
    content, modal_count = modal_pattern.subn(lambda _: new_modal, content, count=1)
    if modal_count == 0:
        raise RuntimeError("Could not locate Identity Discrepancy Modal in templates/home.html")

    # 2. Replace Failure Response Handler & Exit Handler JS
    new_js_block = """intakeModal.style.display = 'none';
          stopCamera();

          if (data.status === 'success' && data.is_matched) {
            currentAuditId = data.audit_id;
            launchPaystackPayment(pendingClaimantData, data.audit_id);
          } else {
            currentAuditId = data.audit_id;
            pendingClaimantData = null;
            if (mismatchModal) mismatchModal.style.display = 'flex';
            setTimeout(() => {
              if (typeof window.playVerificationFailedVoice === 'function') {
                window.playVerificationFailedVoice();
              }
            }, 250);
          }
        })
        .catch(err => {
          intakeSubmitBtn.disabled = false;
          intakeSubmitBtn.innerHTML = `Proceed to Payment (GHS ${DYNAMIC_UNLOCK_FEE_GHS}) ➔`;
          alert('Network or server error during identity verification. Please try again.');
        });
      });
    }

    window.playVerificationFailedVoice = function () {
      speakFemaleVoice(
        'Identity verification failed. The credentials submitted do not match the registered next-of-kin records deposited by the policyholder. Your submission and facial verification captures have been permanently recorded for security audit. If you hold legitimate Letters of Administration from the High Court, please contact InheritanceBox Support or visit our Claims Desk directly with your certified court documents.'
      );
    };

    // Exit handler for mismatch modal (no bypass option)
    if (abortMismatchBtn) {
      abortMismatchBtn.addEventListener('click', function () {
        if ('speechSynthesis' in window) window.speechSynthesis.cancel();
        if (mismatchModal) mismatchModal.style.display = 'none';
        pendingClaimantData = null;
        currentAuditId = null;
        window.location.href = '/';
      });
    }"""

    js_pattern = re.compile(
        r"intakeModal\.style\.display\s*=\s*'none';\s*stopCamera\(\);.*?if\s*\(abortMismatchBtn\)\s*\{.*?window\.location\.href\s*=\s*'/';\s*\}\);\s*\}",
        re.DOTALL,
    )
    content, js_count = js_pattern.subn(lambda _: new_js_block, content, count=1)
    if js_count == 0:
        raise RuntimeError("Could not locate mismatch response JS block in templates/home.html")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ Patched templates/home.html: updated High Court notice & wired verification-failed voice announcement.")


def verify_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🔍 Running Django system check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing update...")
    subprocess.run(["git", "add", "templates/home.html"], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Update mismatch modal notice to direct to Support/Claims Desk and add failure voice notice"],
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
    patch_home_html()
    verify_and_push()