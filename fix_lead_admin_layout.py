import os
import re
import subprocess
import sys


def patch_base_html():
    path = os.path.join("templates", "base.html")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    # 1. Widen .nav-container & lock .brand-group from shrinking
    block_a_new = """    .nav-container {
      max-width: 1280px;
      width: 100%;
      margin: 0 auto;
      padding: 0.8rem 1.25rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.85rem;
    }

    .brand-group {
      display: flex;
      align-items: center;
      gap: 10px;
      text-decoration: none;
      flex-shrink: 0;
    }"""
    content, c1 = re.subn(
        r"    \.nav-container\s*\{[^}]*\}\s*\.brand-group\s*\{[^}]*\}",
        lambda _: block_a_new,
        content,
        count=1,
    )
    if c1 == 0:
        raise RuntimeError("Could not locate .nav-container / .brand-group in templates/base.html")

    # 2. Tighten .nav-menu-links & .nav-link-item spacing
    block_b_new = """    .nav-menu-links {
      display: flex;
      align-items: center;
      gap: 0.35rem;
      list-style: none;
      margin: 0;
      padding: 0;
    }

    .nav-link-item {
      color: var(--accent-light-cyan);
      text-decoration: none;
      font-size: 0.82rem;
      font-weight: 600;
      padding: 6px 10px;
      border-radius: 10px;
      border: 1px solid transparent;
      transition: all 0.25s cubic-bezier(0.16, 1, 0.3, 1);
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      white-space: nowrap;
    }"""
    content, c2 = re.subn(
        r"    \.nav-menu-links\s*\{[^}]*\}\s*\.nav-link-item\s*\{[^}]*\}",
        lambda _: block_b_new,
        content,
        count=1,
    )
    if c2 == 0:
        raise RuntimeError("Could not locate .nav-menu-links / .nav-link-item in templates/base.html")

    # 3. Tighten .nav-auth-cluster, buttons & user chip
    block_c_new = """    .nav-auth-cluster {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }

    .btn-nav-portal {
      background: rgba(255, 255, 255, 0.08);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.2);
      padding: 0.48rem 0.85rem;
      border-radius: 9px;
      font-size: 0.8rem;
      font-weight: 700;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: all 0.2s ease;
      font-family: inherit;
      cursor: pointer;
    }

    .btn-nav-portal:hover {
      background: rgba(6, 182, 212, 0.15);
      border-color: var(--accent-cyan);
      color: var(--accent-cyan);
    }

    .btn-nav-cta {
      background: var(--gradient-btn);
      color: #ffffff;
      padding: 0.48rem 1rem;
      border-radius: 9px;
      font-size: 0.8rem;
      font-weight: 800;
      text-decoration: none;
      box-shadow: 0 4px 14px rgba(6, 182, 212, 0.3);
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: transform 0.15s ease, box-shadow 0.15s ease;
    }

    .btn-nav-cta:hover {
      transform: translateY(-1px);
      box-shadow: 0 6px 18px rgba(6, 182, 212, 0.45);
    }

    .user-chip {
      background: rgba(6, 182, 212, 0.12);
      border: 1px solid rgba(6, 182, 212, 0.35);
      color: var(--accent-cyan);
      padding: 5px 10px;
      border-radius: 8px;
      font-size: 0.78rem;
      font-weight: 700;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }"""
    content, c3 = re.subn(
        r"    \.nav-auth-cluster\s*\{[^}]*\}\s*\.btn-nav-portal\s*\{[^}]*\}\s*\.btn-nav-portal:hover\s*\{[^}]*\}\s*\.btn-nav-cta\s*\{[^}]*\}\s*\.btn-nav-cta:hover\s*\{[^}]*\}\s*\.user-chip\s*\{[^}]*\}",
        lambda _: block_c_new,
        content,
        count=1,
    )
    if c3 == 0:
        raise RuntimeError("Could not locate .nav-auth-cluster block in templates/base.html")

    # 4. Collapse to hamburger menu cleanly below 1120px
    if "@media (max-width: 1120px)" not in content:
        collapse_rule = """    @media (max-width: 1120px) {
      .nav-menu-links,
      .nav-auth-cluster {
        display: none;
      }
      .btn-hamburger {
        display: flex;
      }
    }

    @media (max-width: 768px) {"""
        content, c4 = re.subn(
            r"    @media\s*\(max-width:\s*768px\)\s*\{",
            lambda _: collapse_rule,
            content,
            count=1,
        )
        if c4 == 0:
            raise RuntimeError("Could not locate @media (max-width: 768px) in templates/base.html")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ Patched templates/base.html: fixed navbar overflow, spacing & 1120px drawer breakpoint.")


def patch_lead_dashboard():
    path = os.path.join("templates", "admin", "lead_dashboard.html")
    with open(path, "r", encoding="utf-8-sig") as f:
        content = f.read()

    # 1. Expand .main-content & make tile grid a balanced 4x2
    block_a_new = """  .main-content {
    max-width: 1240px;
  }

  .admin-layout {
    display: flex;
    flex-direction: column;
    gap: 1.5rem;
    margin-bottom: 4rem;
  }

  /* Header & Action Cluster */
  .admin-header-strip {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 1rem;
    padding-bottom: 1rem;
    border-bottom: 2px solid #E2E8F0;
  }

  /* Symmetrical 4x2 Desktop Tile Grid */
  .admin-button-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.85rem;
  }"""
    content, c1 = re.subn(
        r"  (?:\.main-content\s*\{[^}]*\}\s*)?\.admin-layout\s*\{[^}]*\}\s*/\* Header & Action Cluster \*/\s*\.admin-header-strip\s*\{[^}]*\}\s*/\*[^*]*\*/\s*\.admin-button-grid\s*\{[^}]*\}",
        lambda _: block_a_new,
        content,
        count=1,
    )
    if c1 == 0:
        raise RuntimeError("Could not locate .admin-layout / .admin-button-grid in templates/admin/lead_dashboard.html")

    # 2. Tighten data table typography & cell padding so 9 columns fit cleanly
    block_b_new = """  .table-responsive {
    overflow-x: auto;
  }

  .data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.8rem;
    text-align: left;
  }

  .data-table th {
    background: #F8FAFC;
    color: #475569;
    font-weight: 700;
    padding: 0.65rem 0.7rem;
    border-bottom: 1px solid #E2E8F0;
    white-space: nowrap;
  }

  .data-table td {
    padding: 0.72rem 0.7rem;
    border-bottom: 1px solid #F1F5F9;
    color: #1E293B;
    vertical-align: middle;
  }"""
    content, c2 = re.subn(
        r"  \.table-responsive\s*\{[^}]*\}\s*\.data-table\s*\{[^}]*\}\s*\.data-table th\s*\{[^}]*\}\s*\.data-table td\s*\{[^}]*\}",
        lambda _: block_b_new,
        content,
        count=1,
    )
    if c2 == 0:
        raise RuntimeError("Could not locate .data-table CSS in templates/admin/lead_dashboard.html")

    # 3. Drop to 2-column tile grid on tablets (<= 992px)
    block_c_new = """  /* Tablet & Mobile Adjustments */
  @media (max-width: 992px) {
    .admin-button-grid {
      grid-template-columns: repeat(2, 1fr);
    }
  }"""
    content, c3 = re.subn(
        r" */\* (?:Mobile|Tablet & Mobile) Adjustments \*/\s*@media\s*\(max-width:\s*(?:768|992)px\)\s*\{\s*\.admin-button-grid\s*\{\s*grid-template-columns:\s*repeat\(2,\s*1fr\);\s*\}\s*\}",
        lambda _: block_c_new,
        content,
        count=1,
    )
    if c3 == 0:
        raise RuntimeError("Could not locate mobile grid media query in templates/admin/lead_dashboard.html")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ Patched templates/admin/lead_dashboard.html: aligned 1240px width, 4x2 tile grid & compact table padding.")


def verify_and_push():
    py_exe = r".\venv\Scripts\python.exe" if os.path.exists(r".\venv\Scripts\python.exe") else sys.executable
    print(f"🔍 Running Django system check with {py_exe}...")
    subprocess.run([py_exe, "manage.py", "check"], check=True)

    print("🚀 Committing and pushing Lead Admin layout fix...")
    subprocess.run(["git", "add", "templates/base.html", "templates/admin/lead_dashboard.html"], check=True)
    commit = subprocess.run(
        ["git", "commit", "-m", "Fix Lead Admin navbar overflow, balance 4x2 tile grid, and tighten telemetry table"],
        capture_output=True,
        text=True,
    )
    if commit.returncode == 0:
        print(commit.stdout.strip())
    else:
        print("ℹ️ Commit status:", commit.stdout.strip() or commit.stderr.strip())
    subprocess.run(["git", "push"], check=True)
    print("🎉 Done! Refresh localhost and Coolify is deploying your update now.")


if __name__ == "__main__":
    patch_base_html()
    patch_lead_dashboard()
    verify_and_push()