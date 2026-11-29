# Okta Identity Audit with Python

> **Loom walkthrough (6 min):** _link coming soon_

**Lab 10 of the Lakeview Health identity series.**

**The problem:** accounts nobody is watching are where attackers get in, and they're what auditors ask about first. Lakeview Health's Okta org had no regular check for accounts that were never activated, users who stopped signing in, or service accounts nobody owns. Clicking through the admin console to find them doesn't scale and leaves no evidence.

**What I built:** a read only Python script that pulls every user from the Okta Management API, flags risky accounts with six rules, and writes a CSV and a Markdown report. It runs as its own service account with a **Read-only Administrator** token, ships with sample data and 9 automated tests, and runs those tests in GitHub Actions on every push.

**Outcome:** the live run found 5 accounts with findings in my lab org. I fixed one (a service account with no owner), reran the audit, and the finding was gone: before and after evidence an auditor would accept. The token was revoked when the job was done.

| | |
| --- | --- |
| **Tools** | Python, Okta Management API, `requests`, `pytest`, GitHub Actions, VS Code |
| **Skills** | Identity auditing, API automation, least privilege service accounts, non human identity governance, testing, remediation with evidence |
| **Time** | About 45 minutes |

---

## Architecture

```mermaid
flowchart LR
    subgraph Mac["My Mac (VS Code)"]
        ENV["OKTA_ORG_URL<br/>OKTA_API_TOKEN<br/>(environment only, never in Git)"]
        PY["okta_audit.py<br/>GET requests only"]
    end
    subgraph Okta["Okta org"]
        SVC["svc-audit<br/>Read-only Administrator<br/>owns the API token"]
        API["Management API<br/>/api/v1/users"]
    end
    ENV --> PY
    PY -- "SSWS token" --> API
    SVC -. "token inherits<br/>read only rights" .-> API
    API --> PY
    PY --> REP["reports/<br/>CSV + Markdown<br/>(git ignored)"]
    GHA["GitHub Actions"] -- "9 tests on<br/>every push" --> PY
```

**What it flags**

| Finding | Rule | Why it matters |
| --- | --- | --- |
| `NEVER_LOGGED_IN` | Active, created over 30 days ago, never signed in | Unclaimed accounts are easy to take over |
| `INACTIVE` | Active, no sign in for 90 days | Usually a leaver that offboarding missed |
| `STALE_PENDING` | Staged or provisioned (never activated) for over 30 days | Onboarding that never finished |
| `SUSPENDED` | Suspended or locked out | Needs a decision: restore or deprovision |
| `SERVICE_NO_OWNER` | `svc-` login or user type Service, no manager or owner | Nobody rotates or retires it |
| `ADMIN` | Holds an Okta admin role | Privileged access must be reviewed |

---

## Prerequisites

| Need | Details |
| --- | --- |
| Okta org | The Integrator Free Plan org from [Lab 6](https://github.com/jasonroland-tech/okta-terraform-iac), not an employer's |
| Admin access | Super Administrator, to create the service account and assign its role |
| Software | Python 3.9 or newer, Git, VS Code (the Python extension by Microsoft is optional but helpful) |
| Python packages | `requests` and `pytest`, installed into a virtual environment from `requirements.txt` |

## Naming conventions

| Item | Pattern | Example |
| --- | --- | --- |
| Service accounts | `svc-<purpose>@<domain>` | `svc-audit@lakeviewhealth.example` |
| API tokens | `<lab or job>-<purpose>` | `lab10-audit` |
| Reports | `okta_audit_<YYYYMMDD>.csv` and `.md` | `okta_audit_20261129.csv` |
| Test domain | `.example`, which can never receive mail | `lakeviewhealth.example` |

---

## How it works

### 1. Prove the logic on sample data first
A virtual environment keeps this repo's packages separate from the rest of the Mac. The 7 original tests passed, then a `--mock` run against 8 fake users flagged 6 of them, one for every rule.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python okta_audit.py --mock
```

<img src="screenshots/01a-tests-pass-and-mock-run.png" width="850" alt="Tests passing and the mock run scanning 8 users with 6 findings">

<img src="screenshots/01-mock-run-report.png" width="850" alt="Mock report with one example of each finding">

### 2. Every rule is a plain `if`
`classify()` takes one user and returns a list of findings. It never calls Okta, which is why the tests can check it with fake users in milliseconds.

```python
if status == "ACTIVE":
    if last_login is None:
        if created and now - created > timedelta(days=pending_days):
            findings.append("NEVER_LOGGED_IN")
    elif now - last_login > timedelta(days=inactive_days):
        findings.append("INACTIVE")
elif status in ("STAGED", "PROVISIONED"):
    if created and now - created > timedelta(days=pending_days):
        findings.append("STALE_PENDING")
elif status in ("SUSPENDED", "LOCKED_OUT"):
    findings.append("SUSPENDED")

if is_service_account(user) and not (profile.get("manager") or profile.get("owner")):
    findings.append("SERVICE_NO_OWNER")
```

### 3. Plant a known finding
I created `svc-reporting` without sending an activation email, so it was never activated and has no owner. If the audit can't find a problem I planted on purpose, it can't be trusted to find real ones.

<img src="screenshots/02-svc-reporting-staged.png" width="850" alt="svc-reporting showing Pending user action in the People list">

### 4. A read only identity for the script
The script runs as its own account, `svc-audit`, with the **Read-only Administrator** role. A token has the same rights as the person who creates it, so I created the token **while signed in as svc-audit**. The Tokens page confirms the token's role is Read Only Admin, so a leaked token can look but never change anything.

<img src="screenshots/03-svc-audit-read-only-admin.png" width="850" alt="svc-audit assigned the Read-only Administrator role">

<img src="screenshots/04-lab10-token-read-only.png" width="850" alt="lab10-audit token owned by Service Audit with the Read Only Admin role">

### 5. Run it against the live org
The org URL and token live in environment variables for that terminal only, never in a file or in Git.

```bash
export OKTA_ORG_URL="https://<your-org>.okta.com"
read -rs "OKTA_API_TOKEN?Paste the token: " && export OKTA_API_TOKEN
python okta_audit.py --check-admins --pending-days 0
```

`--pending-days 0` drops the 30 day grace period because the org is new. It found 5 of 8 users with findings: three users Terraform created in Lab 6 but nobody activated, plus both service accounts. The read only token wasn't allowed to read admin role assignments, so the script **warned and skipped** that one check instead of crashing.

<img src="screenshots/05-live-run-terminal.png" width="850" alt="Live run: admin check skipped with a warning, 8 users scanned, 5 with findings">

<img src="screenshots/05a-live-report-before.png" width="850" alt="Live report before the fix: svc-audit flagged SERVICE_NO_OWNER">

### 6. Fix one finding and prove it
I set svc-audit's **Manager** attribute, which gives it an accountable owner, then reran the same command. svc-audit dropped out of the report, and nothing else changed. svc-reporting, which I didn't fix, is still flagged.

<img src="screenshots/06-live-report-after-fix.png" width="850" alt="Live report after the fix: svc-audit gone, 4 users with findings">

### 7. Revoke the token
The token was only needed for this run, so I revoked it and cleared it from the terminal with `unset OKTA_API_TOKEN`. A token left active is the same standing access this audit hunts for.

<img src="screenshots/07a-revoke-token.png" width="850" alt="Revoke token button on lab10-audit">

<img src="screenshots/07-token-revoked.png" width="850" alt="Tokens page showing no tokens after revoking">

---

## Results

| Test | Expected | Result |
| --- | --- | --- |
| Unit tests | All pass on sample data | ✅ 9 passed |
| Mock run | One example of every finding | ✅ 6 of 8 flagged |
| Least privilege | Token owned by a Read-only Administrator | ✅ |
| Read only | Script sends GET requests only | ✅ |
| Live run | Planted and real findings detected | ✅ 5 of 8 flagged |
| Missing permission | Admin check skipped with a warning, audit still finishes | ✅ |
| Remediation | Fixing svc-audit removes only its finding | ✅ 5 → 4 |
| Cleanup | Token revoked, no live data in Git | ✅ |

| Account | Before | After |
| --- | --- | --- |
| svc-audit | SERVICE_NO_OWNER | **Clean** (owner set) |
| svc-reporting | STALE_PENDING, SERVICE_NO_OWNER | Unchanged (not fixed) |
| ben.cruz, cara.diaz, erin.fox | STALE_PENDING | Unchanged |

## Verification checklist

- [x] 9 tests pass locally and in GitHub Actions
- [x] Mock run produces a CSV and a Markdown report
- [x] svc-audit is a Read-only Administrator and owns the token
- [x] Token loaded from the environment, never written to a file or Git
- [x] Live run finds the planted svc-reporting account
- [x] Admin role check degrades gracefully on 403
- [x] Fixing one finding removes exactly that finding on rerun
- [x] Token revoked and unset after the run
- [x] Live reports are git ignored

---

## Troubleshooting and lessons learned

| Error | Cause | Fix |
| --- | --- | --- |
| **400 Bad Request** on `/api/v1/users` | The token was pasted into the command's prompt text, so the variable was empty | Run the `read` command, wait for the prompt, then paste. Check with `echo ${#OKTA_API_TOKEN}` (prints the length only) |
| **401 Unauthorized** | I used the org's display name in the URL, which pointed at a different org | Use the address bar URL without `-admin`. The token page's "last used" time not changing was the clue the token never reached my org |
| **403 Forbidden** on `/api/v1/users/{id}/roles` | Read-only Administrator can list users but not read admin role assignments | Script now warns and skips that check. To include it, use an OAuth service app with `okta.roles.read` |

- **"Pending user action" in the console is `PROVISIONED` in the API.** The console label hides the real status, which is one reason audits read from the API instead of screens.
- **Least privilege has trade offs.** The read only role couldn't see admin assignments. The right answer is to handle that honestly and request the one extra permission through a proper app, not to run the audit as a Super Admin.
- **Plant a finding before trusting a check.** A clean report means nothing unless you've proved the tool can find a problem.
- **Clean results are evidence too.** Ava, the IT Help Desk account and my own account came back clean, which shows the rules aren't flagging everyone.
- **The users API skips deactivated users by default.** The org has 9 users but the run scanned 8: Dan, deactivated in Lab 6, wasn't returned. That's fine for this audit, but a deprovisioning review would need to ask for them on purpose with a status filter.

---

## Cleanup

1. Revoke the API token (done in step 7) and run `unset OKTA_API_TOKEN`.
2. Delete `svc-reporting` (Deactivate, then Delete) unless you want it for a future demo.
3. Remove the Read-only Administrator role from `svc-audit`, then deactivate it.
4. Delete the local `reports/` files; they contain real logins from your org.

## What I'd do in production

- **OAuth instead of an SSWS token:** an API Services app with only `okta.users.read` and `okta.roles.read`, authenticated with a private key, so there's no long lived token to leak.
- **Run it on a schedule** (GitHub Actions cron or Okta Workflows) and open a ticket per finding, assigned to the account's owner.
- **Feed the results into quarterly access reviews,** with the ADMIN and INACTIVE findings at the top.
- **Track trends,** not just one run: the number of stale and ownerless accounts should go down over time.

Rebuild it yourself: [LAB-GUIDE.md](LAB-GUIDE.md).

## Repo contents

| Path | What's there |
| --- | --- |
| [`okta_audit.py`](okta_audit.py) | The audit script |
| [`tests/`](tests) | 9 pytest tests |
| [`sample_data/`](sample_data) | Fake users and admin roles for `--mock` |
| [`.github/workflows/`](.github/workflows) | Runs the tests on every push |
| [`screenshots/`](screenshots) | Redacted evidence for every step |

---

## Lakeview Health identity lab series

| # | Lab | Focus |
| --- | --- | --- |
| 1 | [active-directory-lab](https://github.com/jasonroland-tech/active-directory-lab) | Active Directory domain in Azure |
| 2 | [hybrid-identity-lab](https://github.com/jasonroland-tech/hybrid-identity-lab) | AD to Entra ID with Cloud Sync |
| 3 | [identity-lifecycle-jml-lab](https://github.com/jasonroland-tech/identity-lifecycle-jml-lab) | Joiner, mover, leaver automation |
| 4 | [entra-conditional-access-lab](https://github.com/jasonroland-tech/entra-conditional-access-lab) | Conditional Access and break glass |
| 5 | [entra-saml-sso-lab](https://github.com/jasonroland-tech/entra-saml-sso-lab) | SAML single sign on |
| 6 | [okta-terraform-iac](https://github.com/jasonroland-tech/okta-terraform-iac) | Okta managed as code with Terraform |
| 7 | [okta-aws-identity-center](https://github.com/jasonroland-tech/okta-aws-identity-center) | Okta SSO and SCIM into AWS |
| 8 | [azure-rbac-policy-lab](https://github.com/jasonroland-tech/azure-rbac-policy-lab) | Azure RBAC, custom roles and Policy |
| 9 | [entra-pim-access-reviews-lab](https://github.com/jasonroland-tech/entra-pim-access-reviews-lab) | Just in time access and access reviews |
| 10 | **okta-identity-audit** (this repo) | Okta identity audit with Python |
| 11 | [entra-workload-identities-lab](https://github.com/jasonroland-tech/entra-workload-identities-lab) | App registrations, managed identity and consent |
| 12 | [salesforce-access-automation](https://github.com/jasonroland-tech/salesforce-access-automation) | Salesforce provisioning with Okta Workflows (real work) |
| 13 | [okta-wordpress-oidc-migration](https://github.com/jasonroland-tech/okta-wordpress-oidc-migration) | WordPress SSO moved from SAML to OIDC (real work) |
| 14 | [okta-sendgrid-saml-sso](https://github.com/jasonroland-tech/okta-sendgrid-saml-sso) | SendGrid SSO with Okta SAML (real work) |

All names and data are fictional; org names, token IDs and personal emails are redacted.
