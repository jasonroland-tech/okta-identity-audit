# Lab guide: Okta identity audit with Python

**Time:** 40 to 45 min. **Cost:** free.
**Skills:** Python against an identity API, read only automation, machine identity hygiene, audit evidence.

Uses the Okta org from [Lab 6](https://github.com/jasonroland-tech/okta-terraform-iac). 📸 = screenshot. Redact your org name (top right of the console), token IDs and any real email addresses.

## Before you start

**Accounts**
- [ ] **Okta org from Lab 6** (Integrator Free Plan). You'll create a read only admin and an API token in it.

**Software** (run each check in VS Code's terminal, Control+`; install only what's missing)

| Tool | Check | Install if missing |
| --- | --- | --- |
| Python 3.9 or newer | `python3 --version` | `brew install python` |
| Git and VS Code | from Lab 6 | |
| VS Code extension (optional) | | Python (by Microsoft), then Python: Select Interpreter > `.venv` |

## Steps

**1. Run it on sample data.** In VS Code's terminal, one line at a time:
```bash
cd ~/Desktop/"Jason Github Labs"
git clone https://github.com/jasonroland-tech/okta-identity-audit.git
cd okta-identity-audit
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python okta_audit.py --mock
```
*Why the venv:* newer Mac Python blocks installing packages system wide. In a new terminal, run `source .venv/bin/activate` again first.
Expect **9 passed** and **Scanned 8 users, 6 with findings**. 📸 the terminal, and the CSV in `reports/` (select it in Finder, press Space).

**2. Know the code (5 min).** Read `classify()`. Each finding is one `if`. For your Loom: inactive accounts get taken over, staged accounts were never claimed, and service accounts without an owner never get cleaned up.

**3. Plant a finding.** Okta admin > Directory > People > Add person: `Service Reporting`, `svc-reporting@lakeviewhealth.example`, **uncheck** the activation email, Save. The console shows **Pending user action** (the API calls it `PROVISIONED`). 📸 the People list.

**4. Least privilege token.**
- Add person `Service Audit`, `svc-audit@lakeviewhealth.example`, password **Set by admin**, uncheck "must change password".
- Security > Administrators > Add administrator > `svc-audit` > **Read-only Administrator**. 📸
- In a private window, sign in **as svc-audit** (set up MFA if asked) > Security > API > Tokens > Create token `lab10-audit`, Any IP. Copy the value. 📸 the Tokens list (not the value), showing Role = Read Only Admin.

*Why:* a token has the rights of whoever made it. Read only means a leaked token can't change anything.

**5. Run it live.** Use the URL from your browser's address bar **without** `-admin`. The name in the console's top right is not the URL.
```bash
export OKTA_ORG_URL="https://integrator-1234567.okta.com"
read -rs "OKTA_API_TOKEN?Paste the token: " && export OKTA_API_TOKEN
```
Press Enter after the `read` line, **then** copy the token and paste it at the prompt (nothing shows), then Enter. Check it loaded with `echo ${#OKTA_API_TOKEN}` (about 42). Then:
```bash
clear
python okta_audit.py --check-admins --pending-days 0
```
`--pending-days 0` flags accounts created today so a new org has results. A Read-only Administrator can't read admin role assignments, so expect a warning that the admin check was skipped. 📸 the output and the CSV.

**6. Fix one finding and rerun.** svc-audit > Profile > Edit > **Manager** = your name > Save. Run step 5's audit command again: svc-audit disappears and svc-reporting is still flagged. 📸 the after report.

**7. Revoke the token.** As svc-audit: Security > API > Tokens > trash icon > Revoke. Then `unset OKTA_API_TOKEN`. 📸 the empty Tokens list.
Live reports are git ignored because they contain real logins, so there's nothing to commit.

## Troubleshooting

| Error | Fix |
| --- | --- |
| 400 Bad Request | The token is empty. Rerun the `read` line and paste only at the prompt |
| 401 Unauthorized | Wrong org URL or wrong token. Check `echo $OKTA_ORG_URL` and the token length |
| 403 on `/roles` | Expected with Read-only Administrator; the script skips the admin check |

## Interview talking points

- **"How do you keep automation safe?"** Its own service account, the smallest role, a token kept out of files and Git, GET requests only, and revoked when done.
- **"What do you do when a tool lacks a permission?"** Make it fail safely and say what it skipped, then request the one permission it needs instead of running it as a Super Admin.
- **"How do you prove a fix?"** Rerun the same check and show the before and after.
