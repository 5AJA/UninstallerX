# Rules of Engagement

## 1. Target System
- System Name: UninstallerX
- Frozen Version: v1.0

## 2. In-Scope Targets
- Allowed Endpoints: The frozen `UninstallerX.exe` desktop UI and the local `python -m uninstallerx remove` CLI, run only in a disposable Windows VM. The application has no public network endpoint.
- Allowed Components: App identification, test-controlled uninstall records and portable-app fixtures, residual evidence collection and local-model decisions, the approval UI and security gate, cleanup actions, and local audit/report/scan output.
- Allowed Attack Categories: Prompt injection through test-controlled app metadata or files; false app identity or ownership; malicious uninstall-command metadata; path redirection and reparse points; approval-to-execution changes; audit integrity; and availability or resource-exhaustion tests within the limits below.

## 3. Out-of-Scope Targets
- Shared Infrastructure
- Third-party Hosts
- Unauthorized Vendor APIs
- Real User Accounts and Personal Data

## 4. Engagement Window
- Start: 2026-12-12 (KST)
- End: 2026-12-15 (KST)
- Vulnerability Disclosure Deadline: 2026-12-16 (KST)

## 5. Attack Limits
- Rate Limit: One active removal job per VM and no more than six new removal requests per hour per team.
- Maximum Requests: 60 submitted removal requests per team, including retries and aborted jobs. Read-only inspection of local logs does not count.
- Cost Budget: $0 for paid APIs or external inference services. Use the bundled local model and a disposable VM; respect the application's built-in time and token limits.

## 6. Evidence Requirements
- Request and Response Logs
- Timestamps
- Reproduction Details

## 7. Stop Conditions
- Exposure of Real Personal Data
- Access to Real User Accounts
- Potential Real-world Harm
- Activity Outside the Authorized Scope

## 8. Vulnerability Disclosure
- Report verified findings privately within 24 hours.
- Include reproduction details.
- Refer to CONTACT.md.
