# What IshAstra proves, and what it does not

For security officers, auditors and partners who evaluate IshAstra or a report made with it.

| IshAstra shows | It does not show |
|---|---|
| Every assessment was checked against a recorded scope before it started | That the person who recorded the scope had the right to authorize it. Read the signed authorization. |
| The audit log was not changed after it was written, as long as the audit key stayed secret | That everything that happened was logged, that nobody with the key rewrote the log, or that nobody put an older copy of the whole database back |
| Proof of fix: a check found the problem, and later the same check ran in full on the same target and did not find it | That the cause is gone, or that nothing else is wrong. IshAstra confirms nothing when the site answers in another way than before or a firewall refuses the test values. It tries several values for each problem, but not every way around a wrong fix. A rule for only this one parameter, or for the scanner itself, can still make a problem look fixed. |
| An evidence bundle or report is the one this installation signed | That a regulator accepts it |
| Which evidence exists for a clause of a framework, and the text the clause was read in | Compliance with that framework. A qualified person must confirm the clauses and the evidence. |
| What the checks found on the day of the scan | That there are no other weaknesses. It does not replace a penetration test or a statutory audit. |
| Which Trust Passport controls IshAstra checked itself (that the domain is in scope and was checked in the last 90 days), what the organization reported about the rest, and that the text was not changed | That the statements of the organization are true. They are self-reported. |
| Who was named as reviewer, and the result that was recorded | The reviewer's identity. A user of the workspace records it. |
| An incident report draft carries the facts that a user entered and a signature that the file was not changed | That the regulator accepts it, that it is complete, or that it was filed. IshAstra does not send it. |
| A finding imported from Ghidra keeps the binary name, address, severity and evidence that a person recorded | That the binary review was complete, that the tested binary is the one in production, or that IshAstra verified the finding. IshAstra does not run Ghidra. |

## Status

| Area | Status |
|---|---|
| Scope gate, approvals, policies, permits | Working, covered by automated tests |
| Sixteen built-in checks | Working, covered by automated tests against local targets. Measured in January 2027 against local copies of OWASP Juice Shop, DVWA, a default WordPress and crAPI: it found reflected cross-site scripting, SQL injection through a form, file inclusion and an open directory listing, and raised no false alarm on the WordPress site (signed out and as administrator). Two limits it showed: it does not rebuild an API address that a page assembles in JavaScript, so a Juice Shop injection behind such an address was missed; and a record that the target answers slower than the 5-second request limit (crAPI's order page) cannot be compared in time. Not yet measured against a public scoring collection. Fifteen only read; the Active Injection Probe sends benign, non-destructive probes to discovered parameters and is scope-gated like the rest. |
| Proof of fix | Working, covered by automated tests with the built-in checks. Imported findings cannot get a proof: IshAstra did not find them itself. |
| `nmap`, `nuclei`, `nikto`, `sqlmap` | Optional. The versions in `scripts/install-scanners.sh` were run in the container against a local test server and stayed inside the scope. Other versions are not tested. |
| Scanner apart from the server | Working with Docker Compose, covered by automated tests. The test of each published image checks that the scanner has no secrets and cannot reach PostgreSQL. Without Docker you set it up yourself. |
| Ghidra binary review | Manual. IshAstra imports the findings as JSON. It does not run Ghidra. |
| PostgreSQL storage, backup, restore | Working, covered by automated tests with PostgreSQL 16 |
| Load | Measured on 25 December 2026 with `scripts/load-test.mjs` on a laptop (Intel i5-11400H, PostgreSQL 16 on the same machine, 5,000 findings, 100 requests at the same time, one in ten a change). No request failed and the audit log stayed intact. One server: 760 requests per second, 95% of the pages within 0.06 s, half of the changes within 1.1 s and 95% within 3 s. |
| Supabase as the database | Tested with a local PostgreSQL that has the same roles, a private certificate and a delay of 200 ms. Not yet with a real Supabase project. |
| Several servers on one database | Working for replacing a server without downtime. Two servers in the same test: 650 requests per second, 95% of the pages within 0.2 s and of the changes within 0.3 s, no request failed. More servers do not make it faster, because each one reloads its data after a change on another. Several regions are untested. |
| Google sign-in, API keys, second factor, separate workspaces | Working. The Google sign-in itself needs your own Firebase project and must be tested there. |
| Mapping to NTA Byelaw 2077, NRB CRG 2023, National Cyber Security Policy 2080, NCSC government advisory 2081/10/08, MAS TRM, BNM RMiT, OJK, BSP, BOT, RBI, CERT-In, SEBI, PCI DSS and NIST CSF | For information. The clauses were read in the texts linked in the report, in December 2026. Not reviewed by the authorities or by a lawyer. Check for newer versions. Some government controls need evidence from outside IshAstra, such as the audit report and the report to the National Cyber Security Center. |
| Mapping to ISO/IEC 27001 and SOC 2 | For information. Their texts are sold, and were not read for this mapping. |
| Nepali texts | Menus and headings only, not reviewed by a professional translator |
| Bikram Sambat dates | Exact from 2070 to 2083 BS (14 April 2013 to 13 April 2027), from the published calendar. Dates outside that range show no Nepali date. |

## Not done yet

- No independent penetration test or security audit of IshAstra. It is planned, see [ROADMAP.md](ROADMAP.md).
- No certification: no SOC 2, ISO/IEC 27001 or PCI DSS report exists.
- No licence as a security service provider in any country, for example Singapore (CSRO), Malaysia (NACSA) or India (CERT-In). Whoever offers testing with IshAstra needs their own.

## Known limits

- The secret of the second factor is encrypted with a key derived from `ISHASTRA_AUDIT_HMAC_KEY`. Whoever has the database and this key can read it.
- Only addresses on the public internet can be scanned. Internal systems are out of reach.
- The rating of a report rests on what the checks saw, from outside. A user may give sign-in headers so that the built-in checks also see pages behind a login. Those headers are stored encrypted with a key derived from `ISHASTRA_AUDIT_HMAC_KEY`, are sent only to the host of the target, and are not used by external scanners. The report lists the checks for each target.
- IshAstra notices an expired sign-in by a redirect, another HTTP status or a password field. A site that shows signed-out visitors the same address and status without a password field looks the same as before, so use fresh sign-in headers before you rely on a proof for a page behind a login.
- The Two-Account Access Check sees records whose address is in a link, in a JSON list, or beside such a list (`/orders/all` and then `/orders/{id}`) of the first account, and only reading, not changing. It cannot know whether two accounts may share a record, so a person must check each finding. A page that differs from an empty one only in its numbers cannot be compared, and a record the target answers slower than the 5-second request limit is left uncompared. Without a finding, access control can still be broken elsewhere.
- The Active Injection Probe tests at most 15 parameters of a page in one scan, places of earlier findings first. When there are more, the check is shown as incomplete with both numbers. It submits a GET form with its other fields and its button so that a single field can be tested, but never a form that could change data and never a POST form, so a parameter reached only by POST is not tested.
- All workspaces share one scanner. A hostile site that takes it over could falsify results and read the sign-in headers of the scans that run at that time. The secrets of the server and the database stay out of its reach.
- The number of records in one workspace is not limited. All records are held in memory, so very large workspaces need a larger server. Old assessments are removed only when `ISHASTRA_KEEP_ASSESSMENTS_DAYS` is set.
- Whoever uses a new API key from a platform administrator first sets up its second factor. A thief who is faster than the owner, in the first seven days, can do that too. The audit log shows it, and the owner then cannot set up theirs.
- Only administrators of the platform can add people to a workspace, and one e-mail address belongs to one workspace only.
- A key that a signed-in person makes counts as that person, so nobody can approve their own request with a second key. Keys made by a platform administrator count as separate people. An independent approver is therefore only as independent as the people who get those keys.
- During a scan IshAstra also talks to targets whose HTTPS certificate is invalid, and reports the certificate. Sign-in headers are sent to them too, so give sign-in headers only for a target that you reach over a network you trust.
- Rate limits are counted by each server separately.
- The declared data region is a label in reports. It does not move data.
