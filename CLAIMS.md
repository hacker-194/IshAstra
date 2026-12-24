# What IshAstra proves, and what it does not

For security officers, auditors and partners who evaluate IshAstra or a report made with it.

| IshAstra shows | It does not show |
|---|---|
| Every assessment was checked against a recorded scope before it started | That the person who recorded the scope had the right to authorize it. Read the signed authorization. |
| The audit log was not changed after it was written, as long as the audit key stayed secret | That everything that happened was logged, or that nobody with the key rewrote the log |
| An evidence bundle or report is the one this installation signed | That a regulator accepts it: NRB, NTA, NCSC, MAS, BNM, OJK, BSP, BOT, RBI, CERT-In or the Vietnamese ministry |
| Which evidence exists for a clause of a framework | Compliance with that framework. A qualified person must confirm the clauses and the evidence. |
| What the checks found on the day of the scan | That there are no other weaknesses. It does not replace a penetration test or a statutory audit. |
| Which Trust Passport controls IshAstra checked itself (that the domain is in scope and was checked in the last 90 days), what the organization reported about the rest, and that the text was not changed | That the statements of the organization are true. They are self-reported. |
| Who was named as reviewer, and the result that was recorded | The reviewer's identity. A user of the workspace records it. |

## Status

| Area | Status |
|---|---|
| Scope gate, approvals, policies, permits | Working, covered by automated tests |
| Ten built-in checks | Working, covered by automated tests against local targets |
| `nmap`, `nuclei`, `nikto`, `sqlmap` | Optional, not included. Their containment is tested with stand-in programs, not with every version of the tools. |
| PostgreSQL storage, backup, restore | Working, covered by automated tests with PostgreSQL 16 |
| Several servers on one database | Working for replacing a server. High load and several regions are untested. |
| Google sign-in, API keys, second factor, separate workspaces | Working. The Google sign-in itself needs your own Firebase project and must be tested there. |
| Mapping to NTA Byelaw 2077, NRB CRG 2023, NCSP 2023, MAS TRM, BNM RMiT, OJK, BSP, BOT, RBI, CERT-In, SEBI, DPDP and Vietnamese law | For information. Not reviewed by the authorities or by a lawyer. |
| Nepali texts | Menus and headings only, not reviewed by a professional translator |
| Bikram Sambat dates | Exact from 2070 to 2083 BS (14 April 2013 to 13 April 2027), from the published calendar. Dates outside that range show no Nepali date. |

## Not done yet

- No independent penetration test or security audit of IshAstra. It is planned, see [ROADMAP.md](ROADMAP.md).
- No certification: no SOC 2, ISO/IEC 27001 or PCI DSS report exists.
- No licence as a security service provider in any country, for example Singapore (CSRO), Malaysia (NACSA), India (CERT-In) or Vietnam. Whoever offers testing with IshAstra needs their own.

## Known limits

- The secret of the second factor is stored unencrypted in the database. Protect the database and its backups.
- A workspace has one second factor for all of its people, and a code can be used again as long as it is valid (up to 90 seconds).
- Whoever may manage API keys can create a second key. An independent approver is therefore only as independent as the people who hold this right.
- Rate limits are counted by each server separately.
- The declared data region is a label in reports. It does not move data.
