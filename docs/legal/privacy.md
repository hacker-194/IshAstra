# Privacy

Whoever runs an IshAstra server decides which data it holds and is responsible for it. This page describes what the software does. It is not legal advice, and it does not replace the privacy notice you owe the people who use your server.

## What the server stores

- People who sign in with Google: user ID, e-mail address, name, and the first and last sign-in.
- What they do: the audit log contains the action, the time, the target and who did it.
- The names and contact details that users enter for approvers, testers, reviewers and vendors.
- Incident drafts that users create, with title, description, severity, type, affected assets and evidence descriptions. IshAstra does not send them.
- Domain verification challenges: the domain name and the DNS record value that IshAstra generates.
- Scan targets, findings, evidence and reports. Findings can contain excerpts of what a target answered.
- The sign-in headers that a user gives for a scan, encrypted, as long as the assessment is kept. Secrets of second factors are encrypted too, and of an API key only a hash is stored.

Records stay until they are deleted. With `ISHASTRA_KEEP_ASSESSMENTS_DAYS`, the operator can have finished assessments removed after a number of days; findings stay. An administrator can delete a workspace with all its records and the accounts of its people on the **Tenants** page. The audit log cannot be shortened without breaking its chain, so it keeps who did what, with e-mail addresses. Backups keep deleted records until they expire (`BACKUP_RETENTION_DAYS`, 14 days, and your own copies).

## Connections to others

IshAstra sends no usage data to its developers. It connects only to

- targets that a user scans or checks, and DNS servers,
- your PostgreSQL server,
- Google, to verify sign-ins,
- the address in `ISHASTRA_ERROR_WEBHOOK_URL`, if you set one; secrets are removed from error messages.

The browser loads fonts from Google Fonts and the sign-in code from Google, which therefore see the address of the visitor. It stores the language, the theme and the Google sign-in. An API key is kept in memory only.
