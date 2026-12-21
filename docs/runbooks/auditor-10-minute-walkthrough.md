# Auditor walkthrough: verify an IshAstra evidence bundle in 10 minutes

You need: the evidence zip, the trusted `jwks.json`, Python 3, and
`verify_evidence_standalone.py`. You do **not** need IshAstra installed, a
network connection, a database or an API key.

The verifier uses only the Python standard library. It verifies the Ed25519
manifest signature, every member size/SHA-256, member order, optional inline
scope signature, and that job/finding targets are inside `scope.json`.

## Minute 0-2: check the files

```bash
ls -l evidence.zip jwks.json verify_evidence_standalone.py
sha256sum evidence.zip
```

Ask the engagement owner for the trusted `jwks.json` through a separate
channel. Do not trust a key file that arrived inside the evidence zip.

## Minute 2-4: run the standalone verifier

```bash
python3 verify_evidence_standalone.py \
  --bundle evidence.zip \
  --jwks jwks.json
```

Expected output:

```text
manifest signature: OK (kid=...)
members: OK (N files matched size and SHA-256)
scope signature: no inline signature (manifest signature covers scope.json)
scope compliance: OK (N targets checked)
VALID: evidence bundle is signed, unmodified, and in scope
```

For machine-readable output use `--json`. Exit code 0 means all checks passed.
Any failure exits 1 and prints `INVALID: ...` to stderr.

## Minute 4-6: inspect what was checked

```bash
python3 verify_evidence_standalone.py --bundle evidence.zip --jwks jwks.json --json
```

The JSON output reports:

- `manifest_signature.kid`: which trusted key signed the manifest
- `members.files`: count of files whose size and SHA-256 match the manifest
- `scope_signature`: whether `scope.json` has a separate inline signature
- `scope_compliance.targets_checked`: job target plus finding/SARIF targets
- `scope_compliance.include` and `allowed_ports`: the scope allowlist used

Scope checks are offline host-pattern and port checks. They do not resolve DNS
or prove that a scanner actually contacted only those addresses. Use the signed
job evidence and audit entries for the observed activity record. To check a
scope expiry against a specific engagement time, add
`--check-expiry-at 2026-12-20T00:00:00Z`.

## Minute 6-8: inspect the contents

```bash
python3 - <<'PY'
import json, zipfile
with zipfile.ZipFile("evidence.zip") as z:
    print(z.namelist())
    scope = json.loads(z.read("scope.json"))
    print(json.dumps({k: scope.get(k) for k in ("program", "authorized_by",
          "authorization_ref", "include", "exclude", "allowed_ports",
          "expires_at")}, indent=2))
    print(json.loads(z.read("manifest.json"))["files"].keys())
    job = json.loads(z.read("job.json"))
    print("target:", job.get("target"), "state:", job.get("state"))
PY
```

`scope.json`, `job.json`, `audit.json`, `sarif.json`, `report.html` and the
manifest are listed in the manifest; every listed member is hash-checked.

## Minute 8-10: test one tamper case

Copy the bundle to a temporary name, change one byte in `job.json` by re-zipping
it, and confirm the verifier fails:

```bash
cp evidence.zip /tmp/tampered.zip
python3 - <<'PY'
import zipfile
with zipfile.ZipFile("/tmp/tampered.zip") as z:
    items = [(i, z.read(i.filename)) for i in z.infolist()]
with zipfile.ZipFile("/tmp/tampered.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for info, data in items:
        z.writestr(info.filename, data.replace(b'"state"', b'"tampered"', 1))
PY
python3 verify_evidence_standalone.py --bundle /tmp/tampered.zip --jwks jwks.json
# expected: INVALID: job.json size does not match manifest / SHA-256 ...; exit 1
```

## What this proves

- The manifest was signed by a key in your trusted JWKS.
- The bundle was not modified after signing, and no unlisted member was added.
- The reported targets are inside the signed scope's include/exclude and port
  rules (offline checks only).
- If `scope.json` carries an inline signature, it verifies under the JWKS too.

## What this does not prove

- That the scanner had network access only to in-scope hosts.
- That DNS did not change during the engagement (see the gate's pinned
  destination evidence and audit entries).
- That the findings are complete or that the scope is legally sufficient.
- A regulator certification or audit opinion.

Keep the original zip and the trusted JWKS with the engagement record. Record
the verifier output and SHA-256 in your working papers.
