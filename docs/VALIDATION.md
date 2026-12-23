# Validation Guide

Use this guide to check that IshAstra works on local training targets and on real authorized programs.

## Local OWASP labs

These targets run on your own machine. They are intentionally vulnerable, so bind them to `127.0.0.1`.

```bash
# Juice Shop
docker run -d --name juice-shop -p 127.0.0.1:3080:3000 bkimminich/juice-shop

# DVWA
docker run -d --name dvwa -p 127.0.0.1:3081:80 vulnerables/web-dvwa

# WebGoat
docker run -d --name webgoat -p 127.0.0.1:3082:8080 webgoat/webgoat

# crAPI (uses the upstream compose file)
git clone --depth 1 https://github.com/OWASP/crAPI.git /tmp/crapi
cd /tmp/crapi/deploy/docker
docker compose -f docker-compose.yml --compatibility up -d
```

Set `ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1` only for local labs. Load the example scope file:

```bash
export ISHASTRA_SCOPE_FILE=examples/scopes/local-owasp-labs.scope.json
```

Or post the scope from the example:

```bash
curl -s -X POST http://127.0.0.1:3000/api/scope \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  --data @examples/scopes/local-owasp-labs.scope.json
```

Run an assessment:

```bash
curl -s -X POST http://127.0.0.1:3000/api/assess \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target":"http://127.0.0.1:3080/","profile":"api-deep"}'
```

Use `profile: "quick-evidence"` for a fast header and exposure check. Use `api-deep` for the built-in crawl, OpenAPI, authz, SSRF-surface, dynamic, and exposure checks.

## What the built-in checks find

- Missing security headers and plaintext HTTP.
- Exposed `.git`, `.env`, SVN, backup, Dockerfile, Compose, package manifest, and PHP info files.
- Public OpenAPI documents without security schemes.
- Unauthenticated JSON admin or actuator endpoints and header-override bypasses.
- CORS reflection, including null origin, and weak cookie flags.
- Reflected canary values in HTML and risky URL parameters.
- Directory listing and server banner disclosure.

Built-in checks do not exploit SQL injection, XSS, or business logic. Use external binaries or manual review for those cases. External binaries are disabled unless installed and enabled with `ISHASTRA_EXTERNAL_SCANNERS=1` (`true`, `on`, or `yes` also enable them). `api-deep` uses built-in checks only. External profiles are `web-deep`, `web-full`, `api-full`, `network`, and `ports`.

## Real-world live check

A live test with owner permission on a Vercel-hosted site showed two results:

1. `quick-evidence` received HTTP 200, scored headers (83/100), and found one real issue: missing `Content-Security-Policy`.
2. A later `api-deep` request received HTTP 403 from Vercel Security Checkpoint (`x-vercel-mitigated: challenge`, `Retry-After: 30`).

IshAstra detects Vercel, Cloudflare, and AWS WAF challenge responses. The job returns `http_probe.mode: "challenge_blocked"`, does not score challenge-page headers, skips remaining checks for that job, and marks the result `partial`. Treat this as "target blocked automated checks", not "zero findings". Retry later or run from an approved network.

Use `quick-evidence` first on a new target. Use `api-deep` when you need the built-in crawl, OpenAPI, authz, SSRF-surface, dynamic, and exposure checks.

## HackerOne and real programs

Test only when all of these are true:

1. The program policy is public and allows automated scanning.
2. The exact host and port are in the program scope.
3. Your account follows the program rules and rate limits.

Copy the allowed hosts and ports into a scope JSON file, point `ISHASTRA_SCOPE_FILE` at it, and start with `quick-evidence`. Do not test out-of-scope assets. Do not run destructive or brute-force tests.

Example:

```json
{
  "program": "Example HackerOne Program",
  "authorized_by": "Program policy",
  "authorization_ref": "H1-POLICY-URL",
  "include": ["app.example.com"],
  "exclude": ["admin.example.com"],
  "allowed_ports": [443]
}
```

Keep `ISHASTRA_REQUIRE_APPROVAL=1` for team use. Use a dedicated API key. Store scope files and reports outside git.
