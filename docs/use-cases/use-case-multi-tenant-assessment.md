# Use case: organization workspaces

## Goal

Associate assessments with an organization workspace so authorized members of
that organization can collaborate on jobs and findings.

## Preconditions

- The deployment has organization and membership routes enabled.
- Administrators issue distinct API keys and assign the least privilege needed.
- The operator understands that workspace roles are application-level access
  controls, not a hosted SaaS isolation or billing boundary.

## Workflow

1. Create an organization and manage its teams and memberships using the
   organization routes shown in the
   [README](https://github.com/hacker-194/IshAstra/blob/main/README.md).
2. Submit assessments to `POST /api/assess` with an authorized `target`,
   `profile`, and organization association where supported by the deployed API.
   The [Assessments API](../api/assessments.md) and instance `/openapi.json`
   define the live request schema.
3. Use organization-scoped routes to review jobs, membership, and findings.
   Confirm access behavior with separate test keys before granting production
   access.

## Boundaries

Organizations provide collaboration within one deployment. Do not expose a
shared instance as an untrusted-customer SaaS boundary without independently
validating isolation for the exact release and topology. PostgreSQL RLS is
defense-in-depth and does not replace application authorization. Production
workers also lack gateway capability-token issuance and per-assessment
container isolation.
