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

1. Create an organization and manage its teams and memberships through the
   organization routes (`/api/v2/orgs`, `/api/v2/orgs/{orgId}/members`,
   `/api/v2/orgs/{orgId}/teams`). Tenant context is managed through
   `/api/tenants`.
2. Submit assessments to `POST /api/assess` with an authorized `target`,
   `profile`, and tenant context. See the [Assessments API](../api/assessments.md)
   for request fields.
3. Review jobs, membership, and findings with separate test keys before
   granting production access.

## Boundaries

Organizations provide collaboration within one deployment. Do not expose a
shared instance as an untrusted-customer SaaS boundary without independently
validating isolation for the exact release and topology. The supported
deployment is a single authoritative Node.js writer connected to PostgreSQL.
