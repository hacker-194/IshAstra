# Free-tier deployment

Free-tier hosting is suitable for evaluation and supervised pilots only. This
project does not validate provider-specific free-tier capacity, availability,
security controls, backups, or recovery objectives. Do not treat a free-tier
deployment as production-ready solely because the application starts.

For the current provider-specific setup and its limitations, see
[Free-tier deployment](../deployment/free-tier.md). For the supported
single-host production baseline, see
[Docker Compose deployment](../deployment/docker-compose.md).

The supported baseline does not provide multi-host high availability,
automatic failover, or a managed Redis service. Do not horizontally scale this
setup by adding application instances without independently designing and
testing shared state, job processing, ingress, and recovery.
