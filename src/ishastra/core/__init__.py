"""Core assessment engine: authorization gate, adapters, jobs, and storage.

This is a namespace package — import submodules directly:
    from ishastra.core import adapters
    from ishastra.core import jobs
    ...
"""

from . import ai, artifact_lifecycle, bundle, db_optimize, resource_profiles, streaming

__all__ = [
    "adapter_base",
    "adapters",
    "ai",
    "artifact_lifecycle",
    "authz",
    "bundle",
    "collab",
    "crawler",
    "compliance_report",
    "db_optimize",
    "evidence",
    "exceptions",
    "exceptions_worker",
    "exposure",
    "findings",
    "jobs",
    "k8s_job_runner",
    "k8s_queue",
    "locks",
    "object_storage",
    "oidc",
    "organizations",
    "policies",
    "ports",
    "pricing",
    "probe",
    "queue",
    "redaction",
    "resource_profiles",
    "sandbox",
    "scheduler",
    "scope",
    "signatures",
    "streaming",
    "store",
    "urls",
    "worker",
]
