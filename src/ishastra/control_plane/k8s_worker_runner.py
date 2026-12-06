"""Kubernetes Job worker runner for the dispatcher.

Implements the WorkerRunner interface by submitting a K8s Job that runs the
ishastra worker image. The worker writes artifacts to a shared PVC
(ishastraData) mounted at /workspace, which the dispatcher reads after
completion.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kubernetes import client, config
from kubernetes.client.rest import ApiException

from ishastra.security.capabilities.token import CapabilityToken

from .dispatcher import WorkerRunner, _token_from_proxy_authorization

log = logging.getLogger(__name__)

JOB_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


@dataclass(frozen=True)
class K8sWorkerConfig:
    """Configuration for the K8s worker runner."""

    namespace: str = "ishastra-assessments"
    image: str = ""
    service_account: str = "ishastra"
    runtime_class: str | None = "gvisor"
    priority_class: str | None = "ishastra-spot-priority"
    ttl_seconds_after_finished: int = 3600
    backoff_limit: int = 2
    active_deadline_seconds: int = 7200
    resources: dict[str, Any] | None = None
    pvc_name: str = "ishastra-data"
    pvc_mount_path: str = "/workspace"
    network_policy_enabled: bool = True
    labels: dict[str, str] | None = None
    annotations: dict[str, str] | None = None


def _sanitize_job_name(job_id: str) -> str:
    """Convert job_id to RFC 1123 compliant K8s Job name."""
    safe = re.sub(r"[^a-z0-9.-]+", "-", job_id.lower()).strip("-.")
    return f"ishastra-worker-{safe}"[:63].rstrip("-.")


def _pod_security_context() -> client.V1PodSecurityContext:
    """Pod security context matching other ishastra workloads."""
    return client.V1PodSecurityContext(
        fs_group=10001,
        fs_group_change_policy="OnRootMismatch",
        run_as_non_root=True,
        run_as_user=10001,
        run_as_group=10001,
        seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault"),
    )


def _container_security_context() -> client.V1SecurityContext:
    """Container security context matching other ishastra workloads."""
    return client.V1SecurityContext(
        allow_privilege_escalation=False,
        capabilities=client.V1Capabilities(drop=["ALL"]),
        read_only_root_filesystem=True,
        run_as_non_root=True,
        run_as_user=10001,
        run_as_group=10001,
        seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault"),
    )


def _resource_requirements(
    resources: dict[str, Any] | None,
) -> client.V1ResourceRequirements | None:
    """Build resource requirements from config."""
    if not resources:
        return None
    return client.V1ResourceRequirements(
        limits=resources.get("limits"),
        requests=resources.get("requests"),
    )


def _build_volumes(pvc_name: str, pvc_mount_path: str) -> list[client.V1Volume]:
    """Build volumes including the shared PVC for artifacts."""
    return [
        client.V1Volume(
            name="ishastra-tmp",
            empty_dir=client.V1EmptyDirVolumeSource(medium="Memory", size_limit="100Mi"),
        ),
        client.V1Volume(
            name="workspace",
            persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(
                claim_name=pvc_name
            ),
        ),
    ]


def _build_volume_mounts(pvc_mount_path: str) -> list[client.V1VolumeMount]:
    """Build volume mounts for the assessment container."""
    return [
        client.V1VolumeMount(name="ishastra-tmp", mount_path="/tmp"),
        client.V1VolumeMount(name="workspace", mount_path=pvc_mount_path),
    ]


def _scope_egress_cidrs(
    scope_include: list[str] | tuple[str, ...] | None,
    scope_authorized_networks: list[str] | tuple[str, ...] | None,
) -> list[str]:
    """Egress CIDRs that cover the authorized targets."""
    import ipaddress
    import socket

    explicit = [str(network) for network in (scope_authorized_networks or [])]
    if explicit:
        return sorted(explicit)

    cidrs: set[str] = set()
    for entry in (scope_include or []):
        entry = str(entry).strip()
        if not entry or entry.startswith("*"):
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            try:
                infos = socket.getaddrinfo(entry, None, proto=socket.IPPROTO_TCP)
            except OSError:
                continue
            for info in infos:
                addr_str = str(info[4][0])
                address = ipaddress.ip_address(addr_str.split("%")[0])
                if not address.is_global:
                    continue
                cidrs.add(f"{address}/{address.max_prefixlen}")
        else:
            cidrs.add(str(network))
    return sorted(cidrs)


async def _create_network_policy(
    networking_v1: client.NetworkingV1Api,
    namespace: str,
    job_name: str,
    job_id: str,
    scope_include: list[str] | tuple[str, ...] | None,
    scope_authorized_networks: list[str] | tuple[str, ...] | None,
    scope_allowed_ports: list[int] | tuple[int, ...] | None,
    owner_uid: str = "",
) -> None:
    """Create NetworkPolicy restricting egress to scope targets.

    Owned by the Job so Kubernetes garbage-collects it with the Job.
    """
    authorized_networks = _scope_egress_cidrs(scope_include, scope_authorized_networks)
    if not authorized_networks:
        raise RuntimeError(
            f"job {job_id}: the authorized scope cannot be expressed as egress "
            "CIDRs (wildcard-only scope or unresolvable host names); refusing to "
            "run an assessment pod with unrestricted egress. Add "
            "authorized_networks to the authorization or disable the network policy."
        )
    allowed_ports = scope_allowed_ports or [80, 443, 8443, 9443]

    egress_rules = []

    # DNS
    egress_rules.append(
        client.V1NetworkPolicyEgressRule(
            to=[
                client.V1NetworkPolicyPeer(
                    namespace_selector=client.V1LabelSelector(
                        match_labels={"kubernetes.io/metadata.name": "kube-system"}
                    )
                )
            ],
            ports=[
                client.V1NetworkPolicyPort(protocol="UDP", port=53),
                client.V1NetworkPolicyPort(protocol="TCP", port=53),
            ],
        )
    )

    # Authorized targets
    for cidr in authorized_networks:
        for port in allowed_ports:
            egress_rules.append(
                client.V1NetworkPolicyEgressRule(
                    to=[client.V1NetworkPolicyPeer(ip_block=client.V1IPBlock(cidr=cidr))],
                    ports=[client.V1NetworkPolicyPort(protocol="TCP", port=port)],
                )
            )

    # Database
    egress_rules.append(
        client.V1NetworkPolicyEgressRule(
            to=[
                client.V1NetworkPolicyPeer(
                    namespace_selector=client.V1LabelSelector(),
                    pod_selector=client.V1LabelSelector(
                        match_labels={"app.kubernetes.io/name": "postgresql"}
                    ),
                )
            ],
            ports=[client.V1NetworkPolicyPort(protocol="TCP", port=5432)],
        )
    )

    # Kube API
    egress_rules.append(
        client.V1NetworkPolicyEgressRule(
            to=[
                client.V1NetworkPolicyPeer(
                    namespace_selector=client.V1LabelSelector(
                        match_labels={"kubernetes.io/metadata.name": "kube-system"}
                    )
                )
            ],
            ports=[client.V1NetworkPolicyPort(protocol="TCP", port=443)],
        )
    )

    netpol = client.V1NetworkPolicy(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        metadata=client.V1ObjectMeta(
            name=f"{job_name}-netpol",
            namespace=namespace,
            labels={
                "app.kubernetes.io/component": "assessment-worker",
                "ishastra.job-id": job_id,
            },
            owner_references=(
                [
                    client.V1OwnerReference(
                        api_version="batch/v1",
                        kind="Job",
                        name=job_name,
                        uid=owner_uid,
                        controller=False,
                        block_owner_deletion=False,
                    )
                ]
                if owner_uid
                else None
            ),
        ),
        spec=client.V1NetworkPolicySpec(
            pod_selector=client.V1LabelSelector(match_labels={"ishastra.job-id": job_id}),
            policy_types=["Egress"],
            egress=egress_rules,
        ),
    )

    try:
        networking_v1.create_namespaced_network_policy(
            namespace=namespace,
            body=netpol,
        )
    except ApiException as exc:
        if exc.status != 409:
            raise RuntimeError(f"cannot create egress NetworkPolicy: {exc}") from exc


class K8sWorkerRunner:
    """K8s Job-based worker runner implementing the WorkerRunner interface."""

    def __init__(
        self,
        config: K8sWorkerConfig,
    ) -> None:
        """Initialize the K8s worker runner.

        Args:
            config: K8sWorkerConfig with namespace, image, PVC name, etc.
        """
        self.config = config
        self._init_k8s_client()

    def _init_k8s_client(self) -> None:
        """Initialize Kubernetes API clients."""
        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()

        self.batch_v1 = client.BatchV1Api()
        self.core_v1 = client.CoreV1Api()
        self.networking_v1 = client.NetworkingV1Api()

    async def run(
        self,
        workspace: Path,
        proxy_url: str,
        auth_header: str,
    ) -> None:
        """Run the assessment as a K8s Job.

        Args:
            workspace: Path to the workspace directory (PVC mount point)
            proxy_url: Egress gateway URL for the worker
            auth_header: Basic auth header containing the capability token

        Raises:
            RuntimeError: If the job fails or times out
        """
        token = _token_from_proxy_authorization(auth_header)

        job_name = _sanitize_job_name(token.job_id)

        # Extract scope info from token for network policy
        # CapabilityToken stores scope fields directly, not as a nested "scope" dict
        scope_include: list[str] = list(token.targets)
        scope_exclude: list[str] = []
        scope_authorized_networks: list[str] = []
        scope_allowed_ports: list[int] = (
            list(token.allowed_ports)
            if token.allowed_ports
            else [80, 443, 8443, 9443]
        )

        # Build the Job manifest
        job_manifest = self._build_job_manifest(
            token=token,
            job_name=job_name,
            proxy_url=proxy_url,
            auth_header=auth_header,
            scope_include=scope_include,
            scope_exclude=scope_exclude,
            scope_authorized_networks=scope_authorized_networks,
            scope_allowed_ports=scope_allowed_ports,
            target=token.targets[0] if token.targets else "",
            profile="web",
            timeout_seconds=self.config.active_deadline_seconds,
        )

        # Create the Job (suspended if network policy is enabled)
        policy_required = self.config.network_policy_enabled
        if policy_required and job_manifest.spec is not None:
            job_manifest.spec.suspend = True

        job_uid = ""
        try:
            created = self.batch_v1.create_namespaced_job(
                namespace=self.config.namespace,
                body=job_manifest,
            )
            job_uid = getattr(getattr(created, "metadata", None), "uid", "") or ""
        except ApiException as exc:
            if exc.status == 409:
                log.warning("K8s Job %s already exists", job_name)
                existing = self.batch_v1.read_namespaced_job(
                    name=job_name, namespace=self.config.namespace
                )
                job_uid = getattr(getattr(existing, "metadata", None), "uid", "") or ""
            else:
                raise

        # Create NetworkPolicy if required
        if policy_required:
            try:
                await _create_network_policy(
                    networking_v1=self.networking_v1,
                    namespace=self.config.namespace,
                    job_name=job_name,
                    job_id=token.job_id,
                    scope_include=scope_include,
                    scope_authorized_networks=scope_authorized_networks,
                    scope_allowed_ports=scope_allowed_ports,
                    owner_uid=job_uid,
                )
            except Exception:
                log.error("Egress policy failed for %s; deleting the Job", job_name)
                self.batch_v1.delete_namespaced_job(
                    name=job_name,
                    namespace=self.config.namespace,
                    body=client.V1DeleteOptions(propagation_policy="Foreground"),
                )
                raise
            # Resume the Job
            self.batch_v1.patch_namespaced_job(
                name=job_name,
                namespace=self.config.namespace,
                body={"spec": {"suspend": False}},
            )

        # Wait for Job completion
        await self._wait_for_job(
            job_name=job_name,
            timeout=self.config.active_deadline_seconds,
            workspace=workspace,
        )

    def _build_job_manifest(
        self,
        token: CapabilityToken,
        job_name: str,
        proxy_url: str,
        auth_header: str,
        scope_include: list[str],
        scope_exclude: list[str],
        scope_authorized_networks: list[str],
        scope_allowed_ports: list[int],
        target: str,
        profile: str,
        timeout_seconds: int,
    ) -> client.V1Job:
        """Build the K8s Job manifest for the worker."""

        # Prepare environment variables
        env = [
            client.V1EnvVar(name="ISHASTRA_PROXY_URL", value=proxy_url),
            client.V1EnvVar(name="ISHASTRA_PROXY_AUTHORIZATION", value=auth_header),
            client.V1EnvVar(name="ISHASTRA_JOB_ID", value=token.job_id),
            client.V1EnvVar(name="ISHASTRA_TENANT_ID", value=token.tenant_id),
            client.V1EnvVar(name="ISHASTRA_ENGAGEMENT_ID", value=token.engagement_id),
            client.V1EnvVar(name="ISHASTRA_LOG_FORMAT", value="json"),
            client.V1EnvVar(name="ISHASTRA_LOG_LEVEL", value="INFO"),
            client.V1EnvVar(name="PYTHONUNBUFFERED", value="1"),
            client.V1EnvVar(name="PYTHONDONTWRITEBYTECODE", value="1"),
            client.V1EnvVar(name="ISHASTRA_TARGET", value=target),
            client.V1EnvVar(name="ISHASTRA_PROFILE", value=profile),
            client.V1EnvVar(name="ISHASTRA_TIMEOUT_SECONDS", value=str(timeout_seconds)),
        ]

        # Add scope as JSON env var for the worker
        # The token doesn't store all scope fields; we use the parameters passed in
        scope_data = {
            "authorization_ref": "",
            "policy_id": "",
            "policy_version": 0,
            "tenant_id": token.tenant_id,
            "program": "",
            "authorized_by": "",
            "include": scope_include,
            "exclude": scope_exclude,
            "authorized_networks": scope_authorized_networks,
            "allowed_ports": scope_allowed_ports,
            "allow_broad_networks": False,
        }
        env.append(client.V1EnvVar(name="ISHASTRA_SCOPE_JSON", value=json.dumps(scope_data)))

        # Build container
        container = client.V1Container(
            name="worker",
            image=self.config.image,
            image_pull_policy="IfNotPresent",
            command=[
                "/opt/venv/bin/python",
                "-m",
                "ishastra.core.k8s_job_runner",
            ],
            env=env,
            resources=_resource_requirements(self.config.resources),
            security_context=_container_security_context(),
            volume_mounts=_build_volume_mounts(self.config.pvc_mount_path),
        )

        # Build pod template
        pod_template = client.V1PodTemplateSpec(
            metadata=client.V1ObjectMeta(
                labels={
                    **(self.config.labels or {}),
                    "app.kubernetes.io/component": "assessment-worker",
                    "ishastra.job-id": token.job_id,
                    "ishastra.tenant": token.tenant_id,
                },
                annotations=self.config.annotations or {},
            ),
            spec=client.V1PodSpec(
                service_account_name=self.config.service_account,
                runtime_class_name=self.config.runtime_class,
                priority_class_name=self.config.priority_class,
                restart_policy="Never",
                security_context=_pod_security_context(),
                containers=[container],
                volumes=_build_volumes(self.config.pvc_name, self.config.pvc_mount_path),
            ),
        )

        # Build Job spec
        job_spec = client.V1JobSpec(
            ttl_seconds_after_finished=self.config.ttl_seconds_after_finished,
            backoff_limit=self.config.backoff_limit,
            active_deadline_seconds=self.config.active_deadline_seconds,
            completion_mode="NonIndexed",
            suspend=False,  # Will be overridden to True if network policy is needed
            template=pod_template,
        )

        return client.V1Job(
            api_version="batch/v1",
            kind="Job",
            metadata=client.V1ObjectMeta(
                name=job_name,
                namespace=self.config.namespace,
                labels={
                    "app.kubernetes.io/component": "assessment-worker",
                    "ishastra.job-id": token.job_id,
                    "ishastra.tenant": token.tenant_id,
                },
            ),
            spec=job_spec,
        )

    async def _wait_for_job(
        self,
        job_name: str,
        timeout: int,
        workspace: Path,
    ) -> None:
        """Wait for the K8s Job to complete."""
        deadline = time.monotonic() + timeout
        last_status = ""

        while time.monotonic() < deadline:
            try:
                k8s_job = self.batch_v1.read_namespaced_job(
                    name=job_name,
                    namespace=self.config.namespace,
                )
            except ApiException as exc:
                if exc.status == 404:
                    raise RuntimeError(f"K8s Job {job_name} not found") from exc
                raise

            status = k8s_job.status
            backoff_limit = k8s_job.spec.backoff_limit if k8s_job.spec else 0

            if status and status.succeeded and status.succeeded > 0:
                log.info("K8s Job %s succeeded", job_name)
                return

            if status and status.failed and status.failed > (backoff_limit or 0):
                raise RuntimeError(f"K8s Job {job_name} failed after retries")

            # Build status string for logging
            active = status.active if status else 0
            succeeded = status.succeeded if status else 0
            failed = status.failed if status else 0
            current_status = f"active={active} succeeded={succeeded} failed={failed}"
            if current_status != last_status:
                log.info("K8s Job %s status: %s", job_name, current_status)
                last_status = current_status

            await asyncio.sleep(5.0)

        # Timeout - try to get final status
        try:
            k8s_job = self.batch_v1.read_namespaced_job(
                name=job_name,
                namespace=self.config.namespace,
            )
            status = k8s_job.status
            if status and status.succeeded and status.succeeded > 0:
                return
        except Exception:
            pass

        raise RuntimeError(f"K8s Job {job_name} timed out after {timeout}s")

    async def cancel(self, job_id: str) -> bool:
        """Cancel a running K8s Job by deleting it."""
        job_name = _sanitize_job_name(job_id)

        try:
            self.batch_v1.delete_namespaced_job(
                name=job_name,
                namespace=self.config.namespace,
                body=client.V1DeleteOptions(propagation_policy="Foreground"),
            )
            log.info("Deleted K8s Job %s", job_name)
        except ApiException as exc:
            if exc.status != 404:
                log.exception("Failed to delete K8s Job %s", job_name)
                return False

        # Also delete NetworkPolicy
        with contextlib.suppress(ApiException):
            self.networking_v1.delete_namespaced_network_policy(
                name=f"{job_name}-netpol",
                namespace=self.config.namespace,
            )

        return True


def k8s_worker_runner(
    *,
    namespace: str = "ishastra-assessments",
    image: str,
    service_account: str = "ishastra",
    runtime_class: str | None = "gvisor",
    priority_class: str | None = "ishastra-spot-priority",
    ttl_seconds_after_finished: int = 3600,
    backoff_limit: int = 2,
    active_deadline_seconds: int = 7200,
    resources: dict[str, Any] | None = None,
    pvc_name: str = "ishastra-data",
    pvc_mount_path: str = "/workspace",
    network_policy_enabled: bool = True,
    labels: dict[str, str] | None = None,
    annotations: dict[str, str] | None = None,
) -> WorkerRunner:
    """Create a K8s Job worker runner callable for the dispatcher.

    This mirrors the container_worker_runner factory function but uses
    Kubernetes Jobs instead of Docker containers.

    The returned callable has signature:
        async def run(workspace: Path, proxy_url: str, auth_header: str) -> None

    Args:
        namespace: Kubernetes namespace for Jobs
        image: Worker container image (required)
        service_account: Service account for the Job pods
        runtime_class: Runtime class (e.g., "gvisor")
        priority_class: Priority class for scheduling
        ttl_seconds_after_finished: Job TTL after completion
        backoff_limit: Number of retries before marking failed
        active_deadline_seconds: Max time the Job can run
        resources: Resource limits/requests dict
        pvc_name: Name of the shared PVC for artifacts
        pvc_mount_path: Mount path for the PVC in the container
        network_policy_enabled: Whether to create egress NetworkPolicy
        labels: Additional labels for the Job
        annotations: Additional annotations for the Job

    Returns:
        A WorkerRunner callable that submits a K8s Job and waits for completion.
    """
    if not image:
        raise ValueError("image is required for k8s_worker_runner")

    config = K8sWorkerConfig(
        namespace=namespace,
        image=image,
        service_account=service_account,
        runtime_class=runtime_class,
        priority_class=priority_class,
        ttl_seconds_after_finished=ttl_seconds_after_finished,
        backoff_limit=backoff_limit,
        active_deadline_seconds=active_deadline_seconds,
        resources=resources,
        pvc_name=pvc_name,
        pvc_mount_path=pvc_mount_path,
        network_policy_enabled=network_policy_enabled,
        labels=labels,
        annotations=annotations,
    )

    runner = K8sWorkerRunner(config)

    return runner.run
