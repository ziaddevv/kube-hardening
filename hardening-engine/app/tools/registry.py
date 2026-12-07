from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, Field, ValidationError

from app.services.argus_client import ArgusAPIClient, ArgusAPIError
from app.services.sanitizer import wrap_untrusted_evidence


# ---- Validated Input Schemas for Every Read-Only Tool ----

class ListNamespacesArgs(BaseModel):
    pass


class ListWorkloadsArgs(BaseModel):
    namespace: str | None = Field(default=None, max_length=128)
    kind: str | None = Field(default=None, max_length=64)
    search: str | None = Field(default=None, max_length=128)
    limit: int = Field(default=30, ge=1, le=50)


class WorkloadIDWindowArgs(BaseModel):
    workload_id: str = Field(pattern=r"^wl:\d+$")
    window: str | None = Field(default="15m", max_length=32)


class WorkloadIDOnlyArgs(BaseModel):
    workload_id: str = Field(pattern=r"^wl:\d+$")


class WorkloadFlowsArgs(BaseModel):
    workload_id: str = Field(pattern=r"^wl:\d+$")
    window: str | None = Field(default="15m", max_length=32)
    verdict: str | None = Field(default=None, pattern=r"^(FORWARDED|DROPPED)$")
    protocol: str | None = Field(default=None, pattern=r"^(TCP|UDP|SCTP|ICMP|ICMPV6)$")
    limit: int = Field(default=15, ge=1, le=30)


class ResourceHistoryArgs(BaseModel):
    resource_id: str = Field(min_length=3, max_length=256)
    limit: int = Field(default=10, ge=1, le=20)


class GraphArgs(BaseModel):
    namespace: str | None = Field(default=None, max_length=128)
    workload: str | None = Field(default=None, max_length=128)
    window: str | None = Field(default="15m", max_length=32)
    include_external: bool = True
    include_infrastructure: bool = True
    include_dropped: bool = True


class EdgeDetailsArgs(BaseModel):
    edge_id: str = Field(min_length=5, max_length=512, pattern=r"^edge_[A-Za-z0-9_\-]+$")
    window: str | None = Field(default="15m", max_length=32)
    sample_limit: int = Field(default=8, ge=1, le=20)


class EdgeFlowsArgs(BaseModel):
    edge_id: str = Field(min_length=5, max_length=512, pattern=r"^edge_[A-Za-z0-9_\-]+$")
    window: str | None = Field(default="15m", max_length=32)
    verdict: str | None = Field(default=None, pattern=r"^(FORWARDED|DROPPED)$")
    limit: int = Field(default=15, ge=1, le=30)


class ListPoliciesArgs(BaseModel):
    namespace: str | None = Field(default=None, max_length=128)
    kind: str | None = Field(
        default=None,
        pattern=r"^(NetworkPolicy|CiliumNetworkPolicy|CiliumClusterwideNetworkPolicy)$",
    )


class GetPolicyArgs(BaseModel):
    policy_id: str = Field(min_length=3, max_length=256)


class EmptyArgs(BaseModel):
    pass


# ---- Phase 7B: Validated Input Schemas for 11 Read-Only RBAC Tools ----


class ServiceAccountIDWindowArgs(BaseModel):
    service_account_id: str = Field(min_length=3, max_length=256)
    window: str | None = Field(default="1h", max_length=32)


class ServiceAccountIDOnlyArgs(BaseModel):
    service_account_id: str = Field(min_length=3, max_length=256)


class RBACFindingsArgs(BaseModel):
    namespace: str | None = Field(default=None, max_length=128)
    severity: str | None = Field(default=None, pattern=r"^(info|low|medium|high|critical)$")
    window: str | None = Field(default="1h", max_length=32)


class AuditEventsArgs(BaseModel):
    namespace: str | None = Field(default=None, max_length=128)
    service_account: str | None = Field(default=None, max_length=128)
    resource: str | None = Field(default=None, max_length=128)
    verb: str | None = Field(default=None, max_length=32)
    decision: str | None = Field(default=None, pattern=r"^(allowed|denied|unknown)$")
    window: str | None = Field(default="1h", max_length=32)
    limit: int = Field(default=20, ge=1, le=40)


@dataclass
class ToolExecutionResult:
    tool_name: str
    sanitized_args: dict[str, Any]
    status: str  # ok | error | denied
    output_text: str
    evidence_ids: list[str]
    summary: str
    duration_ms: int
    error_message: str | None = None


@dataclass
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    handler: Callable[[BaseModel], Awaitable[tuple[Any, list[str], str]]]
    domain: str = "network"  # "network" | "rbac" | "shared"


def _extract_evidence_from_payload(payload: Any, fallback_id: str) -> list[str]:
    refs: list[str] = [fallback_id]
    if not isinstance(payload, dict):
        return refs
    if isinstance(payload.get("workload"), dict) and payload["workload"].get("id"):
        refs.append(str(payload["workload"]["id"]))
    if isinstance(payload.get("workloads"), list):
        for w in payload["workloads"][:30]:
            if isinstance(w, dict):
                if w.get("id"):
                    refs.append(str(w["id"]))
                if w.get("workload_id"):
                    refs.append(str(w["workload_id"]))
    if isinstance(payload.get("edges"), list):
        for e in payload["edges"][:50]:
            if isinstance(e, dict) and e.get("id"):
                refs.append(str(e["id"]))
    for key in ("inbound", "outbound"):
        if isinstance(payload.get(key), list):
            for e in payload[key][:50]:
                if isinstance(e, dict):
                    if e.get("id"):
                        refs.append(str(e["id"]))
                    if e.get("endpoint_key"):
                        refs.append(str(e["endpoint_key"]))
    if isinstance(payload.get("flows"), list):
        for f in payload["flows"][:30]:
            if isinstance(f, dict) and f.get("id") is not None:
                refs.append(f"flow:{f['id']}")
    if isinstance(payload.get("nodes"), list):
        for n in payload["nodes"][:50]:
            if isinstance(n, dict):
                if n.get("id"):
                    refs.append(str(n["id"]))
                if n.get("workload_id"):
                    refs.append(str(n["workload_id"]))
    if isinstance(payload.get("pods"), list):
        for p in payload["pods"][:30]:
            if isinstance(p, dict) and p.get("uid"):
                uid = str(p["uid"])
                refs.extend([f"pod:{uid}", uid])
    if isinstance(payload.get("candidate_services"), list):
        for s in payload["candidate_services"][:30]:
            if isinstance(s, dict) and s.get("uid"):
                uid = str(s["uid"])
                refs.extend([f"svc:{uid}", uid])
    if isinstance(payload.get("policies"), list):
        for p in payload["policies"][:30]:
            if isinstance(p, dict):
                if p.get("id"):
                    refs.append(str(p["id"]))
                if p.get("uid"):
                    uid = str(p["uid"])
                    refs.extend([f"policy:{uid}", uid])
    if isinstance(payload.get("candidate_policies"), list):
        for p in payload["candidate_policies"][:30]:
            if isinstance(p, dict) and p.get("uid"):
                uid = str(p["uid"])
                refs.extend([f"policy:{uid}", uid])
    if isinstance(payload.get("history"), list):
        for h in payload["history"][:20]:
            if isinstance(h, dict) and h.get("resource_version"):
                rv = str(h["resource_version"])
                refs.extend([f"rv:{rv}", rv])
    # Phase 7B RBAC & Audit evidence ID extraction
    for sa_key in ("service_account", "identity"):
        sa_obj = payload.get(sa_key)
        if isinstance(sa_obj, dict) and sa_obj.get("id"):
            sid = str(sa_obj["id"])
            refs.extend([sid, f"sa:{sid}"])
    if payload.get("service_account_id"):
        sid = str(payload["service_account_id"])
        refs.extend([sid, f"sa:{sid}"])
    for role_list_key in ("roles",):
        if isinstance(payload.get(role_list_key), list):
            for r in payload[role_list_key][:30]:
                if isinstance(r, dict):
                    if r.get("id"):
                        refs.extend([str(r["id"]), f"role:{r['id']}"])
                    if r.get("uid"):
                        refs.extend([str(r["uid"]), f"role:{r['uid']}"])
    if isinstance(payload.get("bindings"), list):
        for b in payload["bindings"][:30]:
            if isinstance(b, dict):
                if b.get("id"):
                    refs.extend([str(b["id"]), f"binding:{b['id']}"])
                if b.get("uid"):
                    refs.extend([str(b["uid"]), f"binding:{b['uid']}"])
    if isinstance(payload.get("findings"), list):
        for f in payload["findings"][:30]:
            if isinstance(f, dict) and f.get("id"):
                refs.extend([str(f["id"]), f"finding:{f['id']}"])
    if isinstance(payload.get("events"), list):
        for ev in payload["events"][:30]:
            if isinstance(ev, dict):
                if ev.get("id") is not None:
                    refs.append(f"audit:{ev['id']}")
                if ev.get("audit_id"):
                    refs.append(str(ev["audit_id"]))
    for op_bucket in ("operations", "authorized_operations", "denied_operations", "other_operations"):
        if isinstance(payload.get(op_bucket), list):
            for op in payload[op_bucket][:40]:
                if isinstance(op, dict) and op.get("resource") and op.get("verb"):
                    res = str(op["resource"])
                    sub = str(op.get("subresource") or "")
                    full_res = f"{res}/{sub}" if sub and "/" not in res else res
                    refs.append(f"op:{op['verb']}:{full_res}")
    if payload.get("id"):
        refs.append(str(payload["id"]))
    if payload.get("uid"):
        refs.append(str(payload["uid"]))

    seen: set[str] = set()
    deduped: list[str] = []
    for r in refs:
        if r and r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped


class ArgusToolRegistry:
    """Bounded, read-only tool registry scoped strictly to a single cluster and documented Argus endpoints."""

    def __init__(
        self,
        client: ArgusAPIClient,
        *,
        cluster_id: str,
        default_window: dict[str, Any],
        max_result_chars: int = 12000,
    ) -> None:
        self._client = client
        self._cluster_id = cluster_id
        self._default_window = default_window
        self._max_result_chars = max_result_chars
        self._tools: dict[str, ToolSpec] = self._build_tools()

    def _window_arg(self, w: str | None) -> dict[str, Any]:
        if w:
            return {"window": w}
        return self._default_window

    def _check_cluster_scope(self, identifier: str, label: str) -> None:
        parts = identifier.split(":")
        # Accept either <cluster>:<rest> matching self._cluster_id, or <ns>:<name> (2 parts) or bare UID
        if len(parts) >= 3 and parts[0] != self._cluster_id:
            raise ArgusAPIError(403, f"Cross-cluster {label} access denied (expected cluster {self._cluster_id}).")
        if len(parts) == 2 and parts[0] not in ("wl", "sa") and len(parts[1]) >= 20 and parts[0] != self._cluster_id:
            raise ArgusAPIError(403, f"Cross-cluster {label} access denied (expected cluster {self._cluster_id}).")

    def _build_tools(self) -> dict[str, ToolSpec]:
        c = self._client
        cid = self._cluster_id

        # ---- Network Tools (Phase 6 — 19 tools) ----

        async def list_namespaces(_: ListNamespacesArgs):
            data = await c.list_namespaces(cid)
            return data, [f"cluster:{cid}"], f"{data.get('total', 0)} namespaces"

        async def list_workloads(a: ListWorkloadsArgs):
            data = await c.list_workloads(cid, namespace=a.namespace, kind=a.kind, search=a.search, limit=a.limit)
            refs = _extract_evidence_from_payload(data, f"workloads:{a.namespace or 'all'}")
            return data, refs, f"{len(data.get('workloads', []))} workloads"

        async def get_workload_details(a: WorkloadIDWindowArgs):
            data = await c.get_workload_details(a.workload_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"details for {a.workload_id}"

        async def get_workload_configuration(a: WorkloadIDOnlyArgs):
            data = await c.get_workload_configuration(a.workload_id)
            refs = _extract_evidence_from_payload(data, a.workload_id)
            res = data.get("resource") or {}
            if res.get("id"):
                refs.append(str(res["id"]))
            if res.get("uid"):
                uid = str(res["uid"])
                refs.extend([uid, f"{cid}:{uid}"])
            if res.get("resource_version"):
                rv = str(res["resource_version"])
                refs.extend([f"rv:{rv}", rv])
            return data, refs, f"configuration for {a.workload_id}"

        async def get_workload_pods(a: WorkloadIDOnlyArgs):
            data = await c.get_workload_pods(a.workload_id)
            refs = [a.workload_id]
            for p in data.get("pods", [])[:20]:
                if p.get("uid"):
                    uid = str(p["uid"])
                    refs.extend([f"pod:{uid}", uid, f"{cid}:{uid}"])
            return data, refs, f"{data.get('total', 0)} pods"

        async def get_workload_services(a: WorkloadIDOnlyArgs):
            data = await c.get_workload_services(a.workload_id)
            refs = [a.workload_id]
            for s in data.get("candidate_services", [])[:20]:
                if s.get("uid"):
                    uid = str(s["uid"])
                    refs.extend([f"svc:{uid}", uid, f"{cid}:{uid}"])
            return data, refs, f"{data.get('total', 0)} candidate services"

        async def get_resource_history(a: ResourceHistoryArgs):
            if ":" in a.resource_id and not a.resource_id.startswith(f"{cid}:"):
                raise ArgusAPIError(403, f"Cross-cluster resource access denied (expected cluster {cid}).")
            data = await c.get_resource_history(a.resource_id, limit=a.limit)
            refs = _extract_evidence_from_payload(data, a.resource_id)
            return data, refs, f"{len(data.get('history', []))} history entries"

        async def get_workload_anl(a: WorkloadIDWindowArgs):
            data = await c.get_workload_anl(a.workload_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"ANL for {a.workload_id}"

        async def get_workload_security_context(a: WorkloadIDWindowArgs):
            data = await c.get_workload_security_context(a.workload_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"security context for {a.workload_id}"

        async def get_workload_connections(a: WorkloadIDWindowArgs):
            data = await c.get_workload_connections(a.workload_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"{len(data.get('inbound', []))} in / {len(data.get('outbound', []))} out"

        async def get_workload_flows(a: WorkloadFlowsArgs):
            data = await c.get_workload_flows(
                a.workload_id,
                self._window_arg(a.window),
                verdict=a.verdict,
                protocol=a.protocol,
                limit=a.limit,
            )
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"{len(data.get('flows', []))} flows"

        async def get_communication_graph(a: GraphArgs):
            data = await c.get_communication_graph(
                cid,
                namespace=a.namespace,
                workload=a.workload,
                window=self._window_arg(a.window),
                include_external=a.include_external,
                include_infrastructure=a.include_infrastructure,
                include_dropped=a.include_dropped,
            )
            refs = _extract_evidence_from_payload(data, f"graph:{a.namespace or 'cluster'}")
            return data, refs, f"{len(data.get('nodes', []))} nodes / {len(data.get('edges', []))} edges"

        async def get_edge_details(a: EdgeDetailsArgs):
            data = await c.get_edge_details(a.edge_id, self._window_arg(a.window), sample_limit=a.sample_limit)
            refs = _extract_evidence_from_payload(data, a.edge_id)
            return data, refs, f"edge detail {a.edge_id[:24]}..."

        async def get_edge_flows(a: EdgeFlowsArgs):
            data = await c.get_edge_flows(
                a.edge_id, self._window_arg(a.window), verdict=a.verdict, limit=a.limit
            )
            refs = _extract_evidence_from_payload(data, a.edge_id)
            return data, refs, f"{len(data.get('flows', []))} edge flows"

        async def list_network_policies(a: ListPoliciesArgs):
            data = await c.list_network_policies(cid, namespace=a.namespace, kind=a.kind)
            refs = _extract_evidence_from_payload(data, f"policies:{a.namespace or 'all'}")
            return data, refs, f"{len(data.get('policies', []))} policies"

        async def get_network_policy(a: GetPolicyArgs):
            if ":" in a.policy_id and not a.policy_id.startswith(f"{cid}:"):
                raise ArgusAPIError(403, f"Cross-cluster policy access denied (expected cluster {cid}).")
            data = await c.get_network_policy(a.policy_id)
            refs = _extract_evidence_from_payload(data, a.policy_id)
            return data, refs, f"policy {data.get('name', a.policy_id)}"

        async def get_workload_candidate_policies(a: WorkloadIDOnlyArgs):
            data = await c.get_workload_candidate_policies(a.workload_id)
            refs = _extract_evidence_from_payload(data, a.workload_id)
            return data, refs, f"{data.get('total', 0)} candidate policies"

        async def get_collection_health(_: EmptyArgs):
            data = await c.get_status(cid)
            slim = {
                "cluster_id": data.get("cluster_id"),
                "collection": data.get("collection"),
                "inventory": data.get("inventory"),
                "processing": data.get("processing"),
                "health_counters_24h": data.get("health_counters_24h"),
            }
            return slim, [f"health:{cid}"], f"collection={slim.get('collection', {}).get('status')}"

        async def get_observation_coverage(_: EmptyArgs):
            data = await c.get_status(cid)
            slim = {
                "cluster_id": data.get("cluster_id"),
                "historical_coverage": data.get("historical_coverage"),
                "storage_status": (data.get("storage") or {}).get("status"),
            }
            return slim, [f"coverage:{cid}"], "historical observation coverage"

        # ---- Phase 7B: 11 Read-Only RBAC & Audit Tools ----

        async def get_service_account(a: ServiceAccountIDWindowArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account(a.service_account_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"service account {a.service_account_id}"

        async def get_service_account_workloads(a: ServiceAccountIDOnlyArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_workloads(a.service_account_id)
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"{data.get('total', 0)} associated workloads"

        async def get_service_account_roles(a: ServiceAccountIDOnlyArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_bindings(a.service_account_id)
            slim = {
                "service_account_id": data.get("service_account_id"),
                "roles": data.get("roles") or [],
                "total_roles": data.get("total_roles", 0),
            }
            refs = _extract_evidence_from_payload(slim, a.service_account_id)
            return slim, refs, f"{slim['total_roles']} bound roles"

        async def get_service_account_bindings(a: ServiceAccountIDOnlyArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_bindings(a.service_account_id)
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"{data.get('total_bindings', 0)} bindings"

        async def get_granted_permissions(a: ServiceAccountIDOnlyArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_permissions(a.service_account_id)
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"{len(data.get('granted_permissions', []))} granted permissions"

        async def get_aggregated_audit_logs(a: ServiceAccountIDWindowArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_aal(a.service_account_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"{len(data.get('operations', []))} aggregated operations"

        async def get_rbac_security_context(a: ServiceAccountIDWindowArgs):
            self._check_cluster_scope(a.service_account_id, "service account")
            data = await c.get_service_account_security_context(a.service_account_id, self._window_arg(a.window))
            refs = _extract_evidence_from_payload(data, a.service_account_id)
            return data, refs, f"RBAC security context for {a.service_account_id}"

        async def get_rbac_configuration_history(a: ResourceHistoryArgs):
            if ":" in a.resource_id and not a.resource_id.startswith(f"{cid}:"):
                raise ArgusAPIError(403, f"Cross-cluster RBAC history access denied (expected cluster {cid}).")
            data = await c.get_resource_history(a.resource_id, limit=a.limit)
            refs = _extract_evidence_from_payload(data, a.resource_id)
            return data, refs, f"{len(data.get('history', []))} RBAC history versions"

        async def get_rbac_findings(a: RBACFindingsArgs):
            data = await c.list_rbac_findings(
                cid,
                namespace=a.namespace,
                severity=a.severity,
                window=self._window_arg(a.window),
            )
            refs = _extract_evidence_from_payload(data, f"rbac-findings:{a.namespace or 'all'}")
            return data, refs, f"{data.get('total', 0)} RBAC findings"

        async def get_audit_events(a: AuditEventsArgs):
            data = await c.list_audit_events(
                cid,
                namespace=a.namespace,
                service_account=a.service_account,
                resource=a.resource,
                verb=a.verb,
                decision=a.decision,
                window=self._window_arg(a.window),
                limit=a.limit,
            )
            refs = _extract_evidence_from_payload(data, f"audit:{a.namespace or 'all'}")
            return data, refs, f"{len(data.get('events', []))} audit events"

        async def get_audit_collection_health(_: EmptyArgs):
            data = await c.get_status(cid)
            slim = {
                "cluster_id": data.get("cluster_id"),
                "audit": data.get("audit"),
                "inventory": data.get("inventory"),
            }
            return slim, [f"audit-health:{cid}"], f"audit={(slim.get('audit') or {}).get('status', 'unknown')}"

        specs = [
            # Network tools (19)
            ToolSpec("list_namespaces", "List active namespaces and workload/policy counts in the target cluster.", ListNamespacesArgs, list_namespaces, "network"),
            ToolSpec("list_workloads", "List logical Kubernetes workloads (with stable wl:<id> IDs and labels) in a namespace.", ListWorkloadsArgs, list_workloads, "network"),
            ToolSpec("get_workload_details", "Get workload metadata, labels, associated pods, candidate services, and traffic summary.", WorkloadIDWindowArgs, get_workload_details, "network"),
            ToolSpec("get_workload_configuration", "Get the sanitized Kubernetes controller manifest (ports, env hints, labels, selectors, serviceAccountName) for a workload.", WorkloadIDOnlyArgs, get_workload_configuration, "shared"),
            ToolSpec("get_workload_pods", "List Pods owned by a workload with container images, ports, and security contexts.", WorkloadIDOnlyArgs, get_workload_pods, "network"),
            ToolSpec("get_workload_services", "List Kubernetes Services whose selectors match the workload.", WorkloadIDOnlyArgs, get_workload_services, "network"),
            ToolSpec("get_resource_history", "Inspect historical SNAPSHOT/ADDED/MODIFIED/DELETED configuration versions for a resource ID (<cluster>:<uid>).", ResourceHistoryArgs, get_resource_history, "network"),
            ToolSpec("get_workload_anl", "Retrieve the KubeGuard-inspired Aggregated Network Log (ANL) for a workload over an observation window.", WorkloadIDWindowArgs, get_workload_anl, "network"),
            ToolSpec("get_workload_security_context", "Retrieve the complete WorkloadSecurityContext (config, pods, services, candidate policies, ANL, history, health).", WorkloadIDWindowArgs, get_workload_security_context, "network"),
            ToolSpec("get_workload_connections", "List aggregated inbound and outbound directed edges (with edge IDs) for a workload.", WorkloadIDWindowArgs, get_workload_connections, "network"),
            ToolSpec("get_workload_flows", "Retrieve bounded individual normalized Hubble flow observations for a workload when ANL detail is insufficient.", WorkloadFlowsArgs, get_workload_flows, "network"),
            ToolSpec("get_communication_graph", "Retrieve bounded Cytoscape communication graph nodes and edges for a namespace or workload.", GraphArgs, get_communication_graph, "network"),
            ToolSpec("get_edge_details", "Inspect a specific directed communication edge (edge_<id>) including drop reasons, DNS evidence, and sample flows.", EdgeDetailsArgs, get_edge_details, "network"),
            ToolSpec("get_edge_flows", "Retrieve bounded individual Hubble observations matching a specific directed edge ID.", EdgeFlowsArgs, get_edge_flows, "network"),
            ToolSpec("list_network_policies", "List existing NetworkPolicy, CiliumNetworkPolicy, and CiliumClusterwideNetworkPolicy objects in a namespace or cluster.", ListPoliciesArgs, list_network_policies, "network"),
            ToolSpec("get_network_policy", "Inspect a specific network policy specification and candidate workloads by policy ID (<cluster>:<uid>).", GetPolicyArgs, get_network_policy, "network"),
            ToolSpec("get_workload_candidate_policies", "List candidate policy associations (selector/namespace hints only) for a workload.", WorkloadIDOnlyArgs, get_workload_candidate_policies, "network"),
            ToolSpec("get_collection_health", "Inspect Hubble collection freshness, inventory sync, processing backlog, and 24h loss/interruption counters.", EmptyArgs, get_collection_health, "network"),
            ToolSpec("get_observation_coverage", "Inspect earliest/latest retained raw events, normalized flows, and 5-minute aggregated buckets.", EmptyArgs, get_observation_coverage, "network"),
            # RBAC & Audit tools (11)
            ToolSpec("get_service_account", "Get ServiceAccount identity, sanitized configuration, 3-way permission comparison, and findings.", ServiceAccountIDWindowArgs, get_service_account, "rbac"),
            ToolSpec("get_service_account_workloads", "List all workloads using a ServiceAccount and whether shared-workload ambiguity exists.", ServiceAccountIDOnlyArgs, get_service_account_workloads, "rbac"),
            ToolSpec("get_service_account_roles", "List Roles and ClusterRoles bound to a ServiceAccount including shared-role indicators.", ServiceAccountIDOnlyArgs, get_service_account_roles, "rbac"),
            ToolSpec("get_service_account_bindings", "List RoleBindings and ClusterRoleBindings granting permissions to a ServiceAccount.", ServiceAccountIDOnlyArgs, get_service_account_bindings, "rbac"),
            ToolSpec("get_granted_permissions", "Retrieve the deterministic RBAC permission inventory (rules, provenance, wildcards, sensitive resources) for a ServiceAccount.", ServiceAccountIDOnlyArgs, get_granted_permissions, "rbac"),
            ToolSpec("get_aggregated_audit_logs", "Retrieve the KubeGuard-inspired Aggregated Audit Log (AAL) with allowed/denied operations and compression stats for a ServiceAccount.", ServiceAccountIDWindowArgs, get_aggregated_audit_logs, "rbac"),
            ToolSpec("get_rbac_security_context", "Retrieve the complete RBACSecurityContext (identity, workloads, inventory, AAL, 3-way comparison, findings, audit health).", ServiceAccountIDWindowArgs, get_rbac_security_context, "rbac"),
            ToolSpec("get_rbac_configuration_history", "Inspect historical configuration versions for an RBAC Role, RoleBinding, ClusterRole, or ClusterRoleBinding (<cluster>:<uid>).", ResourceHistoryArgs, get_rbac_configuration_history, "rbac"),
            ToolSpec("get_rbac_findings", "List deterministic preliminary RBAC security findings for a namespace or cluster.", RBACFindingsArgs, get_rbac_findings, "rbac"),
            ToolSpec("get_audit_events", "Retrieve bounded individual normalized Kubernetes API audit events filtered by namespace, ServiceAccount, resource, verb, or decision.", AuditEventsArgs, get_audit_events, "rbac"),
            ToolSpec("get_audit_collection_health", "Inspect Kubernetes API audit log collection freshness, event volume, backlog, and 24h drop counters.", EmptyArgs, get_audit_collection_health, "rbac"),
        ]
        return {s.name: s for s in specs}

    @property
    def tool_names(self) -> list[str]:
        return list(self._tools.keys())

    def tool_names_for_domain(self, domain: str) -> list[str]:
        return [s.name for s in self._tools.values() if s.domain in (domain, "shared")]

    def openai_tool_definitions(self, domain: str | None = None) -> list[dict[str, Any]]:
        defs: list[dict[str, Any]] = []
        for spec in self._tools.values():
            if domain is not None and spec.domain not in (domain, "shared"):
                continue
            schema = spec.args_model.model_json_schema()
            schema.pop("title", None)
            schema["additionalProperties"] = False
            defs.append(
                {
                    "type": "function",
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": schema,
                }
            )
        return defs

    async def execute(self, tool_name: str, raw_args: dict[str, Any]) -> ToolExecutionResult:
        t0 = time.monotonic()
        spec = self._tools.get(tool_name)
        if spec is None:
            return ToolExecutionResult(
                tool_name=tool_name,
                sanitized_args={},
                status="denied",
                output_text=f"TOOL_DENIED: Tool '{tool_name}' is not in the authorized read-only Argus tool list.",
                evidence_ids=[],
                summary="Unauthorized tool rejected",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error_message=f"Tool '{tool_name}' is not permitted.",
            )

        try:
            validated = spec.args_model.model_validate(raw_args or {})
        except ValidationError as exc:
            msg = f"Invalid arguments for tool '{tool_name}': {exc.errors()[0]['msg']}"
            return ToolExecutionResult(
                tool_name=tool_name,
                sanitized_args={k: str(v)[:100] for k, v in (raw_args or {}).items()},
                status="error",
                output_text=f"TOOL_VALIDATION_ERROR: {msg}",
                evidence_ids=[],
                summary="Argument validation failed",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error_message=msg,
            )

        sanitized_args = validated.model_dump(exclude_none=True)
        try:
            payload, refs, summary = await spec.handler(validated)
            wrapped = wrap_untrusted_evidence(
                f"tool:{tool_name}",
                payload,
                max_chars=self._max_result_chars,
            )
            return ToolExecutionResult(
                tool_name=tool_name,
                sanitized_args=sanitized_args,
                status="ok",
                output_text=wrapped,
                evidence_ids=refs,
                summary=summary,
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        except ArgusAPIError as exc:
            return ToolExecutionResult(
                tool_name=tool_name,
                sanitized_args=sanitized_args,
                status="denied" if exc.status_code == 403 else "error",
                output_text=f"TOOL_ERROR (HTTP {exc.status_code}): {exc}",
                evidence_ids=[],
                summary=f"API error {exc.status_code}",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error_message=str(exc),
            )
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=tool_name,
                sanitized_args=sanitized_args,
                status="error",
                output_text=f"TOOL_ERROR: Unexpected failure ({type(exc).__name__})",
                evidence_ids=[],
                summary="Unexpected tool error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                error_message=str(exc),
            )
