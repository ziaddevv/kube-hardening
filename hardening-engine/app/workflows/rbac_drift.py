from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.schemas.models import (
    CreateRBACBaselineRequest,
    RBACBaselineRecord,
    RBACDriftCheckRequest,
    RBACDriftEventRecord,
)
from app.services.argus_client import ArgusAPIClient
from app.storage.repository import AIRepository
from app.validation.rbac_validator import SENSITIVE_RESOURCES


def _parse_ts(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(val.replace("Z", "+00:00"))


def _op_key(op: dict[str, Any]) -> tuple[str, str, str, str, str, str]:
    return (
        str(op.get("service_account_id") or ""),
        str(op.get("api_group") or ""),
        str(op.get("resource") or "").lower(),
        str(op.get("subresource") or "").lower(),
        str(op.get("verb") or "").lower(),
        str(op.get("target_namespace") or op.get("namespace") or ""),
    )


def _perm_key(p: dict[str, Any]) -> tuple[str, str, str, str, str, str]:
    return (
        str(p.get("service_account_id") or ""),
        str(p.get("api_group") or ""),
        str(p.get("resource") or "").lower(),
        str(p.get("subresource") or "").lower(),
        str(p.get("verb") or "").lower(),
        str(p.get("scope") or p.get("namespace") or ""),
    )


def _flatten_aal_ops(aal: dict[str, Any], sid: str, sname: str, default_ns: str, shared_ambig: bool) -> list[dict[str, Any]]:
    """Normalize both Go API AggregatedAuditLog (authorized_operations/denied_operations/other_operations)
    and compact test fixtures (operations) into a unified list."""
    out: list[dict[str, Any]] = []
    if isinstance(aal.get("operations"), list):
        for op in aal["operations"]:
            out.append(
                {
                    "service_account_id": sid,
                    "service_account_name": sname,
                    "api_group": str(op.get("api_group") or ""),
                    "resource": str(op.get("resource") or ""),
                    "subresource": str(op.get("subresource") or ""),
                    "verb": str(op.get("verb") or ""),
                    "target_namespace": str(op.get("target_namespace") or op.get("namespace") or default_ns),
                    "authorization_decision": str(op.get("authorization_decision") or "unknown"),
                    "event_count": int(op.get("event_count") or op.get("authorized_count") or 0),
                    "allowed_count": int(op.get("allowed_count") or op.get("authorized_count") or 0),
                    "denied_count": int(op.get("denied_count") or 0),
                    "resource_name": str(op.get("resource_name") or ""),
                    "shared_workload_ambiguity": shared_ambig,
                }
            )
    for bucket, default_dec in (
        ("authorized_operations", "allowed"),
        ("denied_operations", "denied"),
        ("other_operations", "unknown"),
    ):
        for op in aal.get(bucket) or []:
            auth_cnt = int(op.get("authorized_count") or 0)
            den_cnt = int(op.get("denied_count") or 0)
            out.append(
                {
                    "service_account_id": sid,
                    "service_account_name": sname,
                    "api_group": str(op.get("api_group") or ""),
                    "resource": str(op.get("resource") or ""),
                    "subresource": str(op.get("subresource") or ""),
                    "verb": str(op.get("verb") or ""),
                    "target_namespace": str(op.get("target_namespace") or default_ns),
                    "authorization_decision": default_dec,
                    "event_count": auth_cnt + den_cnt + int(op.get("unknown_count") or 0),
                    "allowed_count": auth_cnt,
                    "denied_count": den_cnt,
                    "resource_name": str(op.get("resource_name") or ""),
                    "shared_workload_ambiguity": shared_ambig,
                }
            )
    return out


async def _collect_rbac_snapshot(
    *,
    argus_client: ArgusAPIClient,
    cluster_id: str,
    scope_type: str,
    namespace: str,
    service_account_id: str | None,
    window: Any,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, str],
    dict[str, Any],
    str | None,
    datetime,
    datetime,
]:
    """Collect observed AAL operations, granted permissions, role/binding resourceVersions,
    and audit coverage for a ServiceAccount or namespace."""
    sa_ids: list[tuple[str, str]] = []  # (sa_id, sa_name)
    sa_name_out: str | None = None

    if scope_type == "service_account":
        if not service_account_id:
            raise ValueError("service_account_id is required when scope_type is 'service_account'")
        sa_detail = await argus_client.get_service_account(service_account_id, window)
        sa_obj = sa_detail.get("service_account") or {}
        resolved_id = str(sa_obj.get("id") or service_account_id)
        sa_name_out = str(sa_obj.get("name") or service_account_id.split(":")[-1])
        sa_ids.append((resolved_id, sa_name_out))
    else:
        listing = await argus_client.list_service_accounts(cluster_id, namespace=namespace, window=window, limit=100)
        for sa in listing.get("service_accounts") or []:
            sid = str(sa.get("id") or "")
            sname = str(sa.get("name") or "")
            if sid:
                sa_ids.append((sid, sname))

    observed_ops: list[dict[str, Any]] = []
    granted_perms: list[dict[str, Any]] = []
    versions: dict[str, str] = {}
    win_start: datetime | None = None
    win_end: datetime | None = None

    for sid, sname in sa_ids:
        try:
            ctx = await argus_client.get_service_account_security_context(sid, window)
        except Exception:
            continue
        aal = ctx.get("aggregated_audit_logs") or {}
        if win_start is None and aal.get("window_start"):
            win_start = _parse_ts(aal.get("window_start"))
        if win_end is None and aal.get("window_end"):
            win_end = _parse_ts(aal.get("window_end"))

        shared_ambig = bool((ctx.get("identity") or {}).get("shared_workload_ambiguity"))
        observed_ops.extend(_flatten_aal_ops(aal, sid, sname, namespace, shared_ambig))

        inv = ctx.get("permission_inventory") or {}
        for p in inv.get("granted_permissions") or []:
            sources = p.get("sources") or []
            first_src = sources[0] if isinstance(sources, list) and sources else {}
            res_name = str(p.get("resource") or "")
            sub_name = str(p.get("subresource") or "")
            full_res = f"{res_name}/{sub_name}" if sub_name and "/" not in res_name else res_name
            ns_scope = str(p.get("namespace_scope") if "namespace_scope" in p else p.get("namespace") or "")
            granted_perms.append(
                {
                    "service_account_id": sid,
                    "service_account_name": sname,
                    "api_group": str(p.get("api_group") or ""),
                    "resource": res_name,
                    "subresource": sub_name,
                    "verb": str(p.get("verb") or ""),
                    "scope": "cluster" if ns_scope == "" and p.get("scope") != "namespace" else "namespace",
                    "namespace": ns_scope or namespace,
                    "source_role": str(p.get("source_role") or first_src.get("role_name") or ""),
                    "source_role_kind": str(p.get("source_role_kind") or first_src.get("role_kind") or ""),
                    "source_binding": str(p.get("source_binding") or first_src.get("binding_name") or ""),
                    "source_binding_kind": str(p.get("source_binding_kind") or first_src.get("binding_kind") or ""),
                    "is_wildcard": bool(p.get("is_wildcard") or p.get("has_wildcard")),
                    "is_sensitive": bool(p.get("is_sensitive") or full_res.lower() in SENSITIVE_RESOURCES),
                }
            )
        for r in inv.get("roles") or []:
            rid = str(r.get("id") or r.get("name") or "")
            rv = str(r.get("resource_version") or len(r.get("rules") or []))
            if rid:
                versions[f"role:{rid}"] = rv
        for b in inv.get("bindings") or []:
            bid = str(b.get("id") or b.get("name") or "")
            rv = str(b.get("resource_version") or (b.get("role_ref") or {}).get("name") or "")
            if bid:
                versions[f"binding:{bid}"] = rv

    status_data = await argus_client.get_status(cluster_id)
    audit_health = status_data.get("audit") or {}
    coverage = {
        "audit_status": audit_health.get("status", "unknown"),
        "audit_dropped_24h": int(audit_health.get("audit_dropped_24h") or 0),
        "seconds_since_last_audit": audit_health.get("seconds_since_last_audit"),
        "service_account_count": len(sa_ids),
        "observed_operation_count": len(observed_ops),
        "granted_permission_count": len(granted_perms),
    }

    now = datetime.now(timezone.utc)
    return (
        observed_ops,
        granted_perms,
        versions,
        coverage,
        sa_name_out,
        win_start or now,
        win_end or now,
    )


async def create_rbac_baseline(
    *,
    req: CreateRBACBaselineRequest,
    argus_client: ArgusAPIClient,
    repo: AIRepository,
) -> RBACBaselineRecord:
    """Capture an explicit deterministic RBAC baseline (runtime AAL + granted permissions + RBAC versions)."""
    ops, perms, versions, coverage, sa_name, obs_start, obs_end = await _collect_rbac_snapshot(
        argus_client=argus_client,
        cluster_id=req.cluster_id,
        scope_type=req.scope_type,
        namespace=req.namespace,
        service_account_id=req.service_account_id,
        window=req.observation_window,
    )
    baseline = RBACBaselineRecord(
        baseline_id=f"rbase_{uuid.uuid4().hex[:12]}",
        cluster_id=req.cluster_id,
        scope_type=req.scope_type,
        namespace=req.namespace,
        service_account_id=req.service_account_id,
        service_account_name=sa_name,
        observation_start=obs_start,
        observation_end=obs_end,
        observed_operations=ops,
        granted_permissions=perms,
        role_binding_versions=versions,
        audit_coverage=coverage,
        notes=req.notes,
        created_at=datetime.now(timezone.utc),
    )
    repo.save_rbac_baseline(baseline)
    return baseline


def compute_deterministic_rbac_drift(
    *,
    baseline: RBACBaselineRecord,
    current_operations: list[dict[str, Any]],
    current_permissions: list[dict[str, Any]],
    current_versions: dict[str, str],
    current_coverage: dict[str, Any],
    comparison_start: datetime,
    comparison_end: datetime,
) -> list[RBACDriftEventRecord]:
    """Pure deterministic set comparison detecting:
    1. Runtime permission usage drift (new API operations, subresources, cross-namespace access, denied requests).
    2. RBAC configuration drift (new bindings, expanded rules, new wildcards, new sensitive resource grants).
    Never uses an LLM for set comparison."""
    now = datetime.now(timezone.utc)
    events: list[RBACDriftEventRecord] = []

    global_flags: list[str] = []
    if current_coverage.get("audit_status") not in ("active", "ok"):
        global_flags.append(f"Audit log collection status is '{current_coverage.get('audit_status')}'.")
    if int(current_coverage.get("audit_dropped_24h") or 0) > 0:
        global_flags.append("Audit log drop counter was non-zero in the last 24h.")

    # ---- 1. Runtime Permission Usage Drift ----
    base_ops: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {
        _op_key(op): op for op in baseline.observed_operations
    }
    base_resources_by_sa: dict[str, set[str]] = {}
    for op in baseline.observed_operations:
        sid = str(op.get("service_account_id") or "")
        base_resources_by_sa.setdefault(sid, set()).add(str(op.get("resource") or "").lower())

    for op in current_operations:
        key = _op_key(op)
        sid, ag, res, sub, verb, target_ns = key
        decision = str(op.get("authorization_decision") or "unknown").lower()
        prev = base_ops.get(key)

        drift_type: str | None = None
        if prev is None:
            if decision == "denied" or int(op.get("denied_count") or 0) > 0:
                drift_type = "new_denied_request"
            elif target_ns and target_ns != baseline.namespace:
                drift_type = "new_cross_namespace_access"
            elif sub:
                drift_type = "new_subresource_access"
            elif res not in base_resources_by_sa.get(sid, set()):
                drift_type = "new_resource_access"
            else:
                drift_type = "new_api_operation"
        else:
            prev_denied = int(prev.get("denied_count") or 0)
            cur_denied = int(op.get("denied_count") or 0)
            if prev_denied == 0 and cur_denied > 0:
                drift_type = "new_denied_request"

        if drift_type is None:
            continue

        flags = list(global_flags)
        if op.get("shared_workload_ambiguity"):
            flags.append("ServiceAccount is shared by multiple workloads; exact originating workload cannot be proven from audit identity alone.")

        events.append(
            RBACDriftEventRecord(
                drift_event_id=f"rdrift_{uuid.uuid4().hex[:12]}",
                baseline_id=baseline.baseline_id,
                cluster_id=baseline.cluster_id,
                namespace=baseline.namespace,
                service_account_id=sid,
                service_account_name=str(op.get("service_account_name") or sid.split(":")[-1]),
                comparison_start=comparison_start,
                comparison_end=comparison_end,
                drift_category="runtime_permission_usage",
                drift_type=drift_type,
                api_group=ag,
                resource=res,
                subresource=sub,
                verb=verb,
                target_namespace=target_ns,
                authorization_decision=decision,
                baseline_state=prev,
                current_state=op,
                misleading_flags=flags,
                investigation_status="uninvestigated",
                detected_at=now,
                updated_at=now,
            )
        )

    # ---- 2. RBAC Configuration Drift ----
    base_perms: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {
        _perm_key(p): p for p in baseline.granted_permissions
    }
    base_bindings = {
        (str(p.get("service_account_id") or ""), str(p.get("source_binding") or ""))
        for p in baseline.granted_permissions
        if p.get("source_binding")
    }

    for p in current_permissions:
        pkey = _perm_key(p)
        if pkey in base_perms:
            continue
        sid, ag, res, sub, verb, scope = pkey
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        binding_name = str(p.get("source_binding") or "")
        binding_kind = str(p.get("source_binding_kind") or "")

        if p.get("is_wildcard") or ag == "*" or res == "*" or verb == "*":
            drift_type = "new_wildcard_permission"
        elif binding_kind == "ClusterRoleBinding" and (sid, binding_name) not in base_bindings:
            drift_type = "new_cluster_role_binding"
        elif p.get("is_sensitive") or full_res in SENSITIVE_RESOURCES:
            drift_type = "new_sensitive_resource_access"
        elif binding_name and (sid, binding_name) not in base_bindings:
            drift_type = "new_role_binding"
        else:
            drift_type = "role_rules_expanded"

        flags = list(global_flags)
        if any(
            k.startswith("role:") and baseline.role_binding_versions.get(k) != v
            for k, v in current_versions.items()
        ):
            flags.append("Underlying Role/ClusterRole resourceVersion changed since baseline capture.")

        events.append(
            RBACDriftEventRecord(
                drift_event_id=f"rdrift_{uuid.uuid4().hex[:12]}",
                baseline_id=baseline.baseline_id,
                cluster_id=baseline.cluster_id,
                namespace=baseline.namespace,
                service_account_id=sid,
                service_account_name=str(p.get("service_account_name") or sid.split(":")[-1]),
                comparison_start=comparison_start,
                comparison_end=comparison_end,
                drift_category="rbac_configuration",
                drift_type=drift_type,
                api_group=ag,
                resource=res,
                subresource=sub,
                verb=verb,
                target_namespace=str(p.get("namespace") or baseline.namespace),
                authorization_decision="granted",
                baseline_state=None,
                current_state=p,
                misleading_flags=flags,
                investigation_status="uninvestigated",
                detected_at=now,
                updated_at=now,
            )
        )

    return events


async def run_rbac_drift_check(
    *,
    req: RBACDriftCheckRequest,
    argus_client: ArgusAPIClient,
    repo: AIRepository,
) -> list[RBACDriftEventRecord]:
    baseline = repo.get_rbac_baseline(req.baseline_id)
    if baseline is None:
        raise LookupError(f"RBAC baseline '{req.baseline_id}' not found")

    ops, perms, versions, coverage, _, comp_start, comp_end = await _collect_rbac_snapshot(
        argus_client=argus_client,
        cluster_id=baseline.cluster_id,
        scope_type=baseline.scope_type,
        namespace=baseline.namespace,
        service_account_id=baseline.service_account_id,
        window=req.observation_window,
    )
    events = compute_deterministic_rbac_drift(
        baseline=baseline,
        current_operations=ops,
        current_permissions=perms,
        current_versions=versions,
        current_coverage=coverage,
        comparison_start=comp_start,
        comparison_end=comp_end,
    )
    repo.save_rbac_drift_events(events)
    return events
