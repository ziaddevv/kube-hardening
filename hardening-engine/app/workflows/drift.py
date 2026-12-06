from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.schemas.models import (
    BaselineRecord,
    CreateBaselineRequest,
    DriftCheckRequest,
    DriftEventRecord,
)
from app.services.argus_client import ArgusAPIClient
from app.storage.repository import AIRepository


def _edge_tuple_key(edge: dict[str, Any]) -> tuple[str, str, str, int | None]:
    port = edge.get("destination_port")
    return (
        str(edge.get("source") or ""),
        str(edge.get("target") or ""),
        str(edge.get("protocol") or "").upper(),
        int(port) if port is not None else None,
    )


def _pair_key(edge: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(edge.get("source") or ""),
        str(edge.get("target") or ""),
        str(edge.get("protocol") or "").upper(),
    )


def _parse_ts(val: str | None) -> datetime:
    if not val:
        return datetime.now(timezone.utc)
    return datetime.fromisoformat(val.replace("Z", "+00:00"))


def _summarize_edge(edge: dict[str, Any]) -> dict[str, Any]:
    return {
        "edge_id": edge.get("id"),
        "source": edge.get("source"),
        "target": edge.get("target"),
        "protocol": edge.get("protocol"),
        "destination_port": edge.get("destination_port"),
        "forwarded_observations": int(edge.get("forwarded_observations") or 0),
        "dropped_observations": int(edge.get("dropped_observations") or 0),
        "drop_reasons": edge.get("drop_reasons") or {},
        "is_external": bool(edge.get("is_external")),
        "cross_namespace": bool(edge.get("cross_namespace")),
        "has_uncertain_origin": bool(edge.get("has_uncertain_origin")),
        "first_seen": edge.get("first_seen"),
        "last_seen": edge.get("last_seen"),
    }


async def create_communication_baseline(
    *,
    req: CreateBaselineRequest,
    argus_client: ArgusAPIClient,
    repo: AIRepository,
) -> BaselineRecord:
    """Capture an explicit, deterministic observation baseline for a workload or namespace."""
    workload_name: str | None = None
    config_versions: dict[str, str] = {}

    if req.scope_type == "workload":
        if not req.workload_id:
            raise ValueError("workload_id is required when scope_type is 'workload'")
        wl_detail = await argus_client.get_workload_details(req.workload_id, req.observation_window)
        wl = wl_detail.get("workload") or {}
        workload_name = wl.get("name")
        if wl.get("controller_uid"):
            try:
                cfg = await argus_client.get_workload_configuration(req.workload_id)
                rv = (cfg.get("resource") or {}).get("resource_version")
                if rv:
                    config_versions[req.workload_id] = str(rv)
            except Exception:
                pass
    else:
        wls = await argus_client.list_workloads(req.cluster_id, namespace=req.namespace, limit=50)
        for wl in wls.get("workloads") or []:
            wid = wl.get("id")
            if wid and wl.get("controller_uid"):
                config_versions[str(wid)] = str(wl.get("controller_uid"))

    graph = await argus_client.get_communication_graph(
        req.cluster_id,
        namespace=req.namespace,
        workload=workload_name,
        window=req.observation_window,
        include_external=True,
        include_infrastructure=True,
        include_dropped=True,
    )
    meta = graph.get("metadata") or {}
    obs_win = meta.get("observation_window") or {}

    relationships = [_summarize_edge(e) for e in graph.get("edges") or []]
    baseline = BaselineRecord(
        baseline_id=f"base_{uuid.uuid4().hex[:12]}",
        cluster_id=req.cluster_id,
        scope_type=req.scope_type,
        namespace=req.namespace,
        workload_id=req.workload_id,
        workload_name=workload_name,
        observation_start=_parse_ts(obs_win.get("start")),
        observation_end=_parse_ts(obs_win.get("end")),
        window_resolution=str(obs_win.get("resolution") or "unknown"),
        relationships=relationships,
        config_versions=config_versions,
        collection_coverage={
            "collection_health": meta.get("collection_health") or {},
            "truncated": bool(meta.get("truncated")),
            "node_count": int(meta.get("node_count") or 0),
            "edge_count": int(meta.get("edge_count") or 0),
        },
        notes=req.notes,
        created_at=datetime.now(timezone.utc),
    )
    repo.save_baseline(baseline)
    return baseline


def compute_deterministic_drift(
    *,
    baseline: BaselineRecord,
    current_graph: dict[str, Any],
    current_config_versions: dict[str, str],
    workload_id_by_key: dict[str, tuple[str, str]],
) -> list[DriftEventRecord]:
    """Pure deterministic set comparison between a stored baseline and a current graph snapshot.
    Never uses an LLM for set comparison. Flags potentially misleading diffs caused by
    incomplete coverage, coarse buckets, workload config changes, or unresolved identities."""
    meta = current_graph.get("metadata") or {}
    obs_win = meta.get("observation_window") or {}
    comp_start = _parse_ts(obs_win.get("start"))
    comp_end = _parse_ts(obs_win.get("end"))

    base_by_tuple: dict[tuple[str, str, str, int | None], dict[str, Any]] = {}
    base_pairs: set[tuple[str, str, str]] = set()
    for rel in baseline.relationships:
        base_by_tuple[_edge_tuple_key(rel)] = rel
        base_pairs.add(_pair_key(rel))

    global_misleading: list[str] = []
    cur_res = str(obs_win.get("resolution") or "unknown")
    if cur_res != "exact_flows" or baseline.window_resolution != "exact_flows":
        global_misleading.append(
            f"Window resolution mismatch or coarse buckets (baseline={baseline.window_resolution}, current={cur_res})."
        )
    if bool(meta.get("truncated")) or bool((baseline.collection_coverage or {}).get("truncated")):
        global_misleading.append("Graph truncation occurred in baseline or comparison window.")
    health = meta.get("collection_health") or {}
    if (
        int(health.get("hubble_stream_interruptions") or 0) > 0
        or int(health.get("hubble_lost_events") or 0) > 0
        or int(health.get("collector_dropped_events") or 0) > 0
    ):
        global_misleading.append("Telemetry interruptions or lost events recorded in comparison window.")

    config_changed_ids = {
        wid
        for wid, rv in current_config_versions.items()
        if wid in baseline.config_versions and baseline.config_versions[wid] != rv
    }

    now = datetime.now(timezone.utc)
    events: list[DriftEventRecord] = []

    for edge in current_graph.get("edges") or []:
        tkey = _edge_tuple_key(edge)
        src, dst, proto, port = tkey
        cur_sum = _summarize_edge(edge)
        prev = base_by_tuple.get(tkey)

        drift_type: str | None = None
        if prev is None:
            if cur_sum["dropped_observations"] > 0 and cur_sum["forwarded_observations"] == 0:
                drift_type = "new_dropped_communication"
            elif cur_sum["is_external"]:
                drift_type = "new_external_communication"
            elif _pair_key(edge) in base_pairs:
                drift_type = "new_destination_port"
            else:
                drift_type = "new_internal_communication"
        else:
            prev_had_drops = int(prev.get("dropped_observations") or 0) > 0
            cur_has_drops = cur_sum["dropped_observations"] > 0
            prev_had_fwd = int(prev.get("forwarded_observations") or 0) > 0
            cur_has_fwd = cur_sum["forwarded_observations"] > 0
            if (not prev_had_drops and cur_has_drops) or (not prev_had_fwd and cur_has_fwd):
                drift_type = "changed_verdict"

        if drift_type is None:
            continue

        # Identify associated workload ID/name
        wl_id = baseline.workload_id
        wl_name = baseline.workload_name
        if src in workload_id_by_key:
            wl_id, wl_name = workload_id_by_key[src]
        elif dst in workload_id_by_key:
            wl_id, wl_name = workload_id_by_key[dst]

        flags = list(global_misleading)
        if cur_sum["has_uncertain_origin"]:
            flags.append("Source or destination identity is unresolved or ambiguous.")
        if wl_id and wl_id in config_changed_ids:
            if drift_type == "new_internal_communication":
                drift_type = "post_config_change_communication"
            flags.append(f"Workload configuration changed since baseline creation (workload {wl_id}).")

        events.append(
            DriftEventRecord(
                drift_event_id=f"drift_{uuid.uuid4().hex[:12]}",
                baseline_id=baseline.baseline_id,
                cluster_id=baseline.cluster_id,
                namespace=baseline.namespace,
                workload_id=wl_id,
                workload_name=wl_name,
                comparison_start=comp_start,
                comparison_end=comp_end,
                drift_type=drift_type,
                src_endpoint_key=src,
                dst_endpoint_key=dst,
                protocol=proto,
                destination_port=port,
                verdict_summary={
                    "baseline_forwarded": int(prev.get("forwarded_observations") or 0) if prev else 0,
                    "baseline_dropped": int(prev.get("dropped_observations") or 0) if prev else 0,
                    "current_forwarded": cur_sum["forwarded_observations"],
                    "current_dropped": cur_sum["dropped_observations"],
                    "current_drop_reasons": cur_sum["drop_reasons"],
                },
                baseline_observation=prev,
                current_observation=cur_sum,
                misleading_flags=flags,
                investigation_status="uninvestigated",
                detected_at=now,
                updated_at=now,
            )
        )

    return events


async def run_drift_check(
    *,
    req: DriftCheckRequest,
    argus_client: ArgusAPIClient,
    repo: AIRepository,
) -> list[DriftEventRecord]:
    baseline = repo.get_baseline(req.baseline_id)
    if baseline is None:
        raise LookupError(f"Baseline '{req.baseline_id}' not found")

    graph = await argus_client.get_communication_graph(
        baseline.cluster_id,
        namespace=baseline.namespace,
        workload=baseline.workload_name,
        window=req.observation_window,
        include_external=True,
        include_infrastructure=True,
        include_dropped=True,
    )

    workload_id_by_key: dict[str, tuple[str, str]] = {}
    for node in graph.get("nodes") or []:
        if node.get("id") and node.get("workload_id"):
            workload_id_by_key[str(node["id"])] = (str(node["workload_id"]), str(node.get("name") or ""))

    current_versions: dict[str, str] = {}
    if baseline.scope_type == "workload" and baseline.workload_id:
        try:
            cfg = await argus_client.get_workload_configuration(baseline.workload_id)
            rv = (cfg.get("resource") or {}).get("resource_version")
            if rv:
                current_versions[baseline.workload_id] = str(rv)
        except Exception:
            pass
    else:
        wls = await argus_client.list_workloads(baseline.cluster_id, namespace=baseline.namespace, limit=50)
        for wl in wls.get("workloads") or []:
            if wl.get("id") and wl.get("controller_uid"):
                current_versions[str(wl["id"])] = str(wl["controller_uid"])

    events = compute_deterministic_drift(
        baseline=baseline,
        current_graph=graph,
        current_config_versions=current_versions,
        workload_id_by_key=workload_id_by_key,
    )
    repo.save_drift_events(events)
    return events
