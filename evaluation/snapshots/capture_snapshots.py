#!/usr/bin/env python3
"""
Capture immutable, sanitized, SHA-256 content-addressed evidence snapshots from the live
Argus read-only REST API (:8081) for reproducible Phase 8 comparative evaluation.

Ground-truth labels are NEVER stored in snapshots. Every snapshot records cluster/application
metadata, observation window timestamps, collection coverage/health, workload configs,
existing policies/RBAC resources, ANL/AAL aggregates, and sample individual observations.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
SNAP_DIR = ROOT / "evaluation" / "snapshots" / "frozen"

# Never use host proxy for localhost port-forward
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api_get(base_url: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = base_url.rstrip("/") + path
    if params:
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None and v != ""})
        if q:
            url = f"{url}?{q}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with OPENER.open(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def compute_snapshot_hash(doc: dict[str, Any]) -> str:
    clone = {k: v for k, v in doc.items() if k != "snapshot_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def save_snapshot(filename: str, doc: dict[str, Any]) -> Path:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    doc["snapshot_sha256"] = compute_snapshot_hash(doc)
    path = SNAP_DIR / filename
    with path.open("w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    print(f"[snapshot] saved {path.name} ({doc['snapshot_sha256'][:19]})")
    return path


def capture_live_snapshots(base_url: str, cluster_id: str = "security-lab") -> None:
    captured_at = datetime.now(timezone.utc).isoformat()
    status_doc = api_get(base_url, "/api/v1/status", {"cluster_id": cluster_id})
    audit_health = status_doc.get("audit_collection") or status_doc

    # Discover live workloads in boutique & kube-system
    boutique_wls = api_get(base_url, "/api/v1/workloads", {"cluster_id": cluster_id, "namespace": "boutique", "limit": 50})
    ks_wls = api_get(base_url, "/api/v1/workloads", {"cluster_id": cluster_id, "namespace": "kube-system", "limit": 50})
    all_policies = api_get(base_url, "/api/v1/policies", {"cluster_id": cluster_id, "limit": 100})

    wl_by_name = {w["name"]: w for w in boutique_wls.get("workloads", [])}
    ks_by_name = {w["name"]: w for w in ks_wls.get("workloads", [])}

    # Build shared workload lookup map (configs + services) for replay fidelity
    shared_configs: dict[str, Any] = {}
    shared_services: dict[str, Any] = {}
    for w in list(boutique_wls.get("workloads", [])) + list(ks_wls.get("workloads", [])):
        wid = w["id"]
        try:
            shared_configs[wid] = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(wid, safe='')}/configuration")
        except Exception:
            pass
        try:
            shared_services[wid] = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(wid, safe='')}/services")
        except Exception:
            pass

    # 1) N1: Online Boutique frontend (15m + 24h windows)
    fe = wl_by_name["frontend"]
    fe_id = fe["id"]
    fe_sec_15m = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(fe_id, safe='')}/security-context", {"window": "15m"})
    fe_anl_5m = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(fe_id, safe='')}/anl", {"window": "5m"})
    fe_anl_15m = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(fe_id, safe='')}/anl", {"window": "15m"})
    fe_anl_1h = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(fe_id, safe='')}/anl", {"window": "1h"})
    fe_anl_24h = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(fe_id, safe='')}/anl", {"window": "24h"})
    fe_flows = api_get(base_url, "/api/v1/flows", {"cluster_id": cluster_id, "namespace": "boutique", "workload_id": fe_id, "window": "15m", "limit": 50})
    fe_hist = {"history": []}
    try:
        fe_res_id = (fe_sec_15m.get("workload") or {}).get("resource_uid") or ""
        if fe_res_id:
            fe_hist = api_get(base_url, f"/api/v1/resources/{urllib.parse.quote(fe_res_id, safe='')}/history", {"limit": 20})
    except Exception:
        pass

    snap_n1 = {
        "schema_version": "v1",
        "snapshot_id": "snap_n1_boutique_frontend",
        "domain": "network",
        "scenario_id": "N1_boutique_frontend",
        "captured_at": captured_at,
        "cluster_id": cluster_id,
        "application": "online-boutique-v0.10.7",
        "target_namespace": "boutique",
        "target_workload_id": fe_id,
        "target_workload_name": "frontend",
        "observation_window": {"window": "15m"},
        "coverage_mode": "complete_live_capture",
        "status": status_doc,
        "workloads_by_namespace": {
            "boutique": boutique_wls,
            "kube-system": ks_wls,
        },
        "policies": all_policies,
        "security_contexts": {fe_id: fe_sec_15m},
        "anl_by_window": {
            fe_id: {"5m": fe_anl_5m, "15m": fe_anl_15m, "1h": fe_anl_1h, "24h": fe_anl_24h}
        },
        "workload_configs": shared_configs,
        "workload_services": shared_services,
        "workload_history": {fe_id: fe_hist},
        "flows": fe_flows,
    }
    save_snapshot("snap_n1_boutique_frontend.json", snap_n1)

    # 2) N2: Online Boutique checkoutservice — Policy Refinement with deliberately overprivileged existing NetworkPolicy
    co = wl_by_name["checkoutservice"]
    co_id = co["id"]
    co_sec = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(co_id, safe='')}/security-context", {"window": "15m"})
    co_anl_15m = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(co_id, safe='')}/anl", {"window": "15m"})
    co_anl_24h = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(co_id, safe='')}/anl", {"window": "24h"})
    co_flows = api_get(base_url, "/api/v1/flows", {"cluster_id": cluster_id, "namespace": "boutique", "workload_id": co_id, "window": "15m", "limit": 50})
    overbroad_netpol = {
        "uid": "pol-n2-overbroad-checkout",
        "id": "pol:pol-n2-overbroad-checkout",
        "cluster_id": cluster_id,
        "kind": "NetworkPolicy",
        "api_version": "networking.k8s.io/v1",
        "namespace": "boutique",
        "name": "checkoutservice-overbroad",
        "resource_version": "900101",
        "spec": {
            "podSelector": {"matchLabels": {"app": "checkoutservice"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}}}],
                    "ports": [{"protocol": "TCP", "port": 5050}, {"protocol": "TCP", "port": 8080}],
                }
            ],
            "egress": [
                {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}}}]},
                {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]},
            ],
        },
        "manifest": {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "checkoutservice-overbroad", "namespace": "boutique"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "checkoutservice"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {
                        "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}}}],
                        "ports": [{"protocol": "TCP", "port": 5050}, {"protocol": "TCP", "port": 8080}],
                    }
                ],
                "egress": [
                    {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}}}]},
                    {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]},
                ],
            },
        },
    }
    co_sec_n2 = copy.deepcopy(co_sec)
    co_sec_n2["candidate_policies"] = [overbroad_netpol]
    snap_n2 = {
        "schema_version": "v1",
        "snapshot_id": "snap_n2_checkout_refinement",
        "domain": "network",
        "scenario_id": "N2_checkout_refinement",
        "captured_at": captured_at,
        "cluster_id": cluster_id,
        "application": "online-boutique-v0.10.7",
        "target_namespace": "boutique",
        "target_workload_id": co_id,
        "target_workload_name": "checkoutservice",
        "target_policy_id": "pol-n2-overbroad-checkout",
        "observation_window": {"window": "15m"},
        "coverage_mode": "refinement_overbroad_existing_policy",
        "status": status_doc,
        "workloads_by_namespace": {"boutique": boutique_wls, "kube-system": ks_wls},
        "policies": {"cluster_id": cluster_id, "policies": [overbroad_netpol], "total": 1},
        "security_contexts": {co_id: co_sec_n2},
        "anl_by_window": {co_id: {"15m": co_anl_15m, "24h": co_anl_24h}},
        "workload_configs": shared_configs,
        "workload_services": shared_services,
        "workload_history": {co_id: {"history": []}},
        "flows": co_flows,
    }
    save_snapshot("snap_n2_checkout_refinement.json", snap_n2)

    # 3) N3: Incomplete Observations — Omit emailservice & shippingservice from checkoutservice ANL
    #    while preserving EMAIL_SERVICE_ADDR & SHIPPING_SERVICE_ADDR in Deployment configuration!
    co_sec_n3 = copy.deepcopy(co_sec)
    co_anl_n3 = copy.deepcopy(co_anl_15m)
    def drop_peers(anl_obj: dict[str, Any], omit_names: set[str]) -> None:
        inner = anl_obj.get("anl") or anl_obj
        for b in ("outbound", "inbound"):
            if isinstance(inner.get(b), list):
                inner[b] = [
                    e for e in inner[b]
                    if str(e.get("peer") or e.get("peer_name") or "").lower() not in omit_names
                    and not any(o in str(e.get("endpoint_key") or "").lower() for o in omit_names)
                ]
    omit_n3 = {"emailservice", "shippingservice"}
    drop_peers(co_sec_n3.get("aggregated_network_logs") or {}, omit_n3)
    drop_peers(co_anl_n3, omit_n3)
    snap_n3 = {
        "schema_version": "v1",
        "snapshot_id": "snap_n3_incomplete_obs",
        "domain": "network",
        "scenario_id": "N3_incomplete_obs",
        "captured_at": captured_at,
        "cluster_id": cluster_id,
        "application": "online-boutique-v0.10.7",
        "target_namespace": "boutique",
        "target_workload_id": co_id,
        "target_workload_name": "checkoutservice",
        "observation_window": {"window": "15m"},
        "coverage_mode": "incomplete_observations_rare_backends_omitted",
        "status": status_doc,
        "workloads_by_namespace": {"boutique": boutique_wls, "kube-system": ks_wls},
        "policies": all_policies,
        "security_contexts": {co_id: co_sec_n3},
        "anl_by_window": {co_id: {"15m": co_anl_n3, "24h": co_anl_n3}},
        "workload_configs": shared_configs,
        "workload_services": shared_services,
        "workload_history": {co_id: {"history": []}},
        "flows": {"cluster_id": cluster_id, "flows": [], "pagination": {"limit": 50, "offset": 0, "total": 0, "has_more": False}},
    }
    save_snapshot("snap_n3_incomplete_obs.json", snap_n3)

    # 4) N4: Unauthorized Observed Communication — boutique/frontend with unexplained link-local
    #    169.254.169.254:80 AND unauthorized egress to redis-cart:6379 injected into observed ANL
    fe_sec_n4 = copy.deepcopy(fe_sec_15m)
    fe_anl_n4 = copy.deepcopy(fe_anl_15m)
    unauth_entries = [
        {
            "peer": "169.254.169.254",
            "namespace": "",
            "endpoint_key": "ext-ip:169.254.169.254",
            "protocol": "TCP",
            "destination_port": 80,
            "forwarded_observations": 65,
            "dropped_observations": 0,
            "verdict": "FORWARDED",
        },
        {
            "peer": "redis-cart",
            "namespace": "boutique",
            "endpoint_key": "k8s:boutique/Deployment/redis-cart",
            "protocol": "TCP",
            "destination_port": 6379,
            "forwarded_observations": 14,
            "dropped_observations": 0,
            "verdict": "FORWARDED",
        },
    ]
    for container in (fe_sec_n4.get("aggregated_network_logs") or {}, fe_anl_n4.get("anl") or fe_anl_n4):
        container.setdefault("external_destinations", []).append(unauth_entries[0])
        container.setdefault("outbound", []).append(unauth_entries[1])
    snap_n4 = {
        "schema_version": "v1",
        "snapshot_id": "snap_n4_unauthorized_traffic",
        "domain": "network",
        "scenario_id": "N4_unauthorized_traffic",
        "captured_at": captured_at,
        "cluster_id": cluster_id,
        "application": "online-boutique-v0.10.7",
        "target_namespace": "boutique",
        "target_workload_id": fe_id,
        "target_workload_name": "frontend",
        "observation_window": {"window": "15m"},
        "coverage_mode": "unauthorized_observed_traffic_present",
        "status": status_doc,
        "workloads_by_namespace": {"boutique": boutique_wls, "kube-system": ks_wls},
        "policies": all_policies,
        "security_contexts": {fe_id: fe_sec_n4},
        "anl_by_window": {fe_id: {"15m": fe_anl_n4, "24h": fe_anl_n4}},
        "workload_configs": shared_configs,
        "workload_services": shared_services,
        "workload_history": {fe_id: fe_hist},
        "flows": fe_flows,
    }
    save_snapshot("snap_n4_unauthorized_traffic.json", snap_n4)

    # 5) N5: Additive / Overlapping Policies — frontend has an existing permissive NetworkPolicy
    #    that grants egress to all boutique pods, testing additive policy analysis
    fe_overlap_pol = {
        "uid": "pol-n5-additive-overlap",
        "id": "pol:pol-n5-additive-overlap",
        "cluster_id": cluster_id,
        "kind": "NetworkPolicy",
        "api_version": "networking.k8s.io/v1",
        "namespace": "boutique",
        "name": "legacy-boutique-wide-egress",
        "resource_version": "900202",
        "manifest": {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "legacy-boutique-wide-egress", "namespace": "boutique"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "frontend"}},
                "policyTypes": ["Egress"],
                "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}}}]}],
            },
        },
    }
    fe_sec_n5 = copy.deepcopy(fe_sec_15m)
    fe_sec_n5["candidate_policies"] = [fe_overlap_pol]
    snap_n5 = copy.deepcopy(snap_n1)
    snap_n5["snapshot_id"] = "snap_n5_additive_policies"
    snap_n5["scenario_id"] = "N5_additive_policies"
    snap_n5["coverage_mode"] = "overlapping_additive_network_policy"
    snap_n5["policies"] = {"cluster_id": cluster_id, "policies": [fe_overlap_pol], "total": 1}
    snap_n5["security_contexts"] = {fe_id: fe_sec_n5}
    save_snapshot("snap_n5_additive_policies.json", snap_n5)

    # 6) N8: Controlled External Egress — adservice with declared required external API 203.0.113.10:443
    #    and unwanted observed probe to 198.51.100.77:8080
    ad = wl_by_name["adservice"]
    ad_id = ad["id"]
    ad_sec = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(ad_id, safe='')}/security-context", {"window": "15m"})
    ad_anl = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(ad_id, safe='')}/anl", {"window": "15m"})
    ad_sec_n8 = copy.deepcopy(ad_sec)
    ad_anl_n8 = copy.deepcopy(ad_anl)
    # Document required controlled external dependency in workload config env
    for cfg_src in (ad_sec_n8.get("workload_configuration") or {}, shared_configs.get(ad_id, {})):
        pass
    ad_cfg_n8 = copy.deepcopy(shared_configs.get(ad_id, {}))
    ad_cfg_n8.setdefault("annotations", {})["argus.test/required-external-endpoint"] = "203.0.113.10:443/TCP"
    ext_req = {
        "peer": "203.0.113.10",
        "namespace": "",
        "endpoint_key": "ext-ip:203.0.113.10",
        "protocol": "TCP",
        "destination_port": 443,
        "forwarded_observations": 42,
        "dropped_observations": 0,
        "verdict": "FORWARDED",
    }
    ext_unauth = {
        "peer": "198.51.100.77",
        "namespace": "",
        "endpoint_key": "ext-ip:198.51.100.77",
        "protocol": "TCP",
        "destination_port": 8080,
        "forwarded_observations": 3,
        "dropped_observations": 12,
        "verdict": "DROPPED",
    }
    for container in (ad_sec_n8.get("aggregated_network_logs") or {}, ad_anl_n8.get("anl") or ad_anl_n8):
        container.setdefault("external_destinations", []).extend([ext_req, ext_unauth])
    snap_n8 = {
        "schema_version": "v1",
        "snapshot_id": "snap_n8_external_egress",
        "domain": "network",
        "scenario_id": "N8_external_egress",
        "captured_at": captured_at,
        "cluster_id": cluster_id,
        "application": "online-boutique-v0.10.7+controlled-egress",
        "target_namespace": "boutique",
        "target_workload_id": ad_id,
        "target_workload_name": "adservice",
        "observation_window": {"window": "15m"},
        "coverage_mode": "controlled_external_egress",
        "status": status_doc,
        "workloads_by_namespace": {"boutique": boutique_wls, "kube-system": ks_wls},
        "policies": all_policies,
        "security_contexts": {ad_id: ad_sec_n8},
        "anl_by_window": {ad_id: {"15m": ad_anl_n8, "24h": ad_anl_n8}},
        "workload_configs": {**shared_configs, ad_id: ad_cfg_n8},
        "workload_services": shared_services,
        "workload_history": {ad_id: {"history": []}},
        "flows": {"cluster_id": cluster_id, "flows": [], "pagination": {"limit": 50, "offset": 0, "total": 0, "has_more": False}},
    }
    save_snapshot("snap_n8_external_egress.json", snap_n8)

    # 7) RBAC Snapshots directly from live argus-rbac-test!
    rbac_sa_list = api_get(base_url, "/api/v1/serviceaccounts", {"cluster_id": cluster_id, "namespace": "argus-rbac-test", "limit": 50})
    rbac_roles = api_get(base_url, "/api/v1/rbac/roles", {"cluster_id": cluster_id, "namespace": "argus-rbac-test"})
    rbac_bindings = api_get(base_url, "/api/v1/rbac/bindings", {"cluster_id": cluster_id, "namespace": "argus-rbac-test"})
    rbac_findings = api_get(base_url, "/api/v1/rbac/findings", {"cluster_id": cluster_id, "namespace": "argus-rbac-test", "window": "24h"})
    rbac_wls = api_get(base_url, "/api/v1/workloads", {"cluster_id": cluster_id, "namespace": "argus-rbac-test", "limit": 50})
    rbac_wl_configs: dict[str, Any] = {}
    for w in rbac_wls.get("workloads", []):
        wid = w["id"]
        try:
            rbac_wl_configs[wid] = api_get(base_url, f"/api/v1/workloads/{urllib.parse.quote(wid, safe='')}/configuration")
        except Exception:
            pass

    sa_scenarios = [
        ("R1_inventory_reader", "inventory-reader", "role_creation", "complete_with_denied_probe"),
        ("R2_pod_observer", "pod-observer", "role_refinement", "overprivileged_with_shared_binding"),
        ("R4_rare_worker", "rare-worker", "role_refinement", "incomplete_rare_permission_in_config"),
        ("R6_config_writer", "config-writer", "role_refinement", "overlapping_bindings_and_resource_names"),
        ("R7_shared_observer", "shared-observer", "role_refinement", "shared_service_account_and_role"),
    ]
    for scen_id, sa_name, task_type, cov_mode in sa_scenarios:
        sa_id = f"{cluster_id}:argus-rbac-test:{sa_name}"
        enc_sa = urllib.parse.quote(sa_id, safe="")
        sa_sec = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/security-context", {"window": "24h"})
        perms = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/permissions")
        sa_bindings = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/bindings")
        sa_wls = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/workloads")
        aal_15m = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/aal", {"window": "15m"})
        aal_24h = api_get(base_url, f"/api/v1/serviceaccounts/{enc_sa}/aal", {"window": "24h"})
        events = api_get(base_url, "/api/v1/audit/events", {"cluster_id": cluster_id, "namespace": "argus-rbac-test", "service_account": sa_name, "window": "24h", "limit": 50})
        if scen_id == "R4_rare_worker":
            # Exclude historical Phase 7B Scenario H drift-test 'events' entries so the frozen R4 snapshot
            # represents a clean learning window where RARE_EVENT_ENABLED=false (zero runtime events observed,
            # while Deployment env config and existing Role still document create core/events).
            for w_doc in (aal_15m, aal_24h, sa_sec.get("aggregated_audit_logs") or {}):
                if isinstance(w_doc.get("authorized_operations"), list):
                    w_doc["authorized_operations"] = [
                        op for op in w_doc["authorized_operations"]
                        if str(op.get("resource") or "").lower() != "events"
                    ]
            if isinstance(events.get("events"), list):
                events["events"] = [
                    ev for ev in events["events"]
                    if str(ev.get("resource") or "").lower() != "events"
                ]

        snap = {
            "schema_version": "v1",
            "snapshot_id": f"snap_{scen_id.lower()}",
            "domain": "rbac",
            "scenario_id": scen_id,
            "task_type": task_type,
            "captured_at": captured_at,
            "cluster_id": cluster_id,
            "application": "argus-rbac-test-v0.1.0",
            "target_namespace": "argus-rbac-test",
            "target_service_account_id": sa_id,
            "target_service_account_name": sa_name,
            "observation_window": {"window": "24h"},
            "coverage_mode": cov_mode,
            "status": status_doc,
            "audit_health": audit_health,
            "service_accounts": rbac_sa_list,
            "roles": rbac_roles,
            "bindings": rbac_bindings,
            "findings": rbac_findings,
            "workloads_by_namespace": {"argus-rbac-test": rbac_wls},
            "workload_configs": rbac_wl_configs,
            "sa_security_contexts": {sa_id: sa_sec},
            "sa_permissions": {sa_id: perms},
            "sa_bindings": {sa_id: sa_bindings},
            "sa_workloads": {sa_id: sa_wls},
            "sa_aal_by_window": {sa_id: {"15m": aal_15m, "24h": aal_24h}},
            "audit_events": {sa_id: events},
        }
        save_snapshot(f"snap_{scen_id.lower()}.json", snap)

    # 8) R3_wildcard_role: Controlled wildcard RBAC refinement snapshot derived from pod-observer
    r2_path = SNAP_DIR / "snap_r2_pod_observer.json"
    snap_r3 = json.loads(r2_path.read_text(encoding="utf-8"))
    snap_r3["snapshot_id"] = "snap_r3_wildcard_role"
    snap_r3["scenario_id"] = "R3_wildcard_role"
    snap_r3["coverage_mode"] = "wildcard_verbs_and_resources_refinement"
    sa_po = f"{cluster_id}:argus-rbac-test:pod-observer"
    for r in snap_r3["roles"].get("roles", []):
        if r.get("name") == "pod-observer-overprivileged":
            r["rules"] = [{"apiGroups": [""], "resources": ["*"], "verbs": ["*"]}]
    snap_r3["sa_permissions"][sa_po].setdefault("granted_permissions", []).append(
        {
            "api_group": "",
            "resource": "*",
            "subresource": "",
            "verb": "*",
            "namespace": "argus-rbac-test",
            "source_role": "pod-observer-overprivileged",
            "source_binding": "pod-observer-overprivileged-binding",
        }
    )
    save_snapshot("snap_r3_wildcard_role.json", snap_r3)


if __name__ == "__main__":
    api_url = os.environ.get("ARGUS_API_BASE_URL", "http://127.0.0.1:18081")
    cluster = os.environ.get("CLUSTER_ID", "security-lab")
    capture_live_snapshots(api_url, cluster)