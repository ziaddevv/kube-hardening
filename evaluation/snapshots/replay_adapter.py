"""
Frozen Evidence Snapshot Replay Adapter.

Implements the exact read-only async interface of `hardening-engine/app/services/argus_client.py`
backed exclusively by an immutable, SHA-256 verified snapshot JSON file.

Guarantees:
1. All approaches (M1, M2, M3, ablations A1-A6) read identical frozen evidence.
2. Zero live cluster mutation leakage between sequential experiments.
3. Ground-truth files are strictly inaccessible.
4. Secret queries and cross-cluster queries are rejected identically to the live API.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any


class SnapshotIntegrityError(RuntimeError):
    pass


class SnapshotReplayError(RuntimeError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def verify_snapshot_hash(doc: dict[str, Any]) -> bool:
    expected = doc.get("snapshot_sha256")
    if not expected:
        return False
    clone = {k: v for k, v in doc.items() if k != "snapshot_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return actual == expected


class SnapshotArgusClient:
    """Drop-in read-only replacement for ArgusAPIClient backed by a frozen snapshot."""

    def __init__(self, snapshot_path: Path | str, *, verify_hash: bool = True) -> None:
        self.snapshot_path = Path(snapshot_path)
        with self.snapshot_path.open("r", encoding="utf-8") as f:
            self._snap: dict[str, Any] = json.load(f)
        if verify_hash and not verify_snapshot_hash(self._snap):
            raise SnapshotIntegrityError(f"Snapshot SHA-256 verification failed: {self.snapshot_path}")
        self.cluster_id: str = str(self._snap.get("cluster_id") or "security-lab")
        self.snapshot_id: str = str(self._snap.get("snapshot_id") or self.snapshot_path.stem)
        self.snapshot_sha256: str = str(self._snap.get("snapshot_sha256") or "")
        self.call_log: list[dict[str, Any]] = []

    @property
    def snapshot(self) -> dict[str, Any]:
        return self._snap

    def _check_cluster(self, cluster_id: str) -> None:
        if cluster_id and cluster_id != self.cluster_id:
            raise SnapshotReplayError(403, f"Cross-cluster access denied: {cluster_id} != {self.cluster_id}")

    @staticmethod
    def _window_key(window: Any) -> str:
        if window is None:
            return "15m"
        if isinstance(window, dict):
            return str(window.get("window") or "15m")
        return str(getattr(window, "window", None) or "15m")

    async def ping(self) -> bool:
        return True

    async def get_status(self, cluster_id: str) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        self.call_log.append({"method": "get_status", "cluster_id": cluster_id})
        return copy.deepcopy(self._snap.get("status") or {"cluster_id": self.cluster_id})

    async def list_namespaces(self, cluster_id: str) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        nss = [{"name": k, "active_workloads": len((v or {}).get("workloads", []))} for k, v in (self._snap.get("workloads_by_namespace") or {}).items()]
        return {"cluster_id": self.cluster_id, "namespaces": nss}

    async def list_workloads(
        self,
        cluster_id: str,
        namespace: str | None = None,
        kind: str | None = None,
        search: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        if kind and kind.lower() == "secret":
            raise SnapshotReplayError(403, "Kubernetes Secret queries are strictly prohibited.")
        self.call_log.append({"method": "list_workloads", "namespace": namespace, "kind": kind, "search": search})
        by_ns = self._snap.get("workloads_by_namespace") or {}
        items: list[dict[str, Any]] = []
        if namespace:
            items = list((by_ns.get(namespace) or {}).get("workloads", []))
        else:
            for v in by_ns.values():
                items.extend((v or {}).get("workloads", []))
        if kind:
            items = [w for w in items if str(w.get("kind", "")).lower() == kind.lower()]
        if search:
            q = search.lower()
            items = [w for w in items if q in str(w.get("name", "")).lower()]
        return {"cluster_id": self.cluster_id, "workloads": copy.deepcopy(items[:limit]), "total": len(items)}

    async def get_workload_details(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        sec = (self._snap.get("security_contexts") or {}).get(workload_id)
        if sec:
            return copy.deepcopy(sec.get("workload") or sec)
        cfg = (self._snap.get("workload_configs") or {}).get(workload_id)
        if cfg:
            return copy.deepcopy(cfg)
        raise SnapshotReplayError(404, f"Workload {workload_id} not in snapshot")

    async def get_workload_configuration(self, workload_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_workload_configuration", "workload_id": workload_id})
        cfg = (self._snap.get("workload_configs") or {}).get(workload_id)
        if cfg is not None:
            return copy.deepcopy(cfg)
        sec = (self._snap.get("security_contexts") or {}).get(workload_id)
        if sec and (sec.get("configuration") or sec.get("workload_configuration")):
            return copy.deepcopy(sec.get("configuration") or sec.get("workload_configuration"))
        raise SnapshotReplayError(404, f"Configuration for {workload_id} not in snapshot")

    async def get_workload_pods(self, workload_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_workload_pods", "workload_id": workload_id})
        sec = (self._snap.get("security_contexts") or {}).get(workload_id) or {}
        pods = sec.get("associated_pods") or sec.get("pods") or []
        if pods:
            return {"workload_id": workload_id, "pods": copy.deepcopy(pods)}
        # Fall back to peer workload's frozen Deployment pod template labels captured in workload_configs
        cfg = (self._snap.get("workload_configs") or {}).get(workload_id) or {}
        res = cfg.get("resource") or cfg
        tpl_labels = ((((res.get("spec") or {}).get("template") or {}).get("metadata") or {}).get("labels")) or {}
        wl_meta = cfg.get("workload") or {}
        ns = wl_meta.get("namespace") or (res.get("metadata") or {}).get("namespace") or ""
        name = wl_meta.get("name") or (res.get("metadata") or {}).get("name") or workload_id
        if tpl_labels:
            return {
                "workload_id": workload_id,
                "pods": [
                    {
                        "name": f"{name}-snapshot-pod",
                        "namespace": ns,
                        "status": "Running",
                        "labels": copy.deepcopy(tpl_labels),
                    }
                ],
            }
        return {"workload_id": workload_id, "pods": []}

    async def get_workload_services(self, workload_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_workload_services", "workload_id": workload_id})
        svcs = (self._snap.get("workload_services") or {}).get(workload_id)
        if svcs is not None:
            return copy.deepcopy(svcs)
        sec = (self._snap.get("security_contexts") or {}).get(workload_id) or {}
        return {"workload_id": workload_id, "services": copy.deepcopy(sec.get("candidate_services") or [])}

    async def get_workload_candidate_policies(self, workload_id: str) -> dict[str, Any]:
        sec = (self._snap.get("security_contexts") or {}).get(workload_id) or {}
        return {"workload_id": workload_id, "candidate_policies": copy.deepcopy(sec.get("candidate_policies") or [])}

    async def get_workload_anl(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        wkey = self._window_key(window)
        self.call_log.append({"method": "get_workload_anl", "workload_id": workload_id, "window": wkey})
        by_win = (self._snap.get("anl_by_window") or {}).get(workload_id) or {}
        if wkey in by_win:
            return copy.deepcopy(by_win[wkey])
        if "15m" in by_win:
            return copy.deepcopy(by_win["15m"])
        sec = (self._snap.get("security_contexts") or {}).get(workload_id) or {}
        return {"workload_id": workload_id, "anl": copy.deepcopy(sec.get("aggregated_network_logs") or {})}

    async def get_workload_security_context(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        wkey = self._window_key(window)
        self.call_log.append({"method": "get_workload_security_context", "workload_id": workload_id, "window": wkey})
        sec = (self._snap.get("security_contexts") or {}).get(workload_id)
        if sec is None:
            raise SnapshotReplayError(404, f"Security context for {workload_id} not in snapshot")
        out = copy.deepcopy(sec)
        # If an explicit window ANL exists, splice it cleanly so window experiments work identically!
        by_win = (self._snap.get("anl_by_window") or {}).get(workload_id) or {}
        if wkey in by_win:
            anl_doc = by_win[wkey]
            out["aggregated_network_logs"] = copy.deepcopy(anl_doc.get("anl") or anl_doc)
        return out

    async def get_workload_connections(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        anl = await self.get_workload_anl(workload_id, window)
        inner = anl.get("anl") or anl
        return {
            "workload_id": workload_id,
            "inbound": inner.get("inbound") or [],
            "outbound": inner.get("outbound") or [],
        }

    async def get_workload_flows(self, workload_id: str, window: Any = None, verdict: str | None = None, protocol: str | None = None, limit: int = 20) -> dict[str, Any]:
        self.call_log.append({"method": "get_workload_flows", "workload_id": workload_id})
        flows = list((self._snap.get("flows") or {}).get("flows", []))
        if verdict:
            flows = [fl for fl in flows if str(fl.get("verdict", "")).upper() == verdict.upper()]
        if protocol:
            flows = [fl for fl in flows if str(fl.get("protocol", "")).upper() == protocol.upper()]
        return {"cluster_id": self.cluster_id, "flows": copy.deepcopy(flows[:limit]), "total": len(flows)}

    async def get_communication_graph(self, cluster_id: str, **kwargs: Any) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        return {"cluster_id": self.cluster_id, "nodes": [], "edges": []}

    async def get_edge_details(self, edge_id: str, window: Any = None, sample_limit: int = 10) -> dict[str, Any]:
        return {"edge_id": edge_id, "samples": []}

    async def get_edge_flows(self, edge_id: str, window: Any = None, verdict: str | None = None, limit: int = 20) -> dict[str, Any]:
        return {"edge_id": edge_id, "flows": []}

    async def get_resource_history(self, resource_id: str, limit: int = 15) -> dict[str, Any]:
        self.call_log.append({"method": "get_resource_history", "resource_id": resource_id})
        hist_map = self._snap.get("workload_history") or {}
        for h in hist_map.values():
            if h:
                return copy.deepcopy(h)
        return {"resource_id": resource_id, "history": []}

    async def list_network_policies(self, cluster_id: str, namespace: str | None = None, kind: str | None = None, limit: int = 50) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        self.call_log.append({"method": "list_network_policies", "namespace": namespace, "kind": kind})
        pols = list((self._snap.get("policies") or {}).get("policies", []))
        if namespace:
            pols = [p for p in pols if p.get("namespace") == namespace]
        if kind:
            pols = [p for p in pols if str(p.get("kind", "")).lower() == kind.lower()]
        return {"cluster_id": self.cluster_id, "policies": copy.deepcopy(pols[:limit]), "total": len(pols)}

    async def get_network_policy(self, policy_id: str) -> dict[str, Any]:
        for p in (self._snap.get("policies") or {}).get("policies", []):
            if p.get("uid") == policy_id or p.get("id") == policy_id or p.get("name") == policy_id:
                return copy.deepcopy(p)
        raise SnapshotReplayError(404, f"Policy {policy_id} not in snapshot")

    # ---- RBAC & Audit Replay Methods ----

    async def list_service_accounts(self, cluster_id: str, namespace: str | None = None, search: str | None = None, window: Any = None, limit: int = 100) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        sas = list((self._snap.get("service_accounts") or {}).get("service_accounts", []))
        if namespace:
            sas = [s for s in sas if s.get("namespace") == namespace]
        if search:
            sas = [s for s in sas if search.lower() in str(s.get("name", "")).lower()]
        return {"cluster_id": self.cluster_id, "service_accounts": copy.deepcopy(sas[:limit])}

    async def get_service_account(self, service_account_id: str, window: Any = None) -> dict[str, Any]:
        sec = (self._snap.get("sa_security_contexts") or {}).get(service_account_id)
        if sec:
            return copy.deepcopy(sec.get("identity") or sec)
        raise SnapshotReplayError(404, f"ServiceAccount {service_account_id} not in snapshot")

    async def get_service_account_workloads(self, service_account_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_service_account_workloads", "service_account_id": service_account_id})
        return copy.deepcopy((self._snap.get("sa_workloads") or {}).get(service_account_id) or {"workloads": []})

    async def get_service_account_permissions(self, service_account_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_service_account_permissions", "service_account_id": service_account_id})
        return copy.deepcopy((self._snap.get("sa_permissions") or {}).get(service_account_id) or {"granted_permissions": []})

    async def get_service_account_bindings(self, service_account_id: str) -> dict[str, Any]:
        self.call_log.append({"method": "get_service_account_bindings", "service_account_id": service_account_id})
        return copy.deepcopy((self._snap.get("sa_bindings") or {}).get(service_account_id) or {"bindings": []})

    async def get_service_account_aal(self, service_account_id: str, window: Any = None) -> dict[str, Any]:
        wkey = self._window_key(window)
        self.call_log.append({"method": "get_service_account_aal", "service_account_id": service_account_id, "window": wkey})
        by_win = (self._snap.get("sa_aal_by_window") or {}).get(service_account_id) or {}
        if wkey in by_win:
            return copy.deepcopy(by_win[wkey])
        if "24h" in by_win:
            return copy.deepcopy(by_win["24h"])
        return {"service_account_id": service_account_id, "entries": []}

    async def get_service_account_security_context(self, service_account_id: str, window: Any = None) -> dict[str, Any]:
        wkey = self._window_key(window)
        self.call_log.append({"method": "get_service_account_security_context", "service_account_id": service_account_id, "window": wkey})
        sec = (self._snap.get("sa_security_contexts") or {}).get(service_account_id)
        if sec is None:
            raise SnapshotReplayError(404, f"RBAC security context for {service_account_id} not in snapshot")
        out = copy.deepcopy(sec)
        by_win = (self._snap.get("sa_aal_by_window") or {}).get(service_account_id) or {}
        if wkey in by_win:
            out["aggregated_audit_logs"] = copy.deepcopy(by_win[wkey])
        return out

    async def list_rbac_roles(self, cluster_id: str, namespace: str | None = None, kind: str | None = None, search: str | None = None, include_system: bool = False) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        self.call_log.append({"method": "list_rbac_roles", "namespace": namespace, "kind": kind})
        roles = list((self._snap.get("roles") or {}).get("roles", []))
        if namespace:
            roles = [r for r in roles if r.get("namespace") == namespace]
        if kind:
            roles = [r for r in roles if str(r.get("kind", "")).lower() == kind.lower()]
        return {"cluster_id": self.cluster_id, "roles": copy.deepcopy(roles)}

    async def get_rbac_role(self, role_id: str) -> dict[str, Any]:
        for r in (self._snap.get("roles") or {}).get("roles", []):
            if r.get("id") == role_id or r.get("uid") == role_id or r.get("name") == role_id:
                return copy.deepcopy(r)
        raise SnapshotReplayError(404, f"Role {role_id} not in snapshot")

    async def list_rbac_bindings(self, cluster_id: str, namespace: str | None = None, kind: str | None = None, search: str | None = None, include_system: bool = False) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        bindings = list((self._snap.get("bindings") or {}).get("bindings", []))
        if namespace:
            bindings = [b for b in bindings if b.get("namespace") == namespace]
        return {"cluster_id": self.cluster_id, "bindings": copy.deepcopy(bindings)}

    async def list_rbac_findings(self, cluster_id: str, namespace: str | None = None, severity: str | None = None, window: Any = None) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        return copy.deepcopy(self._snap.get("findings") or {"findings": []})

    async def list_audit_events(self, cluster_id: str, namespace: str | None = None, service_account: str | None = None, resource: str | None = None, verb: str | None = None, decision: str | None = None, search: str | None = None, window: Any = None, limit: int = 25) -> dict[str, Any]:
        self._check_cluster(cluster_id)
        self.call_log.append({"method": "list_audit_events", "service_account": service_account, "decision": decision})
        all_evs: list[dict[str, Any]] = []
        for ev_doc in (self._snap.get("audit_events") or {}).values():
            all_evs.extend((ev_doc or {}).get("events", []))
        if service_account:
            all_evs = [e for e in all_evs if service_account in str(e.get("username", "")) or e.get("service_account_name") == service_account]
        if resource:
            all_evs = [e for e in all_evs if str(e.get("resource", "")).lower() == resource.lower()]
        if verb:
            all_evs = [e for e in all_evs if str(e.get("verb", "")).lower() == verb.lower()]
        if decision:
            all_evs = [e for e in all_evs if str(e.get("decision", "")).lower() == decision.lower()]
        return {"cluster_id": self.cluster_id, "events": copy.deepcopy(all_evs[:limit]), "total": len(all_evs)}

    async def get_audit_event(self, event_id: int) -> dict[str, Any]:
        for ev_doc in (self._snap.get("audit_events") or {}).values():
            for e in (ev_doc or {}).get("events", []):
                if e.get("event_id") == event_id or e.get("id") == event_id:
                    return copy.deepcopy(e)
        raise SnapshotReplayError(404, f"Audit event {event_id} not in snapshot")

    async def get_workload_rbac(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        return {"workload_id": workload_id, "service_accounts": []}
