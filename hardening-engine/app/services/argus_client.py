from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from app.schemas.models import ObservationWindowInput


class ArgusAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class ArgusAPIClient:
    """Strictly read-only HTTPX client targeting the documented Argus Phase 4/5 Go REST API."""

    def __init__(self, base_url: str, timeout_seconds: float = 20.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds

    @staticmethod
    def _window_params(window: ObservationWindowInput | dict[str, Any] | None) -> dict[str, str]:
        if window is None:
            return {"window": "15m"}
        if isinstance(window, ObservationWindowInput):
            if window.start and window.end:
                return {"start": window.start, "end": window.end}
            return {"window": window.window or "15m"}
        if window.get("start") and window.get("end"):
            return {"start": str(window["start"]), "end": str(window["end"])}
        return {"window": str(window.get("window") or "15m")}

    async def _get_json(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        # Never allow querying Secret kind even accidentally
        if str(clean_params.get("kind", "")).lower() == "secret":
            raise ArgusAPIError(403, "Kubernetes Secret queries are strictly prohibited.")
        async with httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            trust_env=False,  # avoid host loopback proxy interference on localhost / cluster-internal calls
        ) as client:
            try:
                resp = await client.get(path, params=clean_params, headers={"Accept": "application/json"})
            except httpx.HTTPError as exc:
                raise ArgusAPIError(0, f"Argus REST API unreachable: {exc}") from exc

        if resp.status_code >= 400:
            detail = f"Argus API returned HTTP {resp.status_code}"
            try:
                body = resp.json()
                if isinstance(body, dict) and isinstance(body.get("error"), dict):
                    detail = body["error"].get("message", detail)
            except Exception:
                pass
            raise ArgusAPIError(resp.status_code, detail)

        return resp.json()

    async def ping(self) -> bool:
        try:
            data = await self._get_json("/readyz")
            return data.get("status") == "ready"
        except Exception:
            return False

    async def get_status(self, cluster_id: str) -> dict[str, Any]:
        return await self._get_json("/api/v1/status", {"cluster_id": cluster_id})

    async def list_namespaces(self, cluster_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/clusters/{quote(cluster_id, safe='')}/namespaces")

    async def list_workloads(
        self,
        cluster_id: str,
        namespace: str | None = None,
        kind: str | None = None,
        search: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return await self._get_json(
            "/api/v1/workloads",
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "kind": kind,
                "search": search,
                "limit": min(max(limit, 1), 100),
            },
        )

    async def get_workload_details(
        self, workload_id: str, window: ObservationWindowInput | dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/workloads/{quote(workload_id, safe='')}",
            self._window_params(window),
        )

    async def get_workload_configuration(self, workload_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/workloads/{quote(workload_id, safe='')}/configuration")

    async def get_workload_pods(self, workload_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/workloads/{quote(workload_id, safe='')}/pods")

    async def get_workload_services(self, workload_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/workloads/{quote(workload_id, safe='')}/services")

    async def get_workload_candidate_policies(self, workload_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/workloads/{quote(workload_id, safe='')}/policies")

    async def get_workload_anl(
        self, workload_id: str, window: ObservationWindowInput | dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/workloads/{quote(workload_id, safe='')}/anl",
            self._window_params(window),
        )

    async def get_workload_security_context(
        self, workload_id: str, window: ObservationWindowInput | dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/workloads/{quote(workload_id, safe='')}/security-context",
            self._window_params(window),
        )

    async def get_workload_connections(
        self, workload_id: str, window: ObservationWindowInput | dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/workloads/{quote(workload_id, safe='')}/connections",
            self._window_params(window),
        )

    async def get_workload_flows(
        self,
        workload_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        verdict: str | None = None,
        protocol: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update(
            {
                "verdict": verdict,
                "protocol": protocol,
                "limit": min(max(limit, 1), 50),
            }
        )
        return await self._get_json(f"/api/v1/workloads/{quote(workload_id, safe='')}/flows", params)

    async def get_communication_graph(
        self,
        cluster_id: str,
        namespace: str | None = None,
        workload: str | None = None,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        include_external: bool = True,
        include_infrastructure: bool = True,
        include_dropped: bool = True,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update(
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "workload": workload,
                "include_external": str(include_external).lower(),
                "include_infrastructure": str(include_infrastructure).lower(),
                "include_dropped": str(include_dropped).lower(),
                "max_nodes": 120,
                "max_edges": 300,
            }
        )
        return await self._get_json("/api/v1/graph", params)

    async def get_edge_details(
        self,
        edge_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        sample_limit: int = 10,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params["sample_limit"] = min(max(sample_limit, 1), 25)
        return await self._get_json(f"/api/v1/edges/{quote(edge_id, safe='')}", params)

    async def get_edge_flows(
        self,
        edge_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        verdict: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update({"verdict": verdict, "limit": min(max(limit, 1), 50)})
        return await self._get_json(f"/api/v1/edges/{quote(edge_id, safe='')}/flows", params)

    async def get_resource_history(self, resource_id: str, limit: int = 15) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/resources/{quote(resource_id, safe='')}/history",
            {"limit": min(max(limit, 1), 30), "include_resource": "true"},
        )

    async def list_network_policies(
        self, cluster_id: str, namespace: str | None = None, kind: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        return await self._get_json(
            "/api/v1/policies",
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "kind": kind,
                "limit": min(max(limit, 1), 100),
            },
        )

    async def get_network_policy(self, policy_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/policies/{quote(policy_id, safe='')}")

    # ---- Phase 7B: Read-Only RBAC & Audit Endpoints ----

    async def list_service_accounts(
        self,
        cluster_id: str,
        namespace: str | None = None,
        search: str | None = None,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update(
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "search": search,
                "limit": min(max(limit, 1), 200),
            }
        )
        return await self._get_json("/api/v1/serviceaccounts", params)

    async def get_service_account(
        self,
        service_account_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}",
            self._window_params(window),
        )

    async def get_service_account_workloads(self, service_account_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}/workloads")

    async def get_service_account_permissions(self, service_account_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}/permissions")

    async def get_service_account_bindings(self, service_account_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}/bindings")

    async def get_service_account_aal(
        self,
        service_account_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}/aal",
            self._window_params(window),
        )

    async def get_service_account_security_context(
        self,
        service_account_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/serviceaccounts/{quote(service_account_id, safe='')}/security-context",
            self._window_params(window),
        )

    async def list_rbac_roles(
        self,
        cluster_id: str,
        namespace: str | None = None,
        kind: str | None = None,
        search: str | None = None,
        include_system: bool = False,
    ) -> dict[str, Any]:
        return await self._get_json(
            "/api/v1/rbac/roles",
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "kind": kind,
                "search": search,
                "include_system": str(include_system).lower(),
            },
        )

    async def get_rbac_role(self, role_id: str) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/rbac/roles/{quote(role_id, safe='')}")

    async def list_rbac_bindings(
        self,
        cluster_id: str,
        namespace: str | None = None,
        kind: str | None = None,
        search: str | None = None,
        include_system: bool = False,
    ) -> dict[str, Any]:
        return await self._get_json(
            "/api/v1/rbac/bindings",
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "kind": kind,
                "search": search,
                "include_system": str(include_system).lower(),
            },
        )

    async def list_rbac_findings(
        self,
        cluster_id: str,
        namespace: str | None = None,
        severity: str | None = None,
        window: ObservationWindowInput | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update(
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "severity": severity,
            }
        )
        return await self._get_json("/api/v1/rbac/findings", params)

    async def list_audit_events(
        self,
        cluster_id: str,
        namespace: str | None = None,
        service_account: str | None = None,
        resource: str | None = None,
        verb: str | None = None,
        decision: str | None = None,
        search: str | None = None,
        window: ObservationWindowInput | dict[str, Any] | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        params = self._window_params(window)
        params.update(
            {
                "cluster_id": cluster_id,
                "namespace": namespace,
                "service_account": service_account,
                "resource": resource,
                "verb": verb,
                "decision": decision,
                "search": search,
                "limit": min(max(limit, 1), 100),
            }
        )
        return await self._get_json("/api/v1/audit/events", params)

    async def get_audit_event(self, event_id: int) -> dict[str, Any]:
        return await self._get_json(f"/api/v1/audit/events/{event_id}")

    async def get_workload_rbac(
        self,
        workload_id: str,
        window: ObservationWindowInput | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return await self._get_json(
            f"/api/v1/workloads/{quote(workload_id, safe='')}/rbac",
            self._window_params(window),
        )
