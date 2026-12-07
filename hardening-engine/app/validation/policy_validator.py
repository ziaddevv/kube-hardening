from __future__ import annotations

import difflib
import ipaddress
import re
from typing import Any

import yaml

from app.schemas.models import (
    PeerSelectorSpec,
    StructuredLLMOutput,
    StructuredPolicyRule,
    ValidationCheckItem,
    ValidationResult,
)

K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
FQDN_RE = re.compile(r"^(?:\*\.)?(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def build_policy_manifest(
    output: StructuredLLMOutput,
    *,
    namespace: str,
    workload_name: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Deterministically construct a clean Kubernetes NetworkPolicy or CiliumNetworkPolicy
    from validated StructuredLLMOutput rules rather than trusting raw LLM-generated YAML."""
    if output.analysis_status != "recommendation_generated":
        return None, None
    if not output.proposed_ingress_rules and not output.proposed_egress_rules and not output.policy_types:
        return None, None

    raw_name = (output.policy_name or f"argus-{workload_name}-least-privilege").lower()
    safe_name = re.sub(r"[^a-z0-9-]+", "-", raw_name).strip("-")[:63] or f"argus-{workload_name}"

    policy_types = list(output.policy_types)
    if not policy_types:
        if output.proposed_ingress_rules:
            policy_types.append("Ingress")
        if output.proposed_egress_rules:
            policy_types.append("Egress")

    if output.policy_kind == "CiliumNetworkPolicy":
        manifest = _build_cilium_policy(
            name=safe_name,
            namespace=namespace,
            pod_selector=output.target_pod_selector,
            ingress_rules=output.proposed_ingress_rules,
            egress_rules=output.proposed_egress_rules,
        )
    else:
        manifest = _build_k8s_network_policy(
            name=safe_name,
            namespace=namespace,
            pod_selector=output.target_pod_selector,
            policy_types=policy_types,
            ingress_rules=output.proposed_ingress_rules,
            egress_rules=output.proposed_egress_rules,
        )

    manifest_yaml = yaml.safe_dump(manifest, sort_keys=False, width=120)
    return manifest, manifest_yaml


def _build_k8s_network_policy(
    *,
    name: str,
    namespace: str,
    pod_selector: dict[str, str],
    policy_types: list[str],
    ingress_rules: list[StructuredPolicyRule],
    egress_rules: list[StructuredPolicyRule],
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "podSelector": {"matchLabels": dict(sorted(pod_selector.items()))} if pod_selector else {},
        "policyTypes": policy_types,
    }
    if "Ingress" in policy_types:
        spec["ingress"] = [_k8s_rule(r, "from") for r in ingress_rules]
    if "Egress" in policy_types:
        spec["egress"] = [_k8s_rule(r, "to") for r in egress_rules]

    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "argus-advisory",
                "argus.security/enforced": "false",
            },
        },
        "spec": spec,
    }


def _k8s_rule(rule: StructuredPolicyRule, peer_key: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    peers: list[dict[str, Any]] = []
    for p in rule.peers:
        peer_obj = _k8s_peer(p)
        if peer_obj is not None:
            peers.append(peer_obj)
    if peers:
        out[peer_key] = peers
    if rule.ports:
        out["ports"] = [{"protocol": pt.protocol, "port": pt.port} for pt in rule.ports]
    return out


def _k8s_peer(p: PeerSelectorSpec) -> dict[str, Any] | None:
    if p.peer_type == "ip_block" and p.cidr:
        block: dict[str, Any] = {"cidr": p.cidr}
        if p.except_cidrs:
            block["except"] = list(p.except_cidrs)
        return {"ipBlock": block}
    obj: dict[str, Any] = {}
    if p.namespace_labels:
        obj["namespaceSelector"] = {"matchLabels": dict(sorted(p.namespace_labels.items()))}
    elif p.namespace:
        obj["namespaceSelector"] = {"matchLabels": {"kubernetes.io/metadata.name": p.namespace}}
    if p.pod_labels:
        obj["podSelector"] = {"matchLabels": dict(sorted(p.pod_labels.items()))}
    return obj or None


def _build_cilium_policy(
    *,
    name: str,
    namespace: str,
    pod_selector: dict[str, str],
    ingress_rules: list[StructuredPolicyRule],
    egress_rules: list[StructuredPolicyRule],
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "endpointSelector": {"matchLabels": dict(sorted(pod_selector.items()))} if pod_selector else {},
    }
    if ingress_rules:
        spec["ingress"] = [_cilium_ingress_rule(r) for r in ingress_rules]
    if egress_rules:
        spec["egress"] = [_cilium_egress_rule(r) for r in egress_rules]

    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "argus-advisory",
                "argus.security/enforced": "false",
            },
        },
        "spec": spec,
    }


def _cilium_ports(rule: StructuredPolicyRule) -> list[dict[str, Any]]:
    if not rule.ports:
        return []
    return [{"ports": [{"port": str(pt.port), "protocol": pt.protocol} for pt in rule.ports]}]


def _cilium_ingress_rule(rule: StructuredPolicyRule) -> dict[str, Any]:
    out: dict[str, Any] = {}
    endpoints: list[dict[str, Any]] = []
    cidrs: list[str] = []
    for p in rule.peers:
        if p.peer_type == "ip_block" and p.cidr:
            cidrs.append(p.cidr)
        else:
            ml = dict(p.pod_labels or {})
            if p.namespace:
                ml["k8s:io.kubernetes.pod.namespace"] = p.namespace
            if ml:
                endpoints.append({"matchLabels": dict(sorted(ml.items()))})
    if endpoints:
        out["fromEndpoints"] = endpoints
    if cidrs:
        out["fromCIDR"] = cidrs
    if rule.ports:
        out["toPorts"] = _cilium_ports(rule)
    return out


def _cilium_egress_rule(rule: StructuredPolicyRule) -> dict[str, Any]:
    out: dict[str, Any] = {}
    endpoints: list[dict[str, Any]] = []
    cidrs: list[str] = []
    fqdns: list[dict[str, str]] = []
    for p in rule.peers:
        if p.peer_type == "ip_block" and p.cidr:
            cidrs.append(p.cidr)
        elif p.peer_type == "fqdn" and p.fqdn:
            fqdns.append({"matchName": p.fqdn})
        else:
            ml = dict(p.pod_labels or {})
            if p.namespace:
                ml["k8s:io.kubernetes.pod.namespace"] = p.namespace
            if ml:
                endpoints.append({"matchLabels": dict(sorted(ml.items()))})
    if endpoints:
        out["toEndpoints"] = endpoints
    if cidrs:
        out["toCIDR"] = cidrs
    if fqdns:
        out["toFQDNs"] = fqdns
    if rule.ports:
        out["toPorts"] = _cilium_ports(rule)
    return out


def compute_policy_diff(original_yaml: str | None, proposed_yaml: str | None) -> str | None:
    if not proposed_yaml:
        return None
    left = (original_yaml or "").splitlines(keepends=True)
    right = proposed_yaml.splitlines(keepends=True)
    diff = "".join(
        difflib.unified_diff(
            left,
            right,
            fromfile="original-policy.yaml" if original_yaml else "/dev/null",
            tofile="proposed-policy.yaml",
        )
    )
    return diff or None


_KNOWN_EVIDENCE_PREFIXES = ("svc:", "pod:", "policy:", "rv:", "flow:")


def _expand_evidence_aliases(ids: set[str]) -> set[str]:
    """Allow matching equivalent prefixed/bare resource IDs (e.g. svc:<uid> <-> <uid>)
    without weakening rejection of fabricated or unretrieved identifiers."""
    expanded = set(ids)
    for item in ids:
        for prefix in _KNOWN_EVIDENCE_PREFIXES:
            if item.startswith(prefix) and len(item) > len(prefix):
                expanded.add(item[len(prefix) :])
        # Also allow bare UID when <cluster_id>:<uuid> was retrieved
        if ":" in item and not item.startswith(("k8s:", "infra:", "host:", "ext-ip:", "ext-dns:", "wl:")):
            _, tail = item.split(":", 1)
            if len(tail) >= 8:
                expanded.add(tail)
    return expanded


def _is_evidence_grounded(ref_id: str, grounded_ids: set[str]) -> bool:
    if ref_id in grounded_ids:
        return True
    for prefix in _KNOWN_EVIDENCE_PREFIXES:
        if ref_id.startswith(prefix) and ref_id[len(prefix) :] in grounded_ids:
            return True
    return False


def validate_recommendation(
    *,
    output: StructuredLLMOutput,
    manifest: dict[str, Any] | None,
    manifest_yaml: str | None,
    target_namespace: str,
    target_workload_labels: dict[str, str],
    retrieved_evidence_ids: set[str],
    observed_dns_names: set[str],
    observed_dns_egress: bool,
    collection_degraded: bool,
) -> ValidationResult:
    """Preliminary deterministic validation of schema, YAML/CIDR/ports, selectors,
    evidence grounding, and dangerous-policy patterns."""
    checks: list[ValidationCheckItem] = []
    errors: list[str] = []
    warnings: list[str] = []

    def add_check(name: str, passed: bool, severity: str, msg: str) -> None:
        checks.append(ValidationCheckItem(check=name, passed=passed, severity=severity, message=msg))
        if not passed and severity == "error":
            errors.append(msg)
        elif not passed and severity == "warning":
            warnings.append(msg)

    # 1. Evidence reference grounding (reject fabricated evidence identifiers)
    grounded_ids = _expand_evidence_aliases(retrieved_evidence_ids)
    ungrounded = [
        ref.ref_id
        for ref in output.evidence_references
        if not _is_evidence_grounded(ref.ref_id, grounded_ids)
    ]
    if not output.evidence_references:
        add_check(
            "evidence_references_present",
            output.analysis_status == "insufficient_evidence",
            "warning" if output.analysis_status != "recommendation_generated" else "error",
            "Recommendation must cite at least one retrieved evidence reference.",
        )
    elif ungrounded:
        add_check(
            "evidence_references_grounded",
            False,
            "error",
            f"Fabricated or unretrieved evidence_references detected: {', '.join(ungrounded[:5])}",
        )
    else:
        add_check(
            "evidence_references_grounded",
            True,
            "info",
            f"All {len(output.evidence_references)} evidence references match retrieved cluster data.",
        )

    # If no manifest was proposed (insufficient_evidence / no_changes_recommended), we are done!
    if manifest is None or manifest_yaml is None:
        if collection_degraded:
            add_check(
                "collection_coverage",
                False,
                "warning",
                "Telemetry collection degradation or gaps were observed in this window.",
            )
        return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings, checks=checks)

    # 2. YAML round-trip syntax validation
    try:
        reparsed = yaml.safe_load(manifest_yaml)
        add_check("yaml_syntax", isinstance(reparsed, dict), "error", "Generated YAML parses cleanly as an object.")
    except yaml.YAMLError as exc:
        add_check("yaml_syntax", False, "error", f"YAML parse error: {exc}")

    # 3. API version, kind, metadata & namespace
    api_ver = manifest.get("apiVersion", "")
    kind = manifest.get("kind", "")
    supported_combo = (api_ver == "networking.k8s.io/v1" and kind == "NetworkPolicy") or (
        api_ver == "cilium.io/v2" and kind == "CiliumNetworkPolicy"
    )
    add_check(
        "supported_api_and_kind",
        supported_combo,
        "error",
        f"Manifest uses {api_ver}/{kind}." if supported_combo else f"Unsupported apiVersion/kind: {api_ver}/{kind}",
    )

    meta = manifest.get("metadata") or {}
    meta_name = str(meta.get("name") or "")
    meta_ns = str(meta.get("namespace") or "")
    add_check(
        "metadata_name",
        bool(meta_name and len(meta_name) <= 63 and K8S_NAME_RE.match(meta_name)),
        "error",
        f"Valid RFC1123 policy name '{meta_name}'." if meta_name else "Missing or invalid metadata.name.",
    )
    add_check(
        "target_namespace_match",
        meta_ns == target_namespace,
        "error",
        f"Policy namespace '{meta_ns}' matches target workload namespace '{target_namespace}'."
        if meta_ns == target_namespace
        else f"Policy namespace '{meta_ns}' does not match target workload namespace '{target_namespace}'.",
    )

    # 4. Target workload selector validation (must not be empty {} or target an unrelated workload!)
    if not output.target_pod_selector:
        add_check(
            "non_empty_pod_selector",
            False,
            "error",
            "Empty target podSelector {} would match ALL pods in the namespace.",
        )
    else:
        mismatched = [
            f"{k}={v}"
            for k, v in output.target_pod_selector.items()
            if target_workload_labels and target_workload_labels.get(k) != v
        ]
        if target_workload_labels and mismatched:
            add_check(
                "selector_matches_target_workload",
                False,
                "error",
                f"Target podSelector labels ({', '.join(mismatched)}) do not match the actual target workload labels.",
            )
        else:
            add_check(
                "selector_matches_target_workload",
                True,
                "info",
                f"Target podSelector matches workload labels: {output.target_pod_selector}.",
            )

    # 5. Explicit policyTypes check (for standard NetworkPolicy)
    if kind == "NetworkPolicy":
        p_types = (manifest.get("spec") or {}).get("policyTypes") or []
        add_check(
            "explicit_policy_types",
            len(p_types) > 0,
            "error",
            f"Explicit policyTypes configured: {p_types}." if p_types else "Missing explicit spec.policyTypes.",
        )

    # 6. Validate ports, protocols, CIDRs, FQDNs, and dangerous wildcards
    has_dns_egress_rule = False
    for rule in [*output.proposed_ingress_rules, *output.proposed_egress_rules]:
        if not rule.peers and not rule.ports:
            add_check(
                "no_unrestricted_empty_rule",
                False,
                "warning",
                f"Empty {rule.direction} rule allows unrestricted traffic.",
            )
        for pt in rule.ports:
            if pt.port == 53 and rule.direction == "egress":
                has_dns_egress_rule = True
        for peer in rule.peers:
            if peer.peer_type == "ip_block":
                if not peer.cidr:
                    add_check("cidr_syntax", False, "error", "ip_block peer is missing CIDR.")
                else:
                    try:
                        net = ipaddress.ip_network(peer.cidr, strict=False)
                        if net.prefixlen == 0:
                            add_check(
                                "no_broad_wildcard_cidr",
                                False,
                                "warning",
                                f"Broad wildcard CIDR '{peer.cidr}' permits unrestricted external access.",
                            )
                    except ValueError as exc:
                        add_check("cidr_syntax", False, "error", f"Invalid CIDR '{peer.cidr}': {exc}")
                for exc_cidr in peer.except_cidrs or []:
                    try:
                        ipaddress.ip_network(exc_cidr, strict=False)
                    except ValueError as exc:
                        add_check("cidr_except_syntax", False, "error", f"Invalid except CIDR '{exc_cidr}': {exc}")
            elif peer.peer_type == "fqdn":
                if kind != "CiliumNetworkPolicy":
                    add_check(
                        "fqdn_requires_cilium",
                        False,
                        "error",
                        "FQDN peer rule cannot be represented in standard Kubernetes NetworkPolicy.",
                    )
                if not peer.fqdn or not FQDN_RE.match(peer.fqdn):
                    add_check("fqdn_syntax", False, "error", f"Invalid FQDN '{peer.fqdn}'.")
                elif peer.fqdn not in observed_dns_names:
                    add_check(
                        "fqdn_telemetry_grounded",
                        False,
                        "error",
                        f"Unsupported FQDN rule '{peer.fqdn}': domain was NOT observed in Hubble DNS telemetry.",
                    )

    # 7. Infrastructure dependency safety check (CoreDNS UDP/TCP 53)
    restricts_egress = "Egress" in output.policy_types or bool(output.proposed_egress_rules)
    if restricts_egress and observed_dns_egress and not has_dns_egress_rule:
        add_check(
            "dns_egress_safety",
            False,
            "warning",
            "Policy restricts Egress and DNS traffic (port 53) was observed, but no DNS egress rule is included — this may break service discovery.",
        )

    # 8. Collection completeness warning
    if collection_degraded:
        add_check(
            "collection_coverage",
            False,
            "warning",
            "Proposed restrictions were generated from a window with telemetry gaps/interruptions; verify carefully before any future enforcement.",
        )

    return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings, checks=checks)
