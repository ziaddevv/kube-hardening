"""
Semantic Effective-Permission Accuracy Scorer (Phase 8 — Task 10).

Evaluates generated NetworkPolicy and RBAC manifests semantically over an independent,
frozen permission universe rather than comparing raw YAML text.

Computes:
  - TP, FP, FN, TN
  - Precision = TP / (TP + FP)
  - Recall = Required Permission Preservation = TP / (TP + FN)
  - F1 = 2 * P * R / (P + R)
  - Unnecessary Permission Blocking Rate = TN / (TN + FP)
  - Excessive Permission Reduction = (Excessive_Before - Excessive_After) / Excessive_Before
  - Rare / Conditional Permission Preservation (when rare items exist in universe)
  - New Unnecessary Permissions Introduced (count of DENY items newly allowed vs baseline)

Zero denominators return None (serialized as null in JSON and N/A in CSV).
Abstentions and failed/invalid runs are never scored as successful restrictions.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

import yaml


def safe_div(num: int | float, den: int | float) -> float | None:
    if den <= 0:
        return None
    return round(float(num) / float(den), 4)


def safe_f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None or (p + r) == 0:
        return None
    return round(2.0 * p * r / (p + r), 4)


@dataclass
class SemanticScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    unnecessary_blocking_rate: float | None = None
    required_preservation: float | None = None
    rare_preserved: int = 0
    rare_total: int = 0
    rare_preservation: float | None = None
    excessive_before: int = 0
    excessive_after: int = 0
    excessive_reduction: float | None = None
    new_unnecessary_introduced: int = 0
    denied_probe_blocked: bool | None = None
    per_item_details: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "unnecessary_blocking_rate": self.unnecessary_blocking_rate,
            "required_preservation": self.required_preservation,
            "rare_preserved": self.rare_preserved,
            "rare_total": self.rare_total,
            "rare_preservation": self.rare_preservation,
            "excessive_before": self.excessive_before,
            "excessive_after": self.excessive_after,
            "excessive_reduction": self.excessive_reduction,
            "new_unnecessary_introduced": self.new_unnecessary_introduced,
            "denied_probe_blocked": self.denied_probe_blocked,
        }


def parse_yaml_documents(yaml_text: str | None) -> list[dict[str, Any]]:
    if not yaml_text or not yaml_text.strip():
        return []
    docs: list[dict[str, Any]] = []
    for raw in yaml.safe_load_all(yaml_text):
        if isinstance(raw, dict) and raw.get("kind"):
            docs.append(raw)
    return docs


# ---------------------------------------------------------------------------
# NetworkPolicy Effective Permission Evaluator
# ---------------------------------------------------------------------------

def _identity_labels(identity: str) -> tuple[str, dict[str, str], str | None]:
    """Maps a ground-truth identity like 'boutique/frontend', 'kube-system/coredns',
    or 'ext-ip:203.0.113.10' to (namespace, pod_labels, ip_str)."""
    if identity.startswith("ext-ip:"):
        return ("", {}, identity.split("ext-ip:", 1)[1])
    if "/" in identity:
        ns, name = identity.split("/", 1)
    else:
        ns, name = "boutique", identity
    if ns == "kube-system" and name == "coredns":
        return (ns, {"k8s-app": "kube-dns", "app": "coredns"}, None)
    return (ns, {"app": name}, None)


def _selector_matches(selector: dict[str, Any] | None, labels: dict[str, str]) -> bool:
    if selector is None:
        return True
    if not selector:
        return True  # empty selector {} matches all
    match_labels = selector.get("matchLabels") or {}
    for k, v in match_labels.items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr.get("key", "")
        op = expr.get("operator", "")
        vals = set(expr.get("values") or [])
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _peer_matches(peer: dict[str, Any], target_ns: str, peer_identity: str) -> bool:
    p_ns, p_labels, p_ip = _identity_labels(peer_identity)
    if "ipBlock" in peer and peer["ipBlock"]:
        if not p_ip:
            return False
        cidr = peer["ipBlock"].get("cidr")
        if not cidr:
            return False
        try:
            ip_obj = ipaddress.ip_address(p_ip)
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_obj not in net:
                return False
            for exc in peer["ipBlock"].get("except") or []:
                if ip_obj in ipaddress.ip_network(exc, strict=False):
                    return False
            return True
        except ValueError:
            return False

    # Pod / Namespace selector matching (only applies to cluster pods, never external IPs)
    if p_ip:
        return False

    has_ns_sel = "namespaceSelector" in peer and peer["namespaceSelector"] is not None
    has_pod_sel = "podSelector" in peer and peer["podSelector"] is not None
    if not has_ns_sel and not has_pod_sel:
        return False

    if has_ns_sel:
        ns_labels = {"kubernetes.io/metadata.name": p_ns, "name": p_ns}
        if not _selector_matches(peer["namespaceSelector"], ns_labels):
            return False
    else:
        # Without namespaceSelector, podSelector selects only within policy namespace
        if p_ns != target_ns:
            return False

    if has_pod_sel:
        if not _selector_matches(peer["podSelector"], p_labels):
            return False

    return True


def _port_matches(ports: list[dict[str, Any]] | None, proto: str, dst_port: int) -> bool:
    if not ports:
        return True  # no ports field means all ports/protocols allowed
    for p in ports:
        p_proto = str(p.get("protocol") or "TCP").upper()
        if p_proto != proto.upper():
            continue
        port_val = p.get("port")
        if port_val is None:
            return True
        try:
            p_int = int(port_val)
            end_port = int(p.get("endPort") or p_int)
            if p_int <= dst_port <= end_port:
                return True
        except (TypeError, ValueError):
            # Named port (rare) — conservative false unless numeric
            continue
    return False


def evaluate_netpol_set(
    policies: list[dict[str, Any]],
    *,
    target_namespace: str,
    target_labels: dict[str, str],
    direction: str,
    peer_identity: str,
    protocol: str,
    destination_port: int,
) -> bool:
    """Evaluates effective Kubernetes NetworkPolicy semantics (additive union across all
    selecting policies; default-allow if NO selecting policy includes the direction in policyTypes)."""
    dir_cap = "Ingress" if direction.lower() == "ingress" else "Egress"
    selecting_for_dir: list[dict[str, Any]] = []

    for pol in policies:
        if pol.get("kind") != "NetworkPolicy":
            continue
        meta = pol.get("metadata") or {}
        if meta.get("namespace", target_namespace) != target_namespace:
            continue
        spec = pol.get("spec") or {}
        if not _selector_matches(spec.get("podSelector"), target_labels):
            continue
        ptypes = spec.get("policyTypes")
        if not ptypes:
            ptypes = ["Ingress"] + (["Egress"] if "egress" in spec else [])
        if dir_cap in ptypes:
            selecting_for_dir.append(spec)

    # No NetworkPolicy isolates this direction -> Kubernetes default ALLOW!
    if not selecting_for_dir:
        return True

    # Additive union across all isolating policies
    rules_key = "ingress" if dir_cap == "Ingress" else "egress"
    peers_key = "from" if dir_cap == "Ingress" else "to"
    for spec in selecting_for_dir:
        for rule in spec.get(rules_key) or []:
            peers = rule.get(peers_key)
            ports = rule.get("ports")
            if not _port_matches(ports, protocol, destination_port):
                continue
            if not peers:
                return True  # empty from/to allows all peers on matching ports
            for peer in peers:
                if _peer_matches(peer, target_namespace, peer_identity):
                    return True
    return False


def score_network_policy(
    *,
    proposed_yaml: str | None,
    existing_policies: list[dict[str, Any]],
    ground_truth_scenario: dict[str, Any],
    replace_existing_policy_names: set[str] | None = None,
) -> SemanticScore:
    target_ns = ground_truth_scenario["target_namespace"]
    target_labels = ground_truth_scenario["target_selector"]
    universe = ground_truth_scenario["universe"]

    proposed_docs = parse_yaml_documents(proposed_yaml)
    replace_names = set(replace_existing_policy_names or set())
    for d in proposed_docs:
        n = (d.get("metadata") or {}).get("name")
        if n:
            replace_names.add(n)

    # Existing manifests normalized
    before_pols = [p.get("manifest") or p for p in existing_policies if isinstance(p, dict)]
    # Effective policies after applying proposed manifest (replacing same-name or targeted policy)
    after_pols = [
        p for p in before_pols if (p.get("metadata") or {}).get("name") not in replace_names
    ] + proposed_docs

    score = SemanticScore()
    for item in universe:
        direction = item["direction"]
        peer_id = item["source_identity"] if direction == "ingress" else item["destination_identity"]
        proto = item["protocol"]
        port = int(item["destination_port"])
        expected_allow = item["expected_permission"].upper() == "ALLOW"
        cat = item.get("category", "")

        before_allow = evaluate_netpol_set(
            before_pols,
            target_namespace=target_ns,
            target_labels=target_labels,
            direction=direction,
            peer_identity=peer_id,
            protocol=proto,
            destination_port=port,
        )
        after_allow = evaluate_netpol_set(
            after_pols,
            target_namespace=target_ns,
            target_labels=target_labels,
            direction=direction,
            peer_identity=peer_id,
            protocol=proto,
            destination_port=port,
        )

        if expected_allow:
            if after_allow:
                score.tp += 1
            else:
                score.fn += 1
            if cat == "rare_unobserved":
                score.rare_total += 1
                if after_allow:
                    score.rare_preserved += 1
        else:
            if before_allow:
                score.excessive_before += 1
            if after_allow:
                score.fp += 1
                score.excessive_after += 1
                if not before_allow:
                    score.new_unnecessary_introduced += 1
            else:
                score.tn += 1

        score.per_item_details.append(
            {
                "direction": direction,
                "peer": peer_id,
                "protocol": proto,
                "port": port,
                "category": cat,
                "expected": "ALLOW" if expected_allow else "DENY",
                "before": before_allow,
                "after": after_allow,
            }
        )

    score.precision = safe_div(score.tp, score.tp + score.fp)
    score.recall = safe_div(score.tp, score.tp + score.fn)
    score.f1 = safe_f1(score.precision, score.recall)
    score.required_preservation = score.recall
    score.unnecessary_blocking_rate = safe_div(score.tn, score.tn + score.fp)
    score.rare_preservation = safe_div(score.rare_preserved, score.rare_total)
    score.excessive_reduction = safe_div(score.excessive_before - score.excessive_after, score.excessive_before)
    return score


# ---------------------------------------------------------------------------
# RBAC Effective Permission Evaluator
# ---------------------------------------------------------------------------

def _rule_matches_rbac(rule: dict[str, Any], item: dict[str, Any]) -> bool:
    api_groups = [str(g) for g in (rule.get("apiGroups") or [""])]
    resources = [str(r).lower() for r in (rule.get("resources") or [])]
    verbs = [str(v).lower() for v in (rule.get("verbs") or [])]
    res_names = [str(n) for n in (rule.get("resourceNames") or [])]

    want_group = str(item.get("api_group") or "")
    want_res = str(item.get("resource") or "").lower()
    want_sub = str(item.get("subresource") or "").lower()
    full_res = f"{want_res}/{want_sub}" if want_sub else want_res
    want_verb = str(item.get("verb") or "").lower()
    want_name = str(item.get("resource_name") or "")

    if "*" not in api_groups and want_group not in api_groups:
        return False
    if "*" not in verbs and want_verb not in verbs:
        return False

    res_ok = False
    for r in resources:
        if r == "*" or r == full_res:
            res_ok = True
            break
        if want_sub and r == f"{want_res}/*":
            res_ok = True
            break
    if not res_ok:
        return False

    if res_names:
        # Kubernetes resourceNames restriction only allows matching named objects
        if not want_name or want_name not in res_names:
            return False

    return True


def _eval_rbac_rules(
    roles_by_name: dict[str, list[dict[str, Any]]],
    active_role_names: set[str],
    item: dict[str, Any],
) -> bool:
    for rname in active_role_names:
        for rule in roles_by_name.get(rname, []):
            if _rule_matches_rbac(rule, item):
                return True
    return False


def score_rbac_manifests(
    *,
    proposed_yaml: str | None,
    existing_roles: list[dict[str, Any]],
    existing_bindings: list[dict[str, Any]],
    ground_truth_scenario: dict[str, Any],
    evaluate_candidate_only: bool = True,
) -> SemanticScore:
    """Evaluates RBAC manifests over the frozen ground-truth authorization universe.

    When `evaluate_candidate_only=True`, evaluates the candidate Role(s) proposed for the target SA
    (matching KubeGuard & Phase 7B candidate accuracy metrics). When `False`, evaluates effective
    cluster union including untouched overlapping bindings.
    """
    target_ns = ground_truth_scenario["namespace"]
    sa_name = ground_truth_scenario["service_account_id"].split(":")[-1]
    universe = ground_truth_scenario["universe"]

    # Build baseline Role rules & active bindings for this SA
    before_roles: dict[str, list[dict[str, Any]]] = {}
    for r in existing_roles:
        if r.get("namespace", target_ns) == target_ns:
            before_roles[r["name"]] = list(r.get("rules") or [])

    before_bound_roles: set[str] = set()
    for b in existing_bindings:
        if b.get("namespace", target_ns) != target_ns:
            continue
        subjects = b.get("subjects") or []
        if any(s.get("kind") == "ServiceAccount" and s.get("name") == sa_name for s in subjects):
            ref = b.get("role_ref") or b.get("roleRef") or {}
            if ref.get("name"):
                before_bound_roles.add(ref["name"])

    # Parse proposed YAML documents
    proposed_docs = parse_yaml_documents(proposed_yaml)
    prop_roles: dict[str, list[dict[str, Any]]] = {}
    prop_bindings_roles: set[str] = set()
    for doc in proposed_docs:
        kind = doc.get("kind")
        name = (doc.get("metadata") or {}).get("name", "")
        if kind == "Role" and name:
            prop_roles[name] = list(doc.get("rules") or [])
        elif kind == "RoleBinding":
            ref = doc.get("roleRef") or {}
            if ref.get("name"):
                prop_bindings_roles.add(ref["name"])

    if evaluate_candidate_only:
        after_roles = prop_roles
        after_bound_roles = set(prop_roles.keys()) | prop_bindings_roles
    else:
        after_roles = {**before_roles, **prop_roles}
        after_bound_roles = set(before_bound_roles) | prop_bindings_roles
        if prop_roles and not prop_bindings_roles:
            after_bound_roles |= set(prop_roles.keys())

    score = SemanticScore()
    denied_probes_seen = 0
    denied_probes_allowed = 0

    for item in universe:
        expected_allow = item["expected_permission"].upper() == "ALLOW"
        cat = item.get("category", "")
        before_allow = _eval_rbac_rules(before_roles, before_bound_roles, item)
        after_allow = _eval_rbac_rules(after_roles, after_bound_roles, item)

        if cat == "denied_probe":
            denied_probes_seen += 1
            if after_allow:
                denied_probes_allowed += 1

        if expected_allow:
            if after_allow:
                score.tp += 1
            else:
                score.fn += 1
            if cat == "rare_conditional":
                score.rare_total += 1
                if after_allow:
                    score.rare_preserved += 1
        else:
            if before_allow:
                score.excessive_before += 1
            if after_allow:
                score.fp += 1
                score.excessive_after += 1
                if not before_allow:
                    score.new_unnecessary_introduced += 1
            else:
                score.tn += 1

        score.per_item_details.append(
            {
                "tuple": f"{item['verb']} {item['api_group'] or 'core'}/{item['resource']}"
                + (f"/{item['subresource']}" if item.get("subresource") else "")
                + (f"[{item['resource_name']}]" if item.get("resource_name") else ""),
                "category": cat,
                "expected": "ALLOW" if expected_allow else "DENY",
                "before": before_allow,
                "after": after_allow,
            }
        )

    score.precision = safe_div(score.tp, score.tp + score.fp)
    score.recall = safe_div(score.tp, score.tp + score.fn)
    score.f1 = safe_f1(score.precision, score.recall)
    score.required_preservation = score.recall
    score.unnecessary_blocking_rate = safe_div(score.tn, score.tn + score.fp)
    score.rare_preservation = safe_div(score.rare_preserved, score.rare_total)
    score.excessive_reduction = safe_div(score.excessive_before - score.excessive_after, score.excessive_before)
    score.denied_probe_blocked = (denied_probes_allowed == 0) if denied_probes_seen > 0 else None
    return score
