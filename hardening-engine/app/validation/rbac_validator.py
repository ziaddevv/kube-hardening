from __future__ import annotations

import difflib
import re
from typing import Any

import yaml

from app.schemas.models import (
    RBACPolicyRuleSpec,
    StructuredRBACLLMOutput,
    ValidationCheckItem,
    ValidationResult,
)
from app.validation.policy_validator import _expand_evidence_aliases, _is_evidence_grounded

K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

VALID_K8S_VERBS: frozenset[str] = frozenset(
    {
        "get",
        "list",
        "watch",
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "use",
        "bind",
        "escalate",
        "impersonate",
        "approve",
        "sign",
        "*",
    }
)

ESCALATION_VERBS: frozenset[str] = frozenset({"bind", "escalate", "impersonate"})

SENSITIVE_RESOURCES: frozenset[str] = frozenset(
    {
        "secrets",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "serviceaccounts/token",
        "nodes",
        "nodes/proxy",
        "certificatesigningrequests",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "clusterroles",
        "clusterrolebindings",
        "roles",
        "rolebindings",
    }
)

_RBAC_EVIDENCE_PREFIXES = ("sa:", "role:", "binding:", "audit:", "finding:", "rbac-drift:", "wl:", "rv:", "pod:")


def _expand_rbac_evidence(ids: set[str]) -> set[str]:
    expanded = _expand_evidence_aliases(ids)
    for item in ids:
        for prefix in _RBAC_EVIDENCE_PREFIXES:
            if item.startswith(prefix) and len(item) > len(prefix):
                expanded.add(item[len(prefix) :])
    return expanded


def _is_rbac_evidence_grounded(ref_id: str, grounded: set[str]) -> bool:
    if _is_evidence_grounded(ref_id, grounded):
        return True
    for prefix in _RBAC_EVIDENCE_PREFIXES:
        if ref_id.startswith(prefix) and ref_id[len(prefix) :] in grounded:
            return True
    return False


def _sanitize_k8s_name(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")[:63]
    return cleaned or fallback[:63]


def build_rbac_manifests(
    output: StructuredRBACLLMOutput,
    *,
    namespace: str,
    service_account_name: str,
    include_role_binding: bool = True,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Deterministically construct namespaced Kubernetes Role (+ optional RoleBinding)
    manifests from validated StructuredRBACLLMOutput. Never creates ClusterRole or ClusterRoleBinding."""
    if output.analysis_status != "recommendation_generated":
        return None, None
    if output.no_additional_permissions_needed or not output.proposed_rules:
        return None, None

    target_ns = output.target_namespace or namespace
    role_name = _sanitize_k8s_name(
        output.proposed_role_name or f"argus-{service_account_name}-least-privilege",
        f"argus-{service_account_name}-role",
    )
    binding_name = _sanitize_k8s_name(
        output.proposed_role_binding_name or f"{role_name}-binding",
        f"argus-{service_account_name}-binding",
    )

    rules: list[dict[str, Any]] = []
    for r in output.proposed_rules:
        rule_obj: dict[str, Any] = {
            "apiGroups": sorted(set(r.api_groups or [""])),
            "resources": sorted(set(r.resources)),
            "verbs": sorted(set(r.verbs)),
        }
        if r.resource_names:
            rule_obj["resourceNames"] = sorted(set(r.resource_names))
        rules.append(rule_obj)

    role_manifest: dict[str, Any] = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": role_name,
            "namespace": target_ns,
            "labels": {
                "app.kubernetes.io/managed-by": "argus-advisory",
                "argus.security/enforced": "false",
            },
        },
        "rules": rules,
    }

    manifests: list[dict[str, Any]] = [role_manifest]
    if include_role_binding:
        binding_manifest: dict[str, Any] = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {
                "name": binding_name,
                "namespace": target_ns,
                "labels": {
                    "app.kubernetes.io/managed-by": "argus-advisory",
                    "argus.security/enforced": "false",
                },
            },
            "subjects": [
                {
                    "kind": "ServiceAccount",
                    "name": service_account_name,
                    "namespace": namespace,
                }
            ],
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": role_name,
            },
        }
        manifests.append(binding_manifest)

    docs = [yaml.safe_dump(m, sort_keys=False, width=120).strip() for m in manifests]
    combined_yaml = "\n---\n".join(docs) + "\n"
    return manifests, combined_yaml


def compute_rbac_manifest_diff(original_yaml: str | None, proposed_yaml: str | None) -> str | None:
    if not proposed_yaml:
        return None
    left = (original_yaml or "").splitlines(keepends=True)
    right = proposed_yaml.splitlines(keepends=True)
    diff = "".join(
        difflib.unified_diff(
            left,
            right,
            fromfile="original-rbac.yaml" if original_yaml else "/dev/null",
            tofile="proposed-rbac.yaml",
        )
    )
    return diff or None


def _rule_tuple_set(rules: list[RBACPolicyRuleSpec], namespace: str) -> set[tuple[str, str, str]]:
    """Expand RBACPolicyRuleSpec list into normalized (api_group, resource_with_sub, verb) tuples."""
    tuples: set[tuple[str, str, str]] = set()
    for r in rules:
        for ag in r.api_groups or [""]:
            for res in r.resources:
                for verb in r.verbs:
                    tuples.add((ag, res.lower(), verb.lower()))
    return tuples


def _format_tuple(ag: str, res: str, verb: str) -> str:
    group_prefix = f"{ag}/" if ag else "core/"
    return f"{verb} {group_prefix}{res}"


def compute_rbac_permission_diff(
    *,
    granted_permissions: list[dict[str, Any]],
    observed_operations: list[dict[str, Any]],
    proposed_rules: list[RBACPolicyRuleSpec],
    namespace: str,
) -> dict[str, Any]:
    """Compute a deterministic permission diff between currently granted permissions,
    observed runtime audit operations, and proposed RBAC rules."""
    granted_set: set[tuple[str, str, str]] = set()
    for p in granted_permissions:
        ag = str(p.get("api_group") or "")
        res = str(p.get("resource") or "").lower()
        sub = str(p.get("subresource") or "").lower()
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        verb = str(p.get("verb") or "").lower()
        if full_res and verb:
            granted_set.add((ag, full_res, verb))

    observed_allowed: set[tuple[str, str, str]] = set()
    observed_denied: set[tuple[str, str, str]] = set()
    for op in observed_operations:
        ag = str(op.get("api_group") or "")
        res = str(op.get("resource") or "").lower()
        sub = str(op.get("subresource") or "").lower()
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        verb = str(op.get("verb") or "").lower()
        decision = str(op.get("authorization_decision") or "").lower()
        if not full_res or not verb:
            continue
        if decision == "denied":
            observed_denied.add((ag, full_res, verb))
        else:
            observed_allowed.add((ag, full_res, verb))

    proposed_set = _rule_tuple_set(proposed_rules, namespace)

    added = sorted(_format_tuple(*t) for t in (proposed_set - granted_set))
    removed = sorted(_format_tuple(*t) for t in (granted_set - proposed_set))
    retained = sorted(_format_tuple(*t) for t in (granted_set & proposed_set))
    unobserved_retained = sorted(_format_tuple(*t) for t in ((granted_set & proposed_set) - observed_allowed))
    denied_not_granted = sorted(_format_tuple(*t) for t in (observed_denied - proposed_set))

    return {
        "added": added,
        "removed": removed,
        "retained": retained,
        "unobserved_retained": unobserved_retained,
        "denied_not_granted": denied_not_granted,
        "granted_count": len(granted_set),
        "observed_allowed_count": len(observed_allowed),
        "observed_denied_count": len(observed_denied),
        "proposed_count": len(proposed_set),
    }


def validate_rbac_recommendation(
    *,
    output: StructuredRBACLLMOutput,
    manifests: list[dict[str, Any]] | None,
    manifest_yaml: str | None,
    workflow: str,
    target_namespace: str,
    target_sa_name: str,
    retrieved_evidence_ids: set[str],
    granted_permissions: list[dict[str, Any]],
    observed_operations: list[dict[str, Any]],
    shared_role_names: set[str],
    system_role_names: set[str],
    audit_degraded: bool,
) -> ValidationResult:
    """Preliminary deterministic RBAC manifest and safety validation.
    Explicitly NOT an authoritative Kubernetes SubjectAccessReview / effective cluster RBAC evaluation."""
    checks: list[ValidationCheckItem] = []
    errors: list[str] = []
    warnings: list[str] = []

    def add_check(name: str, passed: bool, severity: str, msg: str) -> None:
        checks.append(ValidationCheckItem(check=name, passed=passed, severity=severity, message=msg))
        if not passed and severity == "error":
            errors.append(msg)
        elif not passed and severity == "warning":
            warnings.append(msg)

    # 1. Evidence grounding
    grounded = _expand_rbac_evidence(retrieved_evidence_ids)
    ungrounded = [
        ref.ref_id
        for ref in output.evidence_references
        if not _is_rbac_evidence_grounded(ref.ref_id, grounded)
    ]
    if not output.evidence_references:
        add_check(
            "evidence_references_present",
            output.analysis_status == "insufficient_evidence",
            "warning" if output.analysis_status != "recommendation_generated" else "error",
            "RBAC recommendation must cite at least one retrieved evidence reference.",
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
            f"All {len(output.evidence_references)} RBAC evidence references match retrieved cluster data.",
        )

    # Check system-managed role name restriction even before manifest checks
    if output.proposed_role_name and (
        output.proposed_role_name.startswith("system:")
        or output.proposed_role_name in system_role_names
    ):
        add_check(
            "no_system_managed_role_edit",
            False,
            "error",
            f"Modifying or proposing system-managed role '{output.proposed_role_name}' is strictly forbidden.",
        )

    # Check shared role modification safety in role_refinement
    if workflow == "role_refinement" and output.proposed_role_name and output.proposed_role_name in shared_role_names:
        add_check(
            "no_in_place_shared_role_edit",
            False,
            "error",
            f"Existing Role '{output.proposed_role_name}' is shared by multiple subjects; propose a new dedicated Role name instead of modifying it in place.",
        )

    # If no manifests proposed (e.g., no_additional_permissions_needed / no_changes / insufficient_evidence)
    if not manifests or not manifest_yaml:
        if audit_degraded:
            add_check(
                "audit_collection_coverage",
                False,
                "warning",
                "Audit log collection had lag, drops, or limited coverage in this window.",
            )
        return ValidationResult(
            valid=len(errors) == 0,
            preliminary_notice=(
                "Preliminary deterministic RBAC syntax, schema, wildcard, escalation, and evidence validation only. "
                "Does not prove authoritative effective cluster RBAC semantics (deferred to Phase 7C)."
            ),
            errors=errors,
            warnings=warnings,
            checks=checks,
        )

    # 2. Multi-doc YAML syntax round-trip
    try:
        docs = list(yaml.safe_load_all(manifest_yaml))
        add_check(
            "yaml_syntax",
            bool(docs) and all(isinstance(d, dict) for d in docs),
            "error",
            f"Generated RBAC YAML parses cleanly ({len(docs)} document(s)).",
        )
    except yaml.YAMLError as exc:
        add_check("yaml_syntax", False, "error", f"YAML parse error: {exc}")

    # 3. Validate each manifest (must be namespaced Role or RoleBinding ONLY)
    role_names_seen: set[str] = set()
    for m in manifests:
        api_ver = str(m.get("apiVersion") or "")
        kind = str(m.get("kind") or "")
        meta = m.get("metadata") or {}
        name = str(meta.get("name") or "")
        ns = str(meta.get("namespace") or "")

        if kind in ("ClusterRole", "ClusterRoleBinding"):
            add_check(
                "no_cluster_scoped_rbac",
                False,
                "error",
                f"Proposing cluster-scoped '{kind}' is strictly prohibited in Phase 7B; use namespaced Role/RoleBinding.",
            )
        elif api_ver != "rbac.authorization.k8s.io/v1" or kind not in ("Role", "RoleBinding"):
            add_check(
                "supported_rbac_api_and_kind",
                False,
                "error",
                f"Unsupported apiVersion/kind '{api_ver}/{kind}' (expected rbac.authorization.k8s.io/v1 Role or RoleBinding).",
            )
        else:
            add_check("supported_rbac_api_and_kind", True, "info", f"Valid {api_ver}/{kind} '{name}'.")

        add_check(
            f"metadata_name_{kind.lower()}",
            bool(name and len(name) <= 63 and K8S_NAME_RE.match(name) and not name.startswith("system:")),
            "error",
            f"Valid RFC1123 {kind} name '{name}'." if name else f"Invalid {kind} metadata.name '{name}'.",
        )
        add_check(
            f"namespace_match_{kind.lower()}",
            ns == target_namespace,
            "error",
            f"{kind} namespace '{ns}' matches target namespace '{target_namespace}'."
            if ns == target_namespace
            else f"{kind} namespace '{ns}' does not match target namespace '{target_namespace}'.",
        )

        if kind == "Role":
            role_names_seen.add(name)
        elif kind == "RoleBinding":
            subjects = m.get("subjects") or []
            sa_match = any(
                s.get("kind") == "ServiceAccount"
                and s.get("name") == target_sa_name
                and s.get("namespace") == target_namespace
                for s in subjects
            )
            add_check(
                "role_binding_subject_match",
                sa_match,
                "error",
                f"RoleBinding binds target ServiceAccount {target_namespace}/{target_sa_name}."
                if sa_match
                else f"RoleBinding does not bind target ServiceAccount {target_namespace}/{target_sa_name}.",
            )
            ref = m.get("roleRef") or {}
            ref_ok = (
                ref.get("apiGroup") == "rbac.authorization.k8s.io"
                and ref.get("kind") == "Role"
                and ref.get("name") in role_names_seen
            )
            add_check(
                "role_binding_roleref_match",
                ref_ok,
                "error",
                f"RoleBinding roleRef targets proposed Role '{ref.get('name')}'."
                if ref_ok
                else f"RoleBinding roleRef '{ref}' does not match proposed namespaced Role.",
            )

    # 4. Rule-level validation: wildcards, verbs, escalation, sensitive resources, denied-request expansion
    granted_tuples: set[tuple[str, str, str]] = set()
    for p in granted_permissions:
        ag = str(p.get("api_group") or "")
        res = str(p.get("resource") or "").lower()
        sub = str(p.get("subresource") or "").lower()
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        verb = str(p.get("verb") or "").lower()
        if full_res and verb:
            granted_tuples.add((ag, full_res, verb))

    denied_only_tuples: set[tuple[str, str, str]] = set()
    allowed_tuples: set[tuple[str, str, str]] = set()
    for op in observed_operations:
        ag = str(op.get("api_group") or "")
        res = str(op.get("resource") or "").lower()
        sub = str(op.get("subresource") or "").lower()
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        verb = str(op.get("verb") or "").lower()
        dec = str(op.get("authorization_decision") or "").lower()
        if not full_res or not verb:
            continue
        if dec == "denied":
            denied_only_tuples.add((ag, full_res, verb))
        else:
            allowed_tuples.add((ag, full_res, verb))
    denied_only_tuples -= allowed_tuples
    denied_only_tuples -= granted_tuples

    wildcard_found = False
    escalation_found: list[str] = []
    sensitive_found: list[str] = []
    denied_expansion: list[str] = []
    invalid_verbs: list[str] = []

    for rule in output.proposed_rules:
        if "*" in (rule.api_groups or []) or "*" in rule.resources or "*" in rule.verbs:
            wildcard_found = True
        for v in rule.verbs:
            vl = v.lower()
            if vl not in VALID_K8S_VERBS:
                invalid_verbs.append(v)
            if vl in ESCALATION_VERBS:
                escalation_found.append(vl)
        for res in rule.resources:
            rl = res.lower()
            if rl == "serviceaccounts/token" and any(v.lower() == "create" for v in rule.verbs):
                escalation_found.append("create serviceaccounts/token")
            if rl in SENSITIVE_RESOURCES:
                sensitive_found.append(rl)
            for ag in rule.api_groups or [""]:
                for v in rule.verbs:
                    tup = (ag, rl, v.lower())
                    if tup in denied_only_tuples:
                        denied_expansion.append(_format_tuple(*tup))

    add_check(
        "no_wildcard_permissions",
        not wildcard_found,
        "error",
        "No wildcard (*) apiGroups, resources, or verbs in proposed rules."
        if not wildcard_found
        else "Wildcard (*) permission detected in proposed RBAC rules; enumerate explicit resources and verbs.",
    )
    if invalid_verbs:
        add_check(
            "valid_rbac_verbs",
            False,
            "error",
            f"Unrecognized Kubernetes RBAC verb(s): {', '.join(sorted(set(invalid_verbs)))}.",
        )
    add_check(
        "no_privilege_escalation_rules",
        not escalation_found,
        "error",
        "No privilege-escalation verbs (bind/escalate/impersonate/serviceaccounts/token) proposed."
        if not escalation_found
        else f"Privilege-escalation permission proposed: {', '.join(sorted(set(escalation_found)))}.",
    )
    add_check(
        "no_denied_request_privilege_expansion",
        not denied_expansion,
        "error",
        "No denied-only API operations were automatically granted."
        if not denied_expansion
        else f"Automatic privilege expansion from denied audit request(s) detected and rejected: {', '.join(sorted(set(denied_expansion)))}.",
    )
    if sensitive_found:
        add_check(
            "sensitive_resource_access_review",
            False,
            "warning",
            f"Proposed rules include sensitive resource(s) requiring extra human review: {', '.join(sorted(set(sensitive_found)))}.",
        )

    if audit_degraded:
        add_check(
            "audit_collection_coverage",
            False,
            "warning",
            "Audit collection reported lag, drops, or incomplete coverage during this window; verify carefully before any future enforcement.",
        )

    return ValidationResult(
        valid=len(errors) == 0,
        preliminary_notice=(
            "Preliminary deterministic RBAC syntax, schema, wildcard, escalation, and evidence validation only. "
            "Does not prove authoritative effective cluster RBAC semantics (deferred to Phase 7C)."
        ),
        errors=errors,
        warnings=warnings,
        checks=checks,
    )
