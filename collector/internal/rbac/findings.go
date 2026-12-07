package rbac

import (
	"fmt"
	"strings"
)

// EvaluateFindings runs preliminary deterministic RBAC risk checks over a ServiceAccount's
// resolved permission inventory, associated workloads, and permission comparison.
// Findings require application context and are never automatic proof of malicious or unnecessary access.
func EvaluateFindings(
	identity ServiceAccountSummary,
	inv PermissionInventory,
	cmp PermissionComparison,
) []RBACFinding {
	findings := make([]RBACFinding, 0)
	seen := make(map[string]bool)

	add := func(f RBACFinding) {
		if seen[f.ID] {
			return
		}
		seen[f.ID] = true
		f.RequiresContext = true
		f.ServiceAccountID = identity.ID
		f.Namespace = identity.Namespace
		findings = append(findings, f)
	}

	// 1. Shared ServiceAccount across multiple workloads
	activeWorkloads := 0
	for _, w := range identity.AssociatedWorkloads {
		if w.Status == "active" {
			activeWorkloads++
		}
	}
	if activeWorkloads > 1 {
		add(RBACFinding{
			ID:       fmt.Sprintf("shared-sa:%s", identity.ID),
			Category: "shared_service_account",
			Severity: "medium",
			Title:    fmt.Sprintf("ServiceAccount %s/%s is shared across %d active workloads", identity.Namespace, identity.Name, activeWorkloads),
			Description: "Multiple workloads share this Kubernetes ServiceAccount. Runtime API audit operations cannot be unambiguously attributed to a single workload, and any RBAC permission applies to all workloads using this identity.",
			EvidenceIDs: []string{identity.ID},
		})
	}

	// 2. Shared Roles / ClusterRoles
	for _, role := range inv.Roles {
		for _, gp := range inv.GrantedPermissions {
			for _, src := range gp.Sources {
				if src.RoleID == role.ID && src.IsSharedRole && !src.IsSystemRole {
					add(RBACFinding{
						ID:         fmt.Sprintf("shared-role:%s:%s", identity.ID, role.ID),
						Category:   "shared_role",
						Severity:   "low",
						Title:      fmt.Sprintf("%s %q is shared with %d other subject(s)", role.Kind, role.Name, len(src.SharedSubjects)),
						Description: "Refining this Role in place could break other bound subjects. Consider creating a dedicated Role and RoleBinding for this ServiceAccount.",
						RoleRef:    role.ID,
						BindingRef: src.BindingID,
						EvidenceIDs: []string{role.ID, src.BindingID},
					})
				}
			}
		}
	}

	// 3. Evaluate granted permissions for high-risk and broad patterns
	clusterWideCount := 0
	for _, gp := range inv.GrantedPermissions {
		if gp.NamespaceScope == "" {
			clusterWideCount++
		}
		firstRole := ""
		firstBinding := ""
		evIDs := []string{identity.ID}
		if len(gp.Sources) > 0 {
			firstRole = gp.Sources[0].RoleID
			firstBinding = gp.Sources[0].BindingID
			evIDs = append(evIDs, firstRole, firstBinding)
		}

		// Wildcard checks
		if gp.Verb == "*" {
			add(RBACFinding{
				ID:          fmt.Sprintf("wildcard-verb:%s:%s:%s:%s", identity.ID, gp.NamespaceScope, gp.APIGroup, gp.Resource),
				Category:    "wildcard_verb",
				Severity:    "high",
				Title:       fmt.Sprintf("Wildcard verb (*) granted on %s/%s", displayAPIGroup(gp.APIGroup), displayResource(gp.Resource, gp.Subresource)),
				Description: "Granting wildcard verbs allows all current and future API actions (including delete, patch, or subresource actions) on the target resource.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}
		if gp.Resource == "*" {
			add(RBACFinding{
				ID:          fmt.Sprintf("wildcard-resource:%s:%s:%s", identity.ID, gp.NamespaceScope, gp.APIGroup),
				Category:    "wildcard_resource",
				Severity:    "high",
				Title:       fmt.Sprintf("Wildcard resource (*) granted in API group %q", displayAPIGroup(gp.APIGroup)),
				Description: "Granting access to all resources in an API group violates least privilege and may expose Secrets, Pods, or RBAC objects.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}
		if gp.APIGroup == "*" {
			add(RBACFinding{
				ID:          fmt.Sprintf("wildcard-apigroup:%s:%s", identity.ID, gp.NamespaceScope),
				Category:    "wildcard_api_group",
				Severity:    "high",
				Title:       "Wildcard API group (*) granted",
				Description: "Granting permissions across all API groups exposes core, apps, RBAC, and custom resources simultaneously.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// Secrets access
		if (gp.Resource == "secrets" || gp.Resource == "*") && (gp.APIGroup == "" || gp.APIGroup == "*") && gp.Subresource == "" {
			add(RBACFinding{
				ID:          fmt.Sprintf("secrets-access:%s:%s", identity.ID, gp.NamespaceScope),
				Category:    "secrets_access",
				Severity:    "high",
				Title:       fmt.Sprintf("Access to Secrets (%s) in %s", gp.Verb, scopeLabel(gp.NamespaceScope)),
				Description: "Direct Kubernetes Secrets API access can expose credentials and tokens across the scope. Verify whether narrower resourceNames or mounted projected secrets suffice.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// RBAC mutation
		if (gp.APIGroup == "rbac.authorization.k8s.io" || gp.APIGroup == "*") &&
			(gp.Resource == "roles" || gp.Resource == "rolebindings" || gp.Resource == "clusterroles" || gp.Resource == "clusterrolebindings" || gp.Resource == "*") &&
			isMutatingOrPrivilegeVerb(gp.Verb) {
			add(RBACFinding{
				ID:          fmt.Sprintf("rbac-modify:%s:%s", identity.ID, gp.Resource),
				Category:    "rbac_modification",
				Severity:    "high",
				Title:       fmt.Sprintf("RBAC modification permission (%s on %s)", gp.Verb, gp.Resource),
				Description: "Modifying Roles or RoleBindings can enable privilege escalation within the bound scope.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// Impersonation
		if gp.Verb == "impersonate" {
			add(RBACFinding{
				ID:          fmt.Sprintf("impersonation:%s:%s", identity.ID, gp.Resource),
				Category:    "impersonation",
				Severity:    "high",
				Title:       fmt.Sprintf("Impersonation permission granted on %s", gp.Resource),
				Description: "Impersonation allows acting as another Kubernetes user, group, or ServiceAccount.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// Bind / Escalate
		if gp.Verb == "bind" || gp.Verb == "escalate" {
			add(RBACFinding{
				ID:          fmt.Sprintf("bind-escalate:%s:%s", identity.ID, gp.Verb),
				Category:    "bind_or_escalate",
				Severity:    "high",
				Title:       fmt.Sprintf("Privilege-escalation verb %q granted on %s", gp.Verb, gp.Resource),
				Description: "The bind and escalate verbs bypass Kubernetes RBAC privilege-escalation safeguards.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// pods/exec, pods/attach, pods/portforward
		if gp.Resource == "pods" && (gp.Subresource == "exec" || gp.Subresource == "attach" || gp.Subresource == "portforward") {
			add(RBACFinding{
				ID:          fmt.Sprintf("pod-exec:%s:%s", identity.ID, gp.Subresource),
				Category:    "pod_exec",
				Severity:    "high",
				Title:       fmt.Sprintf("Container execution/tunneling permission (pods/%s)", gp.Subresource),
				Description: "Access to pods/exec, pods/attach, or pods/portforward permits arbitrary command execution or network pivoting inside running containers.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}

		// serviceaccounts/token creation
		if gp.Resource == "serviceaccounts" && gp.Subresource == "token" && (gp.Verb == "create" || gp.Verb == "*") {
			add(RBACFinding{
				ID:          fmt.Sprintf("sa-token-create:%s:%s", identity.ID, gp.NamespaceScope),
				Category:    "token_creation",
				Severity:    "high",
				Title:       fmt.Sprintf("ServiceAccount token creation granted in %s", scopeLabel(gp.NamespaceScope)),
				Description: "Creating ServiceAccount tokens allows minting credentials for other identities in scope.",
				RoleRef:     firstRole,
				BindingRef:  firstBinding,
				EvidenceIDs: evIDs,
			})
		}
	}

	// 4. Broad cluster-wide permissions (excluding standard system:discovery/system:public-info-viewer noise unless non-trivial)
	nonSystemClusterWide := 0
	for _, gp := range inv.GrantedPermissions {
		if gp.NamespaceScope != "" {
			continue
		}
		allSystem := len(gp.Sources) > 0
		for _, s := range gp.Sources {
			if !s.IsSystemRole && !strings.HasPrefix(s.MatchedVia, "group:system:authenticated") {
				allSystem = false
			}
		}
		if !allSystem {
			nonSystemClusterWide++
		}
	}
	if nonSystemClusterWide > 0 {
		add(RBACFinding{
			ID:          fmt.Sprintf("cluster-wide:%s", identity.ID),
			Category:    "cluster_wide_permissions",
			Severity:    "medium",
			Title:       fmt.Sprintf("%d non-system cluster-wide permission rule(s) granted", nonSystemClusterWide),
			Description: "ClusterRoleBindings grant permissions across every namespace in the cluster. Evaluate whether namespace-scoped RoleBindings suffice.",
			EvidenceIDs: []string{identity.ID},
		})
	} else if clusterWideCount > 0 && len(inv.Bindings) > 0 {
		// Keep informational only if purely system defaults — do not spam high severity.
	}

	// 5. Unobserved granted permissions (excluding generic system:authenticated discovery rules)
	unobsCustom := 0
	for _, gp := range cmp.GrantedNotObserved {
		allGenericGroup := len(gp.Sources) > 0
		for _, s := range gp.Sources {
			if s.MatchedVia != "group:system:authenticated" && s.MatchedVia != "group:system:serviceaccounts" {
				allGenericGroup = false
			}
		}
		if !allGenericGroup {
			unobsCustom++
		}
	}
	if unobsCustom > 0 {
		add(RBACFinding{
			ID:          fmt.Sprintf("unobserved-perms:%s", identity.ID),
			Category:    "unobserved_granted_permissions",
			Severity:    "info",
			Title:       fmt.Sprintf("%d granted permission tuple(s) were not observed in the selected audit window", unobsCustom),
			Description: "Absence of observed usage does not prove a permission is unnecessary (startup, rare, or failover operations may require it). Review with workload configuration and owners before tightening.",
			EvidenceIDs: []string{identity.ID},
		})
	}

	return findings
}

func isMutatingOrPrivilegeVerb(v string) bool {
	switch strings.ToLower(v) {
	case "create", "update", "patch", "delete", "deletecollection", "bind", "escalate", "*":
		return true
	}
	return false
}

func displayAPIGroup(g string) string {
	if g == "" {
		return "core"
	}
	return g
}

func displayResource(res, sub string) string {
	if sub != "" {
		return res + "/" + sub
	}
	return res
}

func scopeLabel(ns string) string {
	if ns == "" {
		return "cluster-wide scope"
	}
	return "namespace " + ns
}
