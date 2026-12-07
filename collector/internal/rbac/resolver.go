package rbac

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ParseRoleFromJSON extracts structured RBAC fields from a sanitized Kubernetes Role/ClusterRole JSON manifest.
func ParseRoleFromJSON(clusterID, uid, kind, namespace, name, rv string, raw []byte) RoleResource {
	role := RoleResource{
		ID:               fmt.Sprintf("%s:%s", clusterID, uid),
		ClusterID:        clusterID,
		UID:              uid,
		Kind:             kind,
		Namespace:        namespace,
		Name:             name,
		ResourceVersion:  rv,
		IsSystemManaged:  strings.HasPrefix(name, "system:") || name == "cluster-admin" || name == "admin" || name == "edit" || name == "view",
		RawConfiguration: raw,
		Rules:            []PolicyRule{},
	}

	var doc struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Rules           []PolicyRule `json:"rules"`
		AggregationRule *struct {
			ClusterRoleSelectors []struct {
				MatchLabels map[string]string `json:"matchLabels"`
			} `json:"clusterRoleSelectors"`
		} `json:"aggregationRule"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		role.Labels = doc.Metadata.Labels
		if doc.Rules != nil {
			role.Rules = doc.Rules
		}
		if doc.AggregationRule != nil && len(doc.AggregationRule.ClusterRoleSelectors) > 0 {
			role.IsAggregated = true
		}
	}
	return role
}

// ParseBindingFromJSON extracts structured RBAC fields from a RoleBinding/ClusterRoleBinding JSON manifest.
func ParseBindingFromJSON(clusterID, uid, kind, namespace, name, rv string, raw []byte) BindingResource {
	b := BindingResource{
		ID:               fmt.Sprintf("%s:%s", clusterID, uid),
		ClusterID:        clusterID,
		UID:              uid,
		Kind:             kind,
		Namespace:        namespace,
		Name:             name,
		ResourceVersion:  rv,
		RawConfiguration: raw,
		Subjects:         []Subject{},
	}
	var doc struct {
		RoleRef  RoleRef   `json:"roleRef"`
		Subjects []Subject `json:"subjects"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		b.RoleRef = doc.RoleRef
		if doc.Subjects != nil {
			b.Subjects = doc.Subjects
		}
	}
	return b
}

// ResolveAggregatedClusterRoles enriches ClusterRoles that declare aggregationRule.clusterRoleSelectors
// with the contributing ClusterRole names found in inventory.
func ResolveAggregatedClusterRoles(roles []RoleResource) []RoleResource {
	out := make([]RoleResource, len(roles))
	copy(out, roles)

	for i := range out {
		if out[i].Kind != "ClusterRole" || !out[i].IsAggregated {
			continue
		}
		var doc struct {
			AggregationRule *struct {
				ClusterRoleSelectors []struct {
					MatchLabels map[string]string `json:"matchLabels"`
				} `json:"clusterRoleSelectors"`
			} `json:"aggregationRule"`
		}
		if err := json.Unmarshal(out[i].RawConfiguration, &doc); err != nil || doc.AggregationRule == nil {
			continue
		}
		var sources []string
		for _, candidate := range out {
			if candidate.Kind != "ClusterRole" || candidate.Name == out[i].Name || len(candidate.Labels) == 0 {
				continue
			}
			for _, sel := range doc.AggregationRule.ClusterRoleSelectors {
				if len(sel.MatchLabels) > 0 && labelsMatch(candidate.Labels, sel.MatchLabels) {
					sources = append(sources, candidate.Name)
					break
				}
			}
		}
		sort.Strings(sources)
		out[i].AggregatedFromRoles = sources
	}
	return out
}

func labelsMatch(labels, selector map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ResolvePermissionInventory deterministically resolves all RoleBindings, ClusterRoleBindings,
// Roles, ClusterRoles, permission rules, and overlapping permission sources for a ServiceAccount.
func ResolvePermissionInventory(
	clusterID, saNamespace, saName string,
	allRoles []RoleResource,
	allBindings []BindingResource,
) PermissionInventory {
	principal := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	saID := fmt.Sprintf("%s:%s:%s", clusterID, saNamespace, saName)

	enrichedRoles := ResolveAggregatedClusterRoles(allRoles)
	roleByKey := make(map[string]RoleResource, len(enrichedRoles))
	for _, r := range enrichedRoles {
		roleByKey[roleLookupKey(r.Kind, r.Namespace, r.Name)] = r
	}

	// Track all subjects bound to each role across the cluster to detect shared roles.
	subjectsByRoleKey := make(map[string][]Subject)
	for _, b := range allBindings {
		rk := roleLookupKey(b.RoleRef.Kind, bindingRoleNamespace(b), b.RoleRef.Name)
		subjectsByRoleKey[rk] = append(subjectsByRoleKey[rk], b.Subjects...)
	}

	inv := PermissionInventory{
		ServiceAccountID:   saID,
		PrincipalName:      principal,
		Namespace:          saNamespace,
		ServiceAccountName: saName,
		Bindings:           []BindingResource{},
		Roles:              []RoleResource{},
		GrantedPermissions: []GrantedPermission{},
		SemanticsNotice:    "Deterministic RBAC inventory from collected Kubernetes Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings. RBAC permissions are additive across all bindings; removing a rule from one Role does not revoke a permission granted by another binding. Authoritative SubjectAccessReview verification is deferred to Phase 7C.",
	}

	seenRoleIDs := make(map[string]bool)
	sharedWarnSeen := make(map[string]bool)

	type permKey struct {
		apiGroup       string
		resource       string
		subresource    string
		verb           string
		resourceNames  string
		nonResourceURL string
		namespaceScope string
	}
	permMap := make(map[permKey]*GrantedPermission)

	for _, b := range allBindings {
		matchedVia, matched := matchBindingForServiceAccount(b, saNamespace, saName, principal)
		if !matched {
			continue
		}
		inv.Bindings = append(inv.Bindings, b)

		roleNS := bindingRoleNamespace(b)
		rk := roleLookupKey(b.RoleRef.Kind, roleNS, b.RoleRef.Name)
		role, found := roleByKey[rk]
		if !found {
			inv.UnresolvedReferences = append(inv.UnresolvedReferences,
				fmt.Sprintf("%s %s/%s references missing %s %q", b.Kind, b.Namespace, b.Name, b.RoleRef.Kind, b.RoleRef.Name))
			continue
		}

		if !seenRoleIDs[role.ID] {
			seenRoleIDs[role.ID] = true
			inv.Roles = append(inv.Roles, role)
		}

		otherSubjects := filterOtherSubjects(subjectsByRoleKey[rk], saNamespace, saName, principal)
		isShared := len(otherSubjects) > 0
		if isShared && !sharedWarnSeen[role.ID] {
			sharedWarnSeen[role.ID] = true
			inv.SharedRoleWarnings = append(inv.SharedRoleWarnings,
				fmt.Sprintf("%s %q is shared with %d other subject(s); modifying it directly may impact other identities.", role.Kind, role.Name, len(otherSubjects)))
		}

		scopeNS := ""
		if b.Kind == "RoleBinding" {
			scopeNS = b.Namespace
		}

		src := PermissionSource{
			BindingID:        b.ID,
			BindingKind:      b.Kind,
			BindingNamespace: b.Namespace,
			BindingName:      b.Name,
			RoleID:           role.ID,
			RoleKind:         role.Kind,
			RoleNamespace:    role.Namespace,
			RoleName:         role.Name,
			ScopeNamespace:   scopeNS,
			MatchedVia:       matchedVia,
			SharedSubjects:   otherSubjects,
			IsSharedRole:     isShared,
			IsSystemRole:     role.IsSystemManaged,
			AggregatedFrom:   role.AggregatedFromRoles,
		}

		for _, rule := range role.Rules {
			// Non-resource URLs (ClusterRole only)
			if len(rule.NonResourceURLs) > 0 {
				for _, url := range rule.NonResourceURLs {
					for _, verb := range rule.Verbs {
						v := strings.ToLower(strings.TrimSpace(verb))
						pk := permKey{nonResourceURL: url, verb: v, namespaceScope: scopeNS}
						addPermission(permMap, pk, GrantedPermission{
							NonResourceURL: url,
							Verb:           v,
							NamespaceScope: scopeNS,
							HasWildcard:    url == "*" || v == "*",
						}, src)
					}
				}
			}

			apiGroups := rule.APIGroups
			if len(apiGroups) == 0 && len(rule.Resources) > 0 {
				apiGroups = []string{""}
			}
			sortedResNames := append([]string(nil), rule.ResourceNames...)
			sort.Strings(sortedResNames)
			resNamesKey := strings.Join(sortedResNames, ",")

			for _, grp := range apiGroups {
				g := strings.TrimSpace(grp)
				for _, rawRes := range rule.Resources {
					res, subres := splitResourceSubresource(rawRes)
					for _, verb := range rule.Verbs {
						v := strings.ToLower(strings.TrimSpace(verb))
						pk := permKey{
							apiGroup:       g,
							resource:       res,
							subresource:    subres,
							verb:           v,
							resourceNames:  resNamesKey,
							namespaceScope: scopeNS,
						}
						addPermission(permMap, pk, GrantedPermission{
							APIGroup:       g,
							Resource:       res,
							Subresource:    subres,
							Verb:           v,
							ResourceNames:  sortedResNames,
							NamespaceScope: scopeNS,
							HasWildcard:    g == "*" || res == "*" || subres == "*" || v == "*",
						}, src)
					}
				}
			}
		}
	}

	for _, gp := range permMap {
		gp.SourceCount = len(gp.Sources)
		inv.GrantedPermissions = append(inv.GrantedPermissions, *gp)
	}
	sort.Slice(inv.GrantedPermissions, func(i, j int) bool {
		a, b := inv.GrantedPermissions[i], inv.GrantedPermissions[j]
		if a.NamespaceScope != b.NamespaceScope {
			return a.NamespaceScope < b.NamespaceScope
		}
		if a.APIGroup != b.APIGroup {
			return a.APIGroup < b.APIGroup
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.Subresource != b.Subresource {
			return a.Subresource < b.Subresource
		}
		return a.Verb < b.Verb
	})

	return inv
}

func addPermission[K comparable](m map[K]*GrantedPermission, key K, base GrantedPermission, src PermissionSource) {
	existing := m[key]
	if existing == nil {
		cp := base
		cp.Sources = []PermissionSource{src}
		m[key] = &cp
		return
	}
	for _, s := range existing.Sources {
		if s.BindingID == src.BindingID && s.RoleID == src.RoleID {
			return
		}
	}
	existing.Sources = append(existing.Sources, src)
}

func matchBindingForServiceAccount(b BindingResource, saNamespace, saName, principal string) (string, bool) {
	nsGroup := "system:serviceaccounts:" + saNamespace
	for _, s := range b.Subjects {
		switch s.Kind {
		case "ServiceAccount":
			subjNS := s.Namespace
			if subjNS == "" && b.Kind == "RoleBinding" {
				subjNS = b.Namespace
			}
			if subjNS == saNamespace && s.Name == saName {
				return "service_account", true
			}
		case "User":
			if s.Name == principal {
				return "user", true
			}
		case "Group":
			if s.Name == nsGroup {
				return "group:" + nsGroup, true
			}
			if s.Name == "system:serviceaccounts" {
				return "group:system:serviceaccounts", true
			}
			if s.Name == "system:authenticated" {
				return "group:system:authenticated", true
			}
		}
	}
	return "", false
}

func filterOtherSubjects(all []Subject, saNamespace, saName, principal string) []Subject {
	seen := make(map[string]bool)
	var others []Subject
	for _, s := range all {
		if s.Kind == "ServiceAccount" && s.Namespace == saNamespace && s.Name == saName {
			continue
		}
		if s.Kind == "User" && s.Name == principal {
			continue
		}
		key := fmt.Sprintf("%s/%s/%s", s.Kind, s.Namespace, s.Name)
		if !seen[key] {
			seen[key] = true
			others = append(others, s)
		}
	}
	return others
}

func bindingRoleNamespace(b BindingResource) string {
	if b.RoleRef.Kind == "ClusterRole" {
		return ""
	}
	return b.Namespace
}

func roleLookupKey(kind, namespace, name string) string {
	return fmt.Sprintf("%s|%s|%s", kind, namespace, name)
}

func splitResourceSubresource(raw string) (string, string) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		return raw[:idx], raw[idx+1:]
	}
	return raw, ""
}

// PermissionMatchesObserved checks whether a GrantedPermission covers an observed AALEntry.
// Handles RBAC wildcards (*), namespace scoping, subresource separation, and resourceNames.
func PermissionMatchesObserved(gp GrantedPermission, op AALEntry) bool {
	if op.IsNonResource {
		if gp.NonResourceURL == "" {
			return false
		}
		if gp.NonResourceURL != "*" && gp.NonResourceURL != op.NonResourceURL && !strings.HasPrefix(op.NonResourceURL, strings.TrimSuffix(gp.NonResourceURL, "*")) {
			return false
		}
		return gp.Verb == "*" || gp.Verb == op.Verb
	}
	if gp.NonResourceURL != "" {
		return false
	}
	// Namespace scope: empty NamespaceScope means cluster-wide (matches any namespace).
	if gp.NamespaceScope != "" && gp.NamespaceScope != op.TargetNamespace {
		return false
	}
	if gp.APIGroup != "*" && gp.APIGroup != op.APIGroup {
		return false
	}
	if gp.Resource != "*" && gp.Resource != op.Resource {
		return false
	}
	if gp.Subresource != "*" && gp.Subresource != op.Subresource {
		return false
	}
	if gp.Verb != "*" && gp.Verb != op.Verb {
		return false
	}
	if len(gp.ResourceNames) > 0 && op.ResourceName != "" {
		matchedName := false
		for _, rn := range gp.ResourceNames {
			if rn == op.ResourceName {
				matchedName = true
				break
			}
		}
		if !matchedName {
			return false
		}
	}
	return true
}

// ComparePermissions partitions granted permissions into observed vs unobserved alongside denied requests.
func ComparePermissions(inv PermissionInventory, aal AggregatedAuditLog) PermissionComparison {
	var observed []GrantedPermission
	var unobserved []GrantedPermission

	for _, gp := range inv.GrantedPermissions {
		matched := false
		for _, op := range aal.AuthorizedOperations {
			if PermissionMatchesObserved(gp, op) {
				matched = true
				break
			}
		}
		if matched {
			observed = append(observed, gp)
		} else {
			unobserved = append(unobserved, gp)
		}
	}
	if observed == nil {
		observed = []GrantedPermission{}
	}
	if unobserved == nil {
		unobserved = []GrantedPermission{}
	}
	denied := aal.DeniedOperations
	if denied == nil {
		denied = []AALEntry{}
	}

	return PermissionComparison{
		GrantedAndObserved: observed,
		GrantedNotObserved: unobserved,
		ObservedDenied:     denied,
		Note:               "Granted-but-unobserved permissions are NOT automatically unnecessary (rare, startup, failover, or scheduled operations may require them). Denied requests do NOT automatically imply missing legitimate permissions.",
	}
}
