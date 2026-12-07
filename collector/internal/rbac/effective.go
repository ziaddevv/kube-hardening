package rbac

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// PermissionQuery represents a single concrete Kubernetes authorization request to evaluate offline.
type PermissionQuery struct {
	APIGroup        string `json:"api_group"`
	Resource        string `json:"resource"`
	Subresource     string `json:"subresource,omitempty"`
	Verb            string `json:"verb"`
	TargetNamespace string `json:"target_namespace,omitempty"` // "" for cluster-scoped or non-resource
	ResourceName    string `json:"resource_name,omitempty"`
	NonResourceURL  string `json:"non_resource_url,omitempty"`
	IsNonResource   bool   `json:"is_non_resource,omitempty"`
}

// TupleKey returns a stable canonical identifier for a PermissionQuery.
func (q PermissionQuery) TupleKey() string {
	if q.IsNonResource || q.NonResourceURL != "" {
		return fmt.Sprintf("nonres:%s:%s", strings.ToLower(q.Verb), q.NonResourceURL)
	}
	res := strings.ToLower(q.Resource)
	if q.Subresource != "" {
		res = res + "/" + strings.ToLower(q.Subresource)
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s",
		strings.ToLower(q.TargetNamespace),
		strings.ToLower(q.APIGroup),
		res,
		strings.ToLower(q.Verb),
		q.ResourceName,
	)
}

// EffectiveDecision is the deterministic offline RBAC evaluation result for a single PermissionQuery.
type EffectiveDecision struct {
	Query                PermissionQuery    `json:"query"`
	Allowed              bool               `json:"allowed"`
	MatchedByWildcard    bool               `json:"matched_by_wildcard"`
	Sources              []PermissionSource `json:"sources,omitempty"`
	UnsupportedSemantics []string           `json:"unsupported_semantics,omitempty"`
}

// SymbolicGrant preserves broad/wildcard rules without inaccurate Cartesian product expansion.
type SymbolicGrant struct {
	APIGroups       []string         `json:"api_groups,omitempty"`
	Resources       []string         `json:"resources,omitempty"`
	Verbs           []string         `json:"verbs,omitempty"`
	ResourceNames   []string         `json:"resource_names,omitempty"`
	NonResourceURLs []string         `json:"non_resource_urls,omitempty"`
	NamespaceScope  string           `json:"namespace_scope"` // "" = cluster-wide
	Source          PermissionSource `json:"source"`
}

// EffectivePermissionModel is the complete offline RBAC model for a target ServiceAccount identity.
type EffectivePermissionModel struct {
	SnapshotID           string               `json:"snapshot_id"`
	ClusterID            string               `json:"cluster_id"`
	ServiceAccountID     string               `json:"service_account_id"`
	PrincipalName        string               `json:"principal_name"`
	ServiceAccountNS     string               `json:"service_account_namespace"`
	ServiceAccountName   string               `json:"service_account_name"`
	EvaluatedGroups      []string             `json:"evaluated_groups"`
	EvaluatedAt          time.Time            `json:"evaluated_at"`
	Inventory            PermissionInventory  `json:"inventory"`
	SymbolicGrants       []SymbolicGrant      `json:"symbolic_grants"`
	UnsupportedSemantics []string             `json:"unsupported_semantics,omitempty"`
	SemanticsDisclaimer  string               `json:"semantics_disclaimer"`
	boundRules           []boundRuleWithScope // internal compiled index for exact query evaluation
}

type boundRuleWithScope struct {
	rule           PolicyRule
	scopeNamespace string // "" = cluster-wide (ClusterRoleBinding), non-empty = RoleBinding namespace
	isClusterRole  bool
	source         PermissionSource
}

// RBACSnapshot captures a consistent point-in-time view of cluster RBAC objects for offline analysis.
type RBACSnapshot struct {
	SnapshotID string            `json:"snapshot_id"`
	ClusterID  string            `json:"cluster_id"`
	CapturedAt time.Time         `json:"captured_at"`
	Roles      []RoleResource    `json:"roles"`
	Bindings   []BindingResource `json:"bindings"`
}

// NewRBACSnapshot constructs a consistent, content-addressed snapshot of all Roles & Bindings.
func NewRBACSnapshot(clusterID string, roles []RoleResource, bindings []BindingResource) RBACSnapshot {
	rolesCopy := append([]RoleResource(nil), roles...)
	bindingsCopy := append([]BindingResource(nil), bindings...)
	sort.Slice(rolesCopy, func(i, j int) bool {
		return rolesCopy[i].Kind+"/"+rolesCopy[i].Namespace+"/"+rolesCopy[i].Name <
			rolesCopy[j].Kind+"/"+rolesCopy[j].Namespace+"/"+rolesCopy[j].Name
	})
	sort.Slice(bindingsCopy, func(i, j int) bool {
		return bindingsCopy[i].Kind+"/"+bindingsCopy[i].Namespace+"/"+bindingsCopy[i].Name <
			bindingsCopy[j].Kind+"/"+bindingsCopy[j].Namespace+"/"+bindingsCopy[j].Name
	})

	h := sha256.New()
	for _, r := range rolesCopy {
		fmt.Fprintf(h, "R:%s/%s/%s:%s:%s\n", r.Kind, r.Namespace, r.Name, r.UID, r.ResourceVersion)
	}
	for _, b := range bindingsCopy {
		fmt.Fprintf(h, "B:%s/%s/%s:%s:%s\n", b.Kind, b.Namespace, b.Name, b.UID, b.ResourceVersion)
	}
	return RBACSnapshot{
		SnapshotID: "snap_" + hex.EncodeToString(h.Sum(nil))[:16],
		ClusterID:  clusterID,
		CapturedAt: time.Now().UTC(),
		Roles:      rolesCopy,
		Bindings:   bindingsCopy,
	}
}

// ResolveAggregatedClusterRoleRules merges rules from matching child ClusterRoles into aggregated ClusterRoles
// when the stored aggregated ClusterRole has empty rules (e.g. offline hypothetical snapshots).
func ResolveAggregatedClusterRoleRules(roles []RoleResource) []RoleResource {
	enriched := ResolveAggregatedClusterRoles(roles)
	byName := make(map[string]RoleResource, len(enriched))
	for _, r := range enriched {
		if r.Kind == "ClusterRole" {
			byName[r.Name] = r
		}
	}
	for i := range enriched {
		if enriched[i].Kind == "ClusterRole" && enriched[i].IsAggregated && len(enriched[i].Rules) == 0 && len(enriched[i].AggregatedFromRoles) > 0 {
			var merged []PolicyRule
			for _, childName := range enriched[i].AggregatedFromRoles {
				if child, ok := byName[childName]; ok {
					merged = append(merged, child.Rules...)
				}
			}
			enriched[i].Rules = merged
		}
	}
	return enriched
}

// BuildEffectivePermissionModel compiles the complete additive RBAC permission model for a ServiceAccount
// across all Roles, ClusterRoles (incl. aggregated), RoleBindings, and ClusterRoleBindings.
func BuildEffectivePermissionModel(snap RBACSnapshot, saNamespace, saName string) *EffectivePermissionModel {
	principal := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	saID := fmt.Sprintf("%s:%s:%s", snap.ClusterID, saNamespace, saName)
	groups := []string{
		"system:serviceaccounts",
		fmt.Sprintf("system:serviceaccounts:%s", saNamespace),
		"system:authenticated",
	}

	enrichedRoles := ResolveAggregatedClusterRoleRules(snap.Roles)
	inv := ResolvePermissionInventory(snap.ClusterID, saNamespace, saName, enrichedRoles, snap.Bindings)

	roleByKey := make(map[string]RoleResource, len(enrichedRoles))
	for _, r := range enrichedRoles {
		roleByKey[roleLookupKey(r.Kind, r.Namespace, r.Name)] = r
	}

	subjectsByRoleKey := make(map[string][]Subject)
	for _, b := range snap.Bindings {
		rk := roleLookupKey(b.RoleRef.Kind, bindingRoleNamespace(b), b.RoleRef.Name)
		subjectsByRoleKey[rk] = append(subjectsByRoleKey[rk], b.Subjects...)
	}

	model := &EffectivePermissionModel{
		SnapshotID:         snap.SnapshotID,
		ClusterID:          snap.ClusterID,
		ServiceAccountID:   saID,
		PrincipalName:      principal,
		ServiceAccountNS:   saNamespace,
		ServiceAccountName: saName,
		EvaluatedGroups:    groups,
		EvaluatedAt:        time.Now().UTC(),
		Inventory:          inv,
		SymbolicGrants:     []SymbolicGrant{},
		SemanticsDisclaimer: "Offline deterministic RBAC model covering Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings. " +
			"Does not model non-RBAC authorizers (such as Node authorizer or webhooks) or admission controllers; verify live decisions with SubjectAccessReview.",
	}

	unsupSeen := make(map[string]bool)
	addUnsup := func(msg string) {
		if !unsupSeen[msg] {
			unsupSeen[msg] = true
			model.UnsupportedSemantics = append(model.UnsupportedSemantics, msg)
		}
	}

	for _, b := range snap.Bindings {
		matchedVia, matched := matchBindingForServiceAccount(b, saNamespace, saName, principal)
		if !matched {
			continue
		}
		roleNS := bindingRoleNamespace(b)
		rk := roleLookupKey(b.RoleRef.Kind, roleNS, b.RoleRef.Name)
		role, ok := roleByKey[rk]
		if !ok {
			addUnsup(fmt.Sprintf("%s %s/%s references unresolved %s %q", b.Kind, b.Namespace, b.Name, b.RoleRef.Kind, b.RoleRef.Name))
			continue
		}

		otherSubjects := filterOtherSubjects(subjectsByRoleKey[rk], saNamespace, saName, principal)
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
			IsSharedRole:     len(otherSubjects) > 0,
			IsSystemRole:     role.IsSystemManaged,
			AggregatedFrom:   role.AggregatedFromRoles,
		}

		for _, rule := range role.Rules {
			// Detect Kubernetes RBAC semantic edge cases explicitly
			if len(rule.NonResourceURLs) > 0 && (role.Kind != "ClusterRole" || b.Kind != "ClusterRoleBinding") {
				addUnsup(fmt.Sprintf("%s %q declares nonResourceURLs under %s %q; Kubernetes only honors nonResourceURLs via ClusterRole + ClusterRoleBinding.", role.Kind, role.Name, b.Kind, b.Name))
			}
			if len(rule.ResourceNames) > 0 {
				for _, v := range rule.Verbs {
					vl := strings.ToLower(strings.TrimSpace(v))
					if vl == "create" || vl == "deletecollection" {
						addUnsup(fmt.Sprintf("%s %q restricts verb %q with resourceNames %v; Kubernetes does not support resourceNames for top-level %q.", role.Kind, role.Name, vl, rule.ResourceNames, vl))
					}
					if vl == "list" || vl == "watch" {
						addUnsup(fmt.Sprintf("%s %q restricts verb %q with resourceNames %v; Kubernetes requires a metadata.name field selector for name-restricted %q.", role.Kind, role.Name, vl, rule.ResourceNames, vl))
					}
				}
			}

			model.boundRules = append(model.boundRules, boundRuleWithScope{
				rule:           rule,
				scopeNamespace: scopeNS,
				isClusterRole:  role.Kind == "ClusterRole",
				source:         src,
			})

			if ruleHasWildcard(rule) {
				model.SymbolicGrants = append(model.SymbolicGrants, SymbolicGrant{
					APIGroups:       rule.APIGroups,
					Resources:       rule.Resources,
					Verbs:           rule.Verbs,
					ResourceNames:   rule.ResourceNames,
					NonResourceURLs: rule.NonResourceURLs,
					NamespaceScope:  scopeNS,
					Source:          src,
				})
			}
		}
	}

	sort.Strings(model.UnsupportedSemantics)
	return model
}

func ruleHasWildcard(r PolicyRule) bool {
	for _, s := range r.APIGroups {
		if s == "*" {
			return true
		}
	}
	for _, s := range r.Resources {
		if s == "*" || strings.HasSuffix(s, "/*") || strings.HasPrefix(s, "*/") {
			return true
		}
	}
	for _, s := range r.Verbs {
		if s == "*" {
			return true
		}
	}
	for _, s := range r.NonResourceURLs {
		if s == "*" || strings.HasSuffix(s, "/*") {
			return true
		}
	}
	return false
}

// EvaluatePermission determines whether the identity is granted the exact PermissionQuery
// according to Kubernetes additive RBAC semantics, returning every matching PermissionSource.
func (m *EffectivePermissionModel) EvaluatePermission(q PermissionQuery) EffectiveDecision {
	dec := EffectiveDecision{Query: q}
	reqVerb := strings.ToLower(strings.TrimSpace(q.Verb))
	reqGroup := strings.TrimSpace(q.APIGroup)
	reqRes := strings.ToLower(strings.TrimSpace(q.Resource))
	reqSub := strings.ToLower(strings.TrimSpace(q.Subresource))
	reqFullRes := reqRes
	if reqSub != "" {
		reqFullRes = reqRes + "/" + reqSub
	}

	seenSource := make(map[string]bool)
	for _, br := range m.boundRules {
		// 1. Non-resource URL path (ClusterRole + ClusterRoleBinding only!)
		if q.IsNonResource || q.NonResourceURL != "" {
			if br.scopeNamespace != "" || !br.isClusterRole || len(br.rule.NonResourceURLs) == 0 {
				continue
			}
			urlMatch, urlWild := matchNonResourceURL(br.rule.NonResourceURLs, q.NonResourceURL)
			verbMatch, verbWild := matchStringSlice(br.rule.Verbs, reqVerb)
			if urlMatch && verbMatch {
				dec.Allowed = true
				if urlWild || verbWild {
					dec.MatchedByWildcard = true
				}
				srcKey := br.source.BindingID + "|" + br.source.RoleID
				if !seenSource[srcKey] {
					seenSource[srcKey] = true
					dec.Sources = append(dec.Sources, br.source)
				}
			}
			continue
		}

		// 2. Namespace scope check:
		// RoleBinding (scopeNamespace != "") grants access ONLY in its own namespace, never cluster-wide or in another namespace.
		if br.scopeNamespace != "" {
			if q.TargetNamespace == "" || q.TargetNamespace != br.scopeNamespace {
				continue
			}
		}

		// 3. API group match (core group is "")
		if len(br.rule.Resources) == 0 {
			continue
		}
		groups := br.rule.APIGroups
		if len(groups) == 0 {
			groups = []string{""}
		}
		grpMatch, grpWild := matchStringSlice(groups, reqGroup)
		if !grpMatch {
			continue
		}

		// 4. Resource + subresource match (distinct from parent resource!)
		resMatch, resWild := matchResource(br.rule.Resources, reqRes, reqSub, reqFullRes)
		if !resMatch {
			continue
		}

		// 5. Verb match
		verbMatch, verbWild := matchStringSlice(br.rule.Verbs, reqVerb)
		if !verbMatch {
			continue
		}

		// 6. ResourceNames match
		if len(br.rule.ResourceNames) > 0 {
			// Kubernetes does not allow resourceNames on top-level create or deletecollection
			if reqVerb == "create" || reqVerb == "deletecollection" {
				dec.UnsupportedSemantics = append(dec.UnsupportedSemantics,
					fmt.Sprintf("Rule in %s/%s specifies resourceNames with verb %q (unsupported by Kubernetes RBAC).", br.source.RoleKind, br.source.RoleName, reqVerb))
				continue
			}
			if q.ResourceName == "" {
				// Unrestricted request (e.g. list/watch all) is NOT satisfied by a resourceNames-restricted rule
				continue
			}
			if !containsExact(br.rule.ResourceNames, q.ResourceName) {
				continue
			}
		}

		dec.Allowed = true
		if grpWild || resWild || verbWild {
			dec.MatchedByWildcard = true
		}
		srcKey := br.source.BindingID + "|" + br.source.RoleID
		if !seenSource[srcKey] {
			seenSource[srcKey] = true
			dec.Sources = append(dec.Sources, br.source)
		}
	}

	return dec
}

func matchStringSlice(allowed []string, target string) (matched bool, wildcard bool) {
	t := strings.ToLower(strings.TrimSpace(target))
	for _, a := range allowed {
		al := strings.ToLower(strings.TrimSpace(a))
		if al == "*" {
			return true, true
		}
		if al == t {
			return true, false
		}
	}
	return false, false
}

func matchResource(allowed []string, reqRes, reqSub, reqFullRes string) (matched bool, wildcard bool) {
	for _, raw := range allowed {
		al := strings.ToLower(strings.TrimSpace(raw))
		if al == "*" {
			return true, true
		}
		if al == reqFullRes {
			return true, false
		}
		// Match "pods/*" against "pods/log", or "*/status" against "pods/status"
		if reqSub != "" {
			if al == reqRes+"/*" || al == "*/"+reqSub {
				return true, true
			}
		}
		// IMPORTANT Kubernetes RBAC invariant: "pods" does NOT grant "pods/log" or "pods/exec"!
	}
	return false, false
}

func matchNonResourceURL(allowed []string, target string) (matched bool, wildcard bool) {
	for _, raw := range allowed {
		if raw == "*" {
			return true, true
		}
		if raw == target {
			return true, false
		}
		if strings.HasSuffix(raw, "*") {
			prefix := strings.TrimSuffix(raw, "*")
			if strings.HasPrefix(target, prefix) {
				return true, true
			}
		}
	}
	return false, false
}

func containsExact(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

// ComputeManifestBundleHash returns a canonical SHA-256 hash over one or more YAML/JSON manifest documents.
func ComputeManifestBundleHash(docs []json.RawMessage) string {
	h := sha256.New()
	for i, d := range docs {
		var canonical any
		if err := json.Unmarshal(d, &canonical); err == nil {
			if b, err := json.Marshal(canonical); err == nil {
				fmt.Fprintf(h, "%d:%s\n", i, string(b))
				continue
			}
		}
		fmt.Fprintf(h, "%d:%s\n", i, strings.TrimSpace(string(d)))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
