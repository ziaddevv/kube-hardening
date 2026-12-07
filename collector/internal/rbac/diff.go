package rbac

import (
	"fmt"
	"sort"
)

// RBACChangeAction describes a single hypothetical or planned mutation to a namespaced Role or RoleBinding.
type RBACChangeAction struct {
	Operation string           `json:"operation"` // create | update | delete | replace_binding
	Kind      string           `json:"kind"`      // Role | RoleBinding
	Namespace string           `json:"namespace"`
	Name      string           `json:"name"`
	Role      *RoleResource    `json:"role,omitempty"`
	Binding   *BindingResource `json:"binding,omitempty"`
	Note      string           `json:"note,omitempty"`
}

// OrderedPlanStep represents one non-atomic execution step in an ordered RBAC change plan.
type OrderedPlanStep struct {
	Order        int    `json:"order"`
	Operation    string `json:"operation"` // create | update | delete
	Kind         string `json:"kind"`
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	GitFilePath  string `json:"git_file_path,omitempty"`
	Rationale    string `json:"rationale"`
	GapRiskNote  string `json:"gap_risk_note,omitempty"`
}

// PermissionDiffRow compares a concrete PermissionQuery before and after proposed RBAC changes.
type PermissionDiffRow struct {
	Query             PermissionQuery    `json:"query"`
	BeforeAllowed     bool               `json:"before_allowed"`
	AfterAllowed      bool               `json:"after_allowed"`
	BeforeWildcard    bool               `json:"before_wildcard,omitempty"`
	AfterWildcard     bool               `json:"after_wildcard,omitempty"`
	Status            string             `json:"status"` // preserved | removed | newly_granted | remaining_excessive | unchanged_denied
	ObservedAtRuntime bool               `json:"observed_at_runtime"`
	RequiredByTruth   bool               `json:"required_by_truth,omitempty"`
	BeforeSources     []PermissionSource `json:"before_sources,omitempty"`
	AfterSources      []PermissionSource `json:"after_sources,omitempty"`
}

// EvaluatedUniverse explicitly documents the finite permission set evaluated during before/after diffing
// so wildcard or broad coverage claims are never overstated.
type EvaluatedUniverse struct {
	Namespace      string   `json:"namespace"`
	TotalQueries   int      `json:"total_queries"`
	IncludesWildcards bool  `json:"includes_wildcards"`
	Note           string   `json:"note"`
}

// AffectedSubjectImpact captures another identity impacted by modifying or deleting a shared Role/Binding.
type AffectedSubjectImpact struct {
	Subject     Subject `json:"subject"`
	RoleName    string  `json:"role_name"`
	BindingName string  `json:"binding_name"`
	Impact      string  `json:"impact"`
}

// EffectivePermissionDiff is the complete deterministic offline before-and-after RBAC comparison.
type EffectivePermissionDiff struct {
	SnapshotID                    string                  `json:"snapshot_id"`
	ServiceAccountID              string                  `json:"service_account_id"`
	PrincipalName                 string                  `json:"principal_name"`
	Namespace                     string                  `json:"namespace"`
	PermissionsBefore             []PermissionDiffRow     `json:"permissions_before"`
	PermissionsAfter              []PermissionDiffRow     `json:"permissions_after"`
	ComparisonTable               []PermissionDiffRow     `json:"comparison_table"`
	NewlyGranted                  []PermissionDiffRow     `json:"newly_granted"`
	RemovedPermissions            []PermissionDiffRow     `json:"removed_permissions"`
	UnchangedPermissions          []PermissionDiffRow     `json:"unchanged_permissions"`
	ObservedPermissionsAtRisk     []PermissionDiffRow     `json:"observed_permissions_at_risk"`
	RequiredPermissionsAtRisk     []PermissionDiffRow     `json:"required_permissions_at_risk"`
	RemainingExcessivePermissions []PermissionDiffRow     `json:"remaining_excessive_permissions"`
	AffectedSubjects              []AffectedSubjectImpact `json:"affected_subjects"`
	SharedRoleBlocked             bool                    `json:"shared_role_blocked"`
	SharedRoleBlockReasons        []string                `json:"shared_role_block_reasons,omitempty"`
	OrderedChangePlan             []OrderedPlanStep       `json:"ordered_change_plan"`
	TemporaryGapWarnings          []string                `json:"temporary_gap_warnings,omitempty"`
	UnsupportedSemantics          []string                `json:"unsupported_semantics,omitempty"`
	EvaluatedUniverse             EvaluatedUniverse       `json:"evaluated_universe"`
	BeforeSymbolicGrants          []SymbolicGrant         `json:"before_symbolic_grants,omitempty"`
	AfterSymbolicGrants           []SymbolicGrant         `json:"after_symbolic_grants,omitempty"`
}

// CompareEffectivePermissions simulates proposed Role/RoleBinding changes in-memory against a consistent
// RBACSnapshot (without mutating live cluster state) and computes full before/after permission differences,
// shared-role impact analysis, overlapping-binding provenance, and an ordered change plan.
func CompareEffectivePermissions(
	snap RBACSnapshot,
	saNamespace, saName string,
	changes []RBACChangeAction,
	observedAllowed []PermissionQuery,
	requiredQueries []PermissionQuery,
	extraUniverse []PermissionQuery,
) *EffectivePermissionDiff {
	principal := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	saID := fmt.Sprintf("%s:%s:%s", snap.ClusterID, saNamespace, saName)

	beforeModel := BuildEffectivePermissionModel(snap, saNamespace, saName)

	// 1. Analyze shared roles, immutable roleRef changes, and build hypothetical "after" snapshot
	afterRoles := append([]RoleResource(nil), snap.Roles...)
	afterBindings := append([]BindingResource(nil), snap.Bindings...)

	var affected []AffectedSubjectImpact
	var sharedBlockReasons []string
	var plan []OrderedPlanStep
	var gapWarnings []string
	var unsup []string
	unsup = append(unsup, beforeModel.UnsupportedSemantics...)

	roleIdx := func(roles []RoleResource, kind, ns, name string) int {
		for i, r := range roles {
			if r.Kind == kind && r.Namespace == ns && r.Name == name {
				return i
			}
		}
		return -1
	}
	bindIdx := func(bindings []BindingResource, kind, ns, name string) int {
		for i, b := range bindings {
			if b.Kind == kind && b.Namespace == ns && b.Name == name {
				return i
			}
		}
		return -1
	}

	// Track which roles are being modified/deleted in-place
	stepOrder := 0
	for _, ch := range changes {
		if ch.Kind == "ClusterRole" || ch.Kind == "ClusterRoleBinding" {
			unsup = append(unsup, fmt.Sprintf("Modification of cluster-scoped %s %q is unsupported in Phase 7C.", ch.Kind, ch.Name))
			continue
		}
		switch ch.Kind {
		case "Role":
			idx := roleIdx(afterRoles, "Role", ch.Namespace, ch.Name)
			if ch.Operation == "update" || ch.Operation == "delete" {
				// Check every binding in snap referencing this Role for unrelated subjects!
				for _, b := range snap.Bindings {
					if b.Kind == "RoleBinding" && b.Namespace == ch.Namespace && b.RoleRef.Kind == "Role" && b.RoleRef.Name == ch.Name {
						others := filterOtherSubjects(b.Subjects, saNamespace, saName, principal)
						for _, os := range others {
							affected = append(affected, AffectedSubjectImpact{
								Subject:     os,
								RoleName:    ch.Name,
								BindingName: b.Name,
								Impact:      fmt.Sprintf("Unrelated subject %s:%s/%s is bound to Role %s/%s via RoleBinding %s", os.Kind, os.Namespace, os.Name, ch.Namespace, ch.Name, b.Name),
							})
						}
					}
				}
				if len(affected) > 0 {
					sharedBlockReasons = append(sharedBlockReasons,
						fmt.Sprintf("In-place %s of shared Role %s/%s blocked: affects %d unrelated subject(s). Create a dedicated Role and update bindings instead.", ch.Operation, ch.Namespace, ch.Name, len(affected)))
				}
			}

			stepOrder++
			if ch.Operation == "delete" {
				if idx >= 0 {
					afterRoles = append(afterRoles[:idx], afterRoles[idx+1:]...)
				}
				plan = append(plan, OrderedPlanStep{
					Order:       stepOrder,
					Operation:   "delete",
					Kind:        "Role",
					Namespace:   ch.Namespace,
					Name:        ch.Name,
					GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/roles/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
					Rationale:   "Remove superseded namespaced Role after bindings no longer depend on it.",
				})
			} else if ch.Role != nil {
				r := *ch.Role
				if idx >= 0 {
					afterRoles[idx] = r
				} else {
					afterRoles = append(afterRoles, r)
				}
				plan = append(plan, OrderedPlanStep{
					Order:       stepOrder,
					Operation:   ch.Operation,
					Kind:        "Role",
					Namespace:   ch.Namespace,
					Name:        ch.Name,
					GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/roles/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
					Rationale:   "Apply least-privilege namespaced Role before binding updates so targets exist.",
				})
			}

		case "RoleBinding":
			idx := bindIdx(afterBindings, "RoleBinding", ch.Namespace, ch.Name)
			if ch.Operation == "delete" {
				if idx >= 0 {
					// Check unrelated subjects on deleted binding
					others := filterOtherSubjects(afterBindings[idx].Subjects, saNamespace, saName, principal)
					for _, os := range others {
						affected = append(affected, AffectedSubjectImpact{
							Subject:     os,
							RoleName:    afterBindings[idx].RoleRef.Name,
							BindingName: ch.Name,
							Impact:      fmt.Sprintf("Deleting RoleBinding %s/%s would remove access for unrelated subject %s:%s/%s", ch.Namespace, ch.Name, os.Kind, os.Namespace, os.Name),
						})
					}
					if len(others) > 0 {
						sharedBlockReasons = append(sharedBlockReasons,
							fmt.Sprintf("Deleting shared RoleBinding %s/%s blocked: contains %d unrelated subject(s). Update subjects list instead of deleting.", ch.Namespace, ch.Name, len(others)))
					}
					afterBindings = append(afterBindings[:idx], afterBindings[idx+1:]...)
				}
				stepOrder++
				plan = append(plan, OrderedPlanStep{
					Order:       stepOrder,
					Operation:   "delete",
					Kind:        "RoleBinding",
					Namespace:   ch.Namespace,
					Name:        ch.Name,
					GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/rolebindings/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
					Rationale:   "Remove superseded RoleBinding after replacement RoleBinding is active.",
				})
			} else if ch.Binding != nil {
				newB := *ch.Binding
				roleRefChanged := false
				if idx >= 0 {
					oldB := afterBindings[idx]
					if oldB.RoleRef.Kind != newB.RoleRef.Kind || oldB.RoleRef.Name != newB.RoleRef.Name || oldB.RoleRef.APIGroup != newB.RoleRef.APIGroup {
						roleRefChanged = true
					}
					afterBindings[idx] = newB
				} else {
					afterBindings = append(afterBindings, newB)
				}

				if roleRefChanged {
					// Kubernetes RoleBinding.roleRef is IMMUTABLE! Must delete & recreate!
					gapWarnings = append(gapWarnings,
						fmt.Sprintf("RoleBinding %s/%s changes immutable roleRef; Kubernetes requires delete+recreate, which creates a brief non-atomic authorization gap unless a new binding is created first.", ch.Namespace, ch.Name))
					stepOrder++
					plan = append(plan, OrderedPlanStep{
						Order:       stepOrder,
						Operation:   "delete",
						Kind:        "RoleBinding",
						Namespace:   ch.Namespace,
						Name:        ch.Name,
						GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/rolebindings/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
						Rationale:   "Delete existing RoleBinding because Kubernetes roleRef is immutable.",
						GapRiskNote: "Temporary authorization gap until replacement RoleBinding is recreated.",
					})
					stepOrder++
					plan = append(plan, OrderedPlanStep{
						Order:       stepOrder,
						Operation:   "create",
						Kind:        "RoleBinding",
						Namespace:   ch.Namespace,
						Name:        ch.Name,
						GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/rolebindings/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
						Rationale:   "Recreate RoleBinding pointing to the approved Role.",
					})
				} else {
					stepOrder++
					plan = append(plan, OrderedPlanStep{
						Order:       stepOrder,
						Operation:   ch.Operation,
						Kind:        "RoleBinding",
						Namespace:   ch.Namespace,
						Name:        ch.Name,
						GitFilePath: fmt.Sprintf("clusters/%s/namespaces/%s/rbac/rolebindings/%s.yaml", snap.ClusterID, ch.Namespace, ch.Name),
						Rationale:   "Bind target ServiceAccount to approved least-privilege Role.",
					})
				}
			}
		}
	}

	if len(plan) > 1 {
		gapWarnings = append(gapWarnings, "Multi-resource RBAC updates are not atomic in Kubernetes/Argo CD; Roles are ordered before RoleBindings and deletions last to minimize disruption.")
	}

	afterSnap := NewRBACSnapshot(snap.ClusterID, afterRoles, afterBindings)
	afterModel := BuildEffectivePermissionModel(afterSnap, saNamespace, saName)
	unsup = append(unsup, afterModel.UnsupportedSemantics...)

	// 2. Construct explicit finite evaluated permission universe:
	// union of all concrete granted permissions (before & after), observed runtime operations,
	// required ground-truth queries, and any caller-provided probes.
	universeMap := make(map[string]PermissionQuery)
	addQuery := func(q PermissionQuery) {
		if q.Resource == "" && q.NonResourceURL == "" {
			return
		}
		if q.Resource == "*" || q.Verb == "*" || q.APIGroup == "*" {
			return // symbolic wildcards are represented separately in SymbolicGrants
		}
		universeMap[q.TupleKey()] = q
	}

	for _, gp := range append(append([]GrantedPermission(nil), beforeModel.Inventory.GrantedPermissions...), afterModel.Inventory.GrantedPermissions...) {
		if gp.HasWildcard {
			continue
		}
		if gp.NonResourceURL != "" {
			addQuery(PermissionQuery{
				Verb:           gp.Verb,
				NonResourceURL: gp.NonResourceURL,
				IsNonResource:  true,
			})
			continue
		}
		ns := gp.NamespaceScope
		if ns == "" {
			ns = saNamespace
		}
		if len(gp.ResourceNames) > 0 {
			for _, rn := range gp.ResourceNames {
				addQuery(PermissionQuery{
					APIGroup:        gp.APIGroup,
					Resource:        gp.Resource,
					Subresource:     gp.Subresource,
					Verb:            gp.Verb,
					TargetNamespace: ns,
					ResourceName:    rn,
				})
			}
		} else {
			addQuery(PermissionQuery{
				APIGroup:        gp.APIGroup,
				Resource:        gp.Resource,
				Subresource:     gp.Subresource,
				Verb:            gp.Verb,
				TargetNamespace: ns,
			})
		}
	}

	observedSet := make(map[string]bool, len(observedAllowed))
	for _, q := range observedAllowed {
		observedSet[q.TupleKey()] = true
		addQuery(q)
	}
	requiredSet := make(map[string]bool, len(requiredQueries))
	for _, q := range requiredQueries {
		requiredSet[q.TupleKey()] = true
		addQuery(q)
	}
	for _, q := range extraUniverse {
		addQuery(q)
	}

	// Track which roles/bindings were targeted by this change bundle to detect overlapping remaining access
	targetedRoles := make(map[string]bool)
	for _, ch := range changes {
		if ch.Kind == "Role" {
			targetedRoles[ch.Namespace+"/"+ch.Name] = true
		}
	}

	keys := make([]string, 0, len(universeMap))
	for k := range universeMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	diff := &EffectivePermissionDiff{
		SnapshotID:                    snap.SnapshotID,
		ServiceAccountID:              saID,
		PrincipalName:                 principal,
		Namespace:                     saNamespace,
		PermissionsBefore:             []PermissionDiffRow{},
		PermissionsAfter:              []PermissionDiffRow{},
		ComparisonTable:               []PermissionDiffRow{},
		NewlyGranted:                  []PermissionDiffRow{},
		RemovedPermissions:            []PermissionDiffRow{},
		UnchangedPermissions:          []PermissionDiffRow{},
		ObservedPermissionsAtRisk:     []PermissionDiffRow{},
		RequiredPermissionsAtRisk:     []PermissionDiffRow{},
		RemainingExcessivePermissions: []PermissionDiffRow{},
		AffectedSubjects:              affected,
		SharedRoleBlocked:             len(sharedBlockReasons) > 0,
		SharedRoleBlockReasons:        sharedBlockReasons,
		OrderedChangePlan:             plan,
		TemporaryGapWarnings:          gapWarnings,
		UnsupportedSemantics:          dedupeStrings(unsup),
		EvaluatedUniverse: EvaluatedUniverse{
			Namespace:         saNamespace,
			TotalQueries:      len(keys),
			IncludesWildcards: len(beforeModel.SymbolicGrants) > 0 || len(afterModel.SymbolicGrants) > 0,
			Note:              "Evaluated over the finite union of concrete granted permissions (before/after), observed AAL operations, and supplied test queries. Broad wildcard rules are tracked separately in symbolic_grants.",
		},
		BeforeSymbolicGrants: beforeModel.SymbolicGrants,
		AfterSymbolicGrants:  afterModel.SymbolicGrants,
	}

	for _, k := range keys {
		q := universeMap[k]
		bDec := beforeModel.EvaluatePermission(q)
		aDec := afterModel.EvaluatePermission(q)
		obs := observedSet[k]
		req := requiredSet[k]

		row := PermissionDiffRow{
			Query:             q,
			BeforeAllowed:     bDec.Allowed,
			AfterAllowed:      aDec.Allowed,
			BeforeWildcard:    bDec.MatchedByWildcard,
			AfterWildcard:     aDec.MatchedByWildcard,
			ObservedAtRuntime: obs,
			RequiredByTruth:   req,
			BeforeSources:     bDec.Sources,
			AfterSources:      aDec.Sources,
		}

		if bDec.Allowed {
			diff.PermissionsBefore = append(diff.PermissionsBefore, row)
		}
		if aDec.Allowed {
			diff.PermissionsAfter = append(diff.PermissionsAfter, row)
		}

		switch {
		case !bDec.Allowed && aDec.Allowed:
			row.Status = "newly_granted"
			diff.NewlyGranted = append(diff.NewlyGranted, row)
		case bDec.Allowed && !aDec.Allowed:
			row.Status = "removed"
			diff.RemovedPermissions = append(diff.RemovedPermissions, row)
			if obs {
				diff.ObservedPermissionsAtRisk = append(diff.ObservedPermissionsAtRisk, row)
			}
			if req {
				diff.RequiredPermissionsAtRisk = append(diff.RequiredPermissionsAtRisk, row)
			}
		case bDec.Allowed && aDec.Allowed:
			// Check if the permission was NOT observed, came from a targeted Role before,
			// and STILL remains granted after via a DIFFERENT (overlapping) binding!
			if !obs && !req && hasOtherNonSystemSource(aDec.Sources, targetedRoles) {
				row.Status = "remaining_excessive"
				diff.RemainingExcessivePermissions = append(diff.RemainingExcessivePermissions, row)
			} else {
				row.Status = "preserved"
			}
			diff.UnchangedPermissions = append(diff.UnchangedPermissions, row)
		default:
			row.Status = "unchanged_denied"
		}

		diff.ComparisonTable = append(diff.ComparisonTable, row)
	}

	return diff
}

func hasOtherNonSystemSource(sources []PermissionSource, targetedRoles map[string]bool) bool {
	if len(targetedRoles) == 0 {
		return false
	}
	for _, s := range sources {
		if s.IsSystemRole {
			continue
		}
		if !targetedRoles[s.RoleNamespace+"/"+s.RoleName] {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
