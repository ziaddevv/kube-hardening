package rbac

import (
	"testing"
	"time"
)

func TestResolvePermissionInventoryOverlappingBindingsSharedRolesAndAggregation(t *testing.T) {
	roles := []RoleResource{
		ParseRoleFromJSON("security-lab", "r-1", "Role", "argus-rbac-test", "config-reader", "1", []byte(`{
			"rules": [
				{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]},
				{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}
			]
		}`)),
		ParseRoleFromJSON("security-lab", "r-2", "Role", "argus-rbac-test", "config-overlap", "2", []byte(`{
			"rules": [
				{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"]}
			]
		}`)),
		ParseRoleFromJSON("security-lab", "cr-leaf", "ClusterRole", "", "argus-leaf-reader", "3", []byte(`{
			"metadata": {"labels": {"argus.io/aggregate": "true"}},
			"rules": [{"apiGroups": [""], "resources": ["events"], "verbs": ["get"]}]
		}`)),
		ParseRoleFromJSON("security-lab", "cr-agg", "ClusterRole", "", "argus-aggregated", "4", []byte(`{
			"aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"argus.io/aggregate": "true"}}]},
			"rules": [{"apiGroups": [""], "resources": ["events"], "verbs": ["get"]}]
		}`)),
	}

	bindings := []BindingResource{
		ParseBindingFromJSON("security-lab", "rb-1", "RoleBinding", "argus-rbac-test", "bind-1", "10", []byte(`{
			"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "config-reader"},
			"subjects": [
				{"kind": "ServiceAccount", "name": "config-writer", "namespace": "argus-rbac-test"},
				{"kind": "ServiceAccount", "name": "other-worker", "namespace": "argus-rbac-test"}
			]
		}`)),
		ParseBindingFromJSON("security-lab", "rb-2", "RoleBinding", "argus-rbac-test", "bind-2", "11", []byte(`{
			"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "config-overlap"},
			"subjects": [
				{"kind": "User", "name": "system:serviceaccount:argus-rbac-test:config-writer"}
			]
		}`)),
		ParseBindingFromJSON("security-lab", "rb-3", "RoleBinding", "argus-rbac-test", "bind-ns-clusterrole", "12", []byte(`{
			"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "argus-aggregated"},
			"subjects": [
				{"kind": "Group", "name": "system:serviceaccounts:argus-rbac-test"}
			]
		}`)),
	}

	inv := ResolvePermissionInventory("security-lab", "argus-rbac-test", "config-writer", roles, bindings)

	if len(inv.Bindings) != 3 {
		t.Fatalf("expected 3 matched bindings (SA, User, Group), got %d", len(inv.Bindings))
	}
	if len(inv.SharedRoleWarnings) == 0 {
		t.Fatal("expected shared role warning because config-reader is bound to other-worker")
	}

	// Verify overlapping binding preserved 2 sources on configmaps/get
	var cmGet *GrantedPermission
	var eventsGet *GrantedPermission
	for i := range inv.GrantedPermissions {
		gp := &inv.GrantedPermissions[i]
		if gp.Resource == "configmaps" && gp.Verb == "get" {
			cmGet = gp
		}
		if gp.Resource == "events" && gp.Verb == "get" {
			eventsGet = gp
		}
	}
	if cmGet == nil || cmGet.SourceCount != 2 {
		t.Fatalf("expected configmaps/get to have 2 overlapping sources, got %+v", cmGet)
	}
	// Verify RoleBinding referencing ClusterRole is properly namespace-scoped AND tracks aggregated ClusterRole source
	if eventsGet == nil || eventsGet.NamespaceScope != "argus-rbac-test" {
		t.Fatalf("expected events/get scoped to argus-rbac-test, got %+v", eventsGet)
	}
	if len(eventsGet.Sources) == 0 || len(eventsGet.Sources[0].AggregatedFrom) != 1 || eventsGet.Sources[0].AggregatedFrom[0] != "argus-leaf-reader" {
		t.Fatalf("expected aggregated ClusterRole provenance, got %+v", eventsGet.Sources)
	}

	// Test permission comparison & deterministic findings (including shared SA + pods/exec + unobserved)
	now := time.Now().UTC()
	aal := AggregatedAuditLog{
		AuthorizedOperations: []AALEntry{
			{APIGroup: "", Resource: "configmaps", Verb: "get", TargetNamespace: "argus-rbac-test", AuthorizedCount: 15, FirstSeenAt: now, LastSeenAt: now},
		},
		DeniedOperations: []AALEntry{
			{APIGroup: "", Resource: "secrets", Verb: "list", TargetNamespace: "argus-rbac-test", DeniedCount: 2, FirstSeenAt: now, LastSeenAt: now},
		},
	}
	cmp := ComparePermissions(inv, aal)
	if len(cmp.GrantedAndObserved) != 1 || len(cmp.GrantedNotObserved) == 0 || len(cmp.ObservedDenied) != 1 {
		t.Fatalf("unexpected permission comparison: observed=%d unobs=%d denied=%d",
			len(cmp.GrantedAndObserved), len(cmp.GrantedNotObserved), len(cmp.ObservedDenied))
	}

	identity := ServiceAccountSummary{
		ID:        "security-lab:argus-rbac-test:config-writer",
		Namespace: "argus-rbac-test",
		Name:      "config-writer",
		AssociatedWorkloads: []AssociatedWorkload{
			{WorkloadID: "wl:1", Name: "worker-a", Status: "active"},
			{WorkloadID: "wl:2", Name: "worker-b", Status: "active"},
		},
	}
	findings := EvaluateFindings(identity, inv, cmp)
	cats := map[string]bool{}
	for _, f := range findings {
		cats[f.Category] = true
	}
	for _, mustHave := range []string{"shared_service_account", "shared_role", "pod_exec", "unobserved_granted_permissions"} {
		if !cats[mustHave] {
			t.Fatalf("expected finding category %q, got %v", mustHave, cats)
		}
	}
}
