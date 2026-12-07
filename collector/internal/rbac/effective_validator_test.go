package rbac

import (
	"context"
	"testing"
)

func TestEffectivePermissionAnalyzerSemantics(t *testing.T) {
	roles := []RoleResource{
		{
			ID: "c:r1", Kind: "Role", Namespace: "ns-a", Name: "pod-reader",
			Rules: []PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}},
				{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"cfg-1"}, Verbs: []string{"get", "patch"}},
				{APIGroups: []string{""}, Resources: []string{"events"}, ResourceNames: []string{"ev-1"}, Verbs: []string{"create"}},
			},
		},
		{
			ID: "c:cr1", Kind: "ClusterRole", Name: "ns-scoped-clusterrole",
			Rules: []PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"services"}, Verbs: []string{"list"}},
			},
		},
		{
			ID: "c:cr-child", Kind: "ClusterRole", Name: "agg-child",
			Labels: map[string]string{"rbac.example.com/agg": "true"},
			Rules: []PolicyRule{
				{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"get"}},
			},
		},
		{
			ID: "c:cr-parent", Kind: "ClusterRole", Name: "agg-parent",
			IsAggregated:     true,
			RawConfiguration: []byte(`{"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"rbac.example.com/agg":"true"}}]}}`),
		},
		{
			ID: "c:cr-nonres", Kind: "ClusterRole", Name: "healthz-reader",
			Rules: []PolicyRule{
				{NonResourceURLs: []string{"/healthz", "/metrics/*"}, Verbs: []string{"get"}},
			},
		},
	}

	bindings := []BindingResource{
		{
			ID: "c:b1", Kind: "RoleBinding", Namespace: "ns-a", Name: "rb-sa",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "pod-reader"},
			Subjects: []Subject{{Kind: "ServiceAccount", Namespace: "ns-a", Name: "worker"}},
		},
		{
			// RoleBinding in ns-b referencing a ClusterRole for SA in ns-a -> grants ONLY in ns-b!
			ID: "c:b2", Kind: "RoleBinding", Namespace: "ns-b", Name: "rb-cross-ns",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "ns-scoped-clusterrole"},
			Subjects: []Subject{{Kind: "ServiceAccount", Namespace: "ns-a", Name: "worker"}},
		},
		{
			// Group binding for system:serviceaccounts:ns-a -> aggregated ClusterRole
			ID: "c:b3", Kind: "ClusterRoleBinding", Name: "crb-group-agg",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "agg-parent"},
			Subjects: []Subject{{Kind: "Group", Name: "system:serviceaccounts:ns-a"}},
		},
		{
			// system:authenticated nonResourceURLs
			ID: "c:b4", Kind: "ClusterRoleBinding", Name: "crb-nonres",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "healthz-reader"},
			Subjects: []Subject{{Kind: "Group", Name: "system:authenticated"}},
		},
	}

	snap := NewRBACSnapshot("security-lab", roles, bindings)
	model := BuildEffectivePermissionModel(snap, "ns-a", "worker")

	// 1. Allowed: get pods in ns-a
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "pods", Verb: "get", TargetNamespace: "ns-a"}); !d.Allowed || len(d.Sources) != 1 {
		t.Fatalf("expected get pods in ns-a allowed with 1 source, got %+v", d)
	}
	// 2. Denied: pods does NOT grant pods/log (subresource distinction!)
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "pods", Subresource: "log", Verb: "get", TargetNamespace: "ns-a"}); d.Allowed {
		t.Fatalf("pods must NOT grant pods/log subresource")
	}
	// 3. RoleBinding -> ClusterRole in ns-b grants list services in ns-b ONLY, NOT in ns-a or cluster-wide!
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "services", Verb: "list", TargetNamespace: "ns-b"}); !d.Allowed {
		t.Fatalf("expected list services allowed in ns-b via RoleBinding->ClusterRole")
	}
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "services", Verb: "list", TargetNamespace: "ns-a"}); d.Allowed {
		t.Fatalf("RoleBinding in ns-b must NOT grant list services in ns-a")
	}
	// 4. Aggregated ClusterRole via system:serviceaccounts:ns-a group
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "apps", Resource: "deployments", Verb: "get", TargetNamespace: "ns-c"}); !d.Allowed {
		t.Fatalf("expected aggregated ClusterRole via group subject to grant get apps/deployments")
	}
	// 5. ResourceNames: patch cfg-1 allowed, patch cfg-2 denied, unrestricted patch denied
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "configmaps", Verb: "patch", TargetNamespace: "ns-a", ResourceName: "cfg-1"}); !d.Allowed {
		t.Fatalf("expected patch configmaps/cfg-1 allowed")
	}
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "configmaps", Verb: "patch", TargetNamespace: "ns-a", ResourceName: "cfg-2"}); d.Allowed {
		t.Fatalf("expected patch configmaps/cfg-2 denied")
	}
	// 6. Top-level create with resourceNames is NOT honored and flagged as unsupported semantics
	if d := model.EvaluatePermission(PermissionQuery{APIGroup: "", Resource: "events", Verb: "create", TargetNamespace: "ns-a", ResourceName: "ev-1"}); d.Allowed {
		t.Fatalf("expected create with resourceNames not honored by RBAC model")
	}
	if len(model.UnsupportedSemantics) == 0 {
		t.Fatalf("expected unsupported semantics recorded for create with resourceNames")
	}
	// 7. Non-resource URLs via ClusterRoleBinding
	if d := model.EvaluatePermission(PermissionQuery{IsNonResource: true, NonResourceURL: "/healthz", Verb: "get"}); !d.Allowed {
		t.Fatalf("expected /healthz allowed via ClusterRoleBinding")
	}
	if d := model.EvaluatePermission(PermissionQuery{IsNonResource: true, NonResourceURL: "/metrics/cadvisor", Verb: "get"}); !d.Allowed || !d.MatchedByWildcard {
		t.Fatalf("expected /metrics/cadvisor matched by /metrics/* wildcard")
	}
}

func TestCompareEffectivePermissionsSharedRoleAndOverlappingBindings(t *testing.T) {
	roles := []RoleResource{
		{
			ID: "c:r-broad", Kind: "Role", Namespace: "argus-rbac-test", Name: "broad-role",
			Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods", "services"}, Verbs: []string{"get", "delete"}}},
		},
		{
			ID: "c:r-overlap", Kind: "Role", Namespace: "argus-rbac-test", Name: "overlap-role",
			Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"services"}, Verbs: []string{"get"}}},
		},
		{
			ID: "c:r-shared", Kind: "Role", Namespace: "argus-rbac-test", Name: "shared-role",
			Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "list"}}},
		},
	}
	bindings := []BindingResource{
		{
			ID: "c:b-broad", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "broad-binding",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "broad-role"},
			Subjects: []Subject{{Kind: "ServiceAccount", Namespace: "argus-rbac-test", Name: "pod-observer"}},
		},
		{
			ID: "c:b-overlap", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "overlap-binding",
			RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "overlap-role"},
			Subjects: []Subject{{Kind: "ServiceAccount", Namespace: "argus-rbac-test", Name: "pod-observer"}},
		},
		{
			ID: "c:b-shared", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "shared-binding",
			RoleRef: RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "shared-role"},
			Subjects: []Subject{
				{Kind: "ServiceAccount", Namespace: "argus-rbac-test", Name: "pod-observer"},
				{Kind: "ServiceAccount", Namespace: "argus-rbac-test", Name: "shared-observer"},
			},
		},
	}
	snap := NewRBACSnapshot("security-lab", roles, bindings)

	// Case 1: Narrowing broad-role removes delete pods/services, but get services REMAINS via overlap-role!
	narrowed := RoleResource{
		ID: "proposed:broad-role", Kind: "Role", Namespace: "argus-rbac-test", Name: "broad-role",
		Rules: []PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}},
	}
	diff := CompareEffectivePermissions(
		snap, "argus-rbac-test", "pod-observer",
		[]RBACChangeAction{{Operation: "update", Kind: "Role", Namespace: "argus-rbac-test", Name: "broad-role", Role: &narrowed}},
		[]PermissionQuery{{APIGroup: "", Resource: "pods", Verb: "get", TargetNamespace: "argus-rbac-test"}},
		nil, nil,
	)
	if diff.SharedRoleBlocked {
		t.Fatalf("broad-role is NOT shared; should not be blocked")
	}
	if len(diff.RemovedPermissions) < 2 {
		t.Fatalf("expected delete pods and delete services removed, got %d", len(diff.RemovedPermissions))
	}
	if len(diff.RemainingExcessivePermissions) == 0 {
		t.Fatalf("expected get services flagged as remaining_excessive due to overlap-role")
	}

	// Case 2: Updating shared-role MUST be blocked because shared-observer is affected!
	diffShared := CompareEffectivePermissions(
		snap, "argus-rbac-test", "pod-observer",
		[]RBACChangeAction{{Operation: "update", Kind: "Role", Namespace: "argus-rbac-test", Name: "shared-role", Role: &narrowed}},
		nil, nil, nil,
	)
	if !diffShared.SharedRoleBlocked || len(diffShared.AffectedSubjects) == 0 {
		t.Fatalf("expected in-place update of shared-role to be blocked with affected subjects")
	}

	// Case 3: Immutable roleRef change generates delete + create plan and temporary gap warning
	newBinding := BindingResource{
		ID: "proposed:broad-binding", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "broad-binding",
		RoleRef:  RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "overlap-role"},
		Subjects: []Subject{{Kind: "ServiceAccount", Namespace: "argus-rbac-test", Name: "pod-observer"}},
	}
	diffImm := CompareEffectivePermissions(
		snap, "argus-rbac-test", "pod-observer",
		[]RBACChangeAction{{Operation: "update", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "broad-binding", Binding: &newBinding}},
		nil, nil, nil,
	)
	if len(diffImm.TemporaryGapWarnings) == 0 || len(diffImm.OrderedChangePlan) < 2 {
		t.Fatalf("expected immutable roleRef change to emit delete+create plan and gap warning")
	}
}

func TestValidateRBACBundleRejectsUnsafeAndAcceptsValid(t *testing.T) {
	snap := NewRBACSnapshot("security-lab", nil, nil)
	disc := map[string]DiscoveryResourceInfo{
		"/configmaps": {Group: "", Name: "configmaps", Namespaced: true},
		"/nodes":      {Group: "", Name: "nodes", Namespaced: false},
	}

	// 1. Valid minimal namespaced Role + RoleBinding
	validYAML := `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: inventory-reader-min
  namespace: argus-rbac-test
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: inventory-reader-min-binding
  namespace: argus-rbac-test
subjects:
- kind: ServiceAccount
  name: inventory-reader
  namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: inventory-reader-min
`
	saExists := true
	rep := ValidateRBACBundle(context.Background(), RBACValidationInput{
		ClusterID:            "security-lab",
		TargetNamespace:      "argus-rbac-test",
		TargetSAName:         "inventory-reader",
		AllowedNamespaces:    []string{"argus-rbac-test"},
		ProposedYAML:         validYAML,
		Snapshot:             snap,
		ObservedAllowed:      []PermissionQuery{{APIGroup: "", Resource: "configmaps", Verb: "get", TargetNamespace: "argus-rbac-test"}},
		ObservedDenied:       []PermissionQuery{{APIGroup: "", Resource: "configmaps", Verb: "delete", TargetNamespace: "argus-rbac-test"}},
		DiscoveredResources:  disc,
		ServiceAccountExists: &saExists,
	})
	if !rep.Valid {
		t.Fatalf("expected valid RBAC bundle, got errors: %v", rep.BlockingErrors)
	}

	// 2. Rejects ClusterRole, wildcards, escalation, cluster-scoped resource in Role, denied expansion, protected namespace
	unsafeYAML := `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: bad-role
  namespace: kube-system
rules:
- apiGroups: ["*"]
  resources: ["nodes", "configmaps"]
  verbs: ["*", "bind", "delete"]
`
	repBad := ValidateRBACBundle(context.Background(), RBACValidationInput{
		ClusterID:           "security-lab",
		TargetNamespace:     "argus-rbac-test",
		TargetSAName:        "inventory-reader",
		AllowedNamespaces:   []string{"argus-rbac-test"},
		ProposedYAML:        unsafeYAML,
		Snapshot:            snap,
		ObservedDenied:      []PermissionQuery{{APIGroup: "", Resource: "configmaps", Verb: "delete", TargetNamespace: "argus-rbac-test"}},
		DiscoveredResources: disc,
	})
	if repBad.Valid || len(repBad.BlockingErrors) < 5 {
		t.Fatalf("expected multiple blocking errors for unsafe Role, got valid=%v errors=%v", repBad.Valid, repBad.BlockingErrors)
	}
}
