package validation

import (
	"context"
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/policyanalysis"
)

type fakeDryRunner struct {
	err   error
	calls int
}

func (f *fakeDryRunner) DryRun(_ context.Context, _ *ParsedPolicy, _ string) error {
	f.calls++
	return f.err
}

func testSnapshot() policyanalysis.ClusterSnapshot {
	return policyanalysis.ClusterSnapshot{
		ClusterID:  "security-lab",
		CapturedAt: time.Now().UTC(),
		Namespaces: []policyanalysis.NamespaceSpec{
			{Name: "argus-policy-test", Labels: map[string]string{"kubernetes.io/metadata.name": "argus-policy-test"}},
			{Name: "kube-system", Labels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
		},
		Workloads: []policyanalysis.WorkloadSpec{
			{
				ID: "wl:10", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "web",
				ResourceVersion: "500", Labels: map[string]string{"app": "web", "tier": "frontend"}, Active: true,
				Ports: []policyanalysis.ContainerPortSpec{{Name: "http", ContainerPort: 8080, Protocol: "TCP"}},
			},
			{
				ID: "wl:11", ClusterID: "security-lab", Namespace: "argus-policy-test", Kind: "Deployment", Name: "api",
				ResourceVersion: "501", Labels: map[string]string{"app": "api", "tier": "backend"}, Active: true,
				Ports: []policyanalysis.ContainerPortSpec{{Name: "api", ContainerPort: 9000, Protocol: "TCP"}},
			},
			{
				ID: "wl:12", ClusterID: "security-lab", Namespace: "kube-system", Kind: "Deployment", Name: "coredns",
				ResourceVersion: "502", Labels: map[string]string{"k8s-app": "kube-dns"}, Active: true,
				Ports: []policyanalysis.ContainerPortSpec{{Name: "dns", ContainerPort: 53, Protocol: "UDP"}},
			},
		},
	}
}

func TestValidator_RejectsUnknownFieldsClusterwideEmptySelectorAndWildcardCIDR(t *testing.T) {
	v := NewValidator("", &fakeDryRunner{})
	snap := testSnapshot()

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown_typo_field",
			yaml: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bad-typo
  namespace: argus-policy-test
spec:
  podSelectors:
    matchLabels:
      app: api
`,
		},
		{
			name: "clusterwide_forbidden",
			yaml: `apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: bad-ccnp
spec:
  endpointSelector: {}
`,
		},
		{
			name: "empty_pod_selector",
			yaml: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bad-empty-sel
  namespace: argus-policy-test
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: web
`,
		},
		{
			name: "wildcard_cidr",
			yaml: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: bad-wildcard
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
    ports:
    - protocol: TCP
      port: 443
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := v.Validate(context.Background(), ValidationRequest{
				RecommendationID:      "rec_test",
				ClusterID:             "security-lab",
				TargetWorkloadID:      "wl:11",
				TargetNamespace:       "argus-policy-test",
				TargetWorkloadName:    "api",
				Operation:             policyanalysis.OpCreate,
				ProposedYAML:          tc.yaml,
				AllowlistedNamespaces: map[string]bool{"argus-policy-test": true},
				Snapshot:              snap,
			})
			if err != nil {
				t.Fatalf("Validate error: %v", err)
			}
			if res.CanApprove() {
				t.Fatalf("%s: expected CanApprove()=false, got status=%s errors=%v", tc.name, res.ValidationStatus, res.BlockingErrors)
			}
		})
	}
}

func TestValidator_DetectsStaleWorkloadAndValidatesCleanPolicy(t *testing.T) {
	dry := &fakeDryRunner{}
	v := NewValidator("", dry)
	snap := testSnapshot()

	goodYAML := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-allow-web
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: argus-policy-test
      podSelector:
        matchLabels:
          app: web
    ports:
    - protocol: TCP
      port: 9000
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
    ports:
    - protocol: UDP
      port: 53
`
	// 1. Fresh valid policy -> CanApprove() == true, dry-run invoked
	res, err := v.Validate(context.Background(), ValidationRequest{
		RecommendationID:      "rec_good",
		ClusterID:             "security-lab",
		TargetWorkloadID:      "wl:11",
		TargetNamespace:       "argus-policy-test",
		TargetWorkloadName:    "api",
		Operation:             policyanalysis.OpCreate,
		ProposedYAML:          goodYAML,
		ExpectedWorkloadRV:    "501",
		AllowlistedNamespaces: map[string]bool{"argus-policy-test": true},
		Snapshot:              snap,
	})
	if err != nil {
		t.Fatalf("Validate error: %v", err)
	}
	if !res.CanApprove() {
		t.Fatalf("expected CanApprove()=true, got status=%s errors=%v", res.ValidationStatus, res.BlockingErrors)
	}
	if dry.calls != 1 {
		t.Fatalf("expected 1 dry-run call, got %d", dry.calls)
	}

	// 2. Stale workload RV -> StatusStaleRecommendation & CanApprove() == false
	staleRes, err := v.Validate(context.Background(), ValidationRequest{
		RecommendationID:      "rec_stale",
		ClusterID:             "security-lab",
		TargetWorkloadID:      "wl:11",
		TargetNamespace:       "argus-policy-test",
		TargetWorkloadName:    "api",
		Operation:             policyanalysis.OpCreate,
		ProposedYAML:          goodYAML,
		ExpectedWorkloadRV:    "499", // old RV
		AllowlistedNamespaces: map[string]bool{"argus-policy-test": true},
		Snapshot:              snap,
	})
	if err != nil {
		t.Fatalf("Validate stale error: %v", err)
	}
	if staleRes.ValidationStatus != StatusStaleRecommendation || staleRes.CanApprove() {
		t.Fatalf("expected StatusStaleRecommendation and CanApprove=false, got status=%s", staleRes.ValidationStatus)
	}
}
