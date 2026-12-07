package validation

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// ServerSideDryRunner abstracts Stage D Kubernetes API server-side dry-run validation.
// Never persists resources and never executes outside explicitly allowlisted namespaces.
type ServerSideDryRunner interface {
	DryRun(ctx context.Context, parsed *ParsedPolicy, rawYAML string) error
}

// K8sDryRunner performs real Kubernetes API server-side dry-run via client-go.
type K8sDryRunner struct {
	Clientset     kubernetes.Interface
	DynamicClient dynamic.Interface
}

var ciliumNetPolGVR = schema.GroupVersionResource{
	Group:    "cilium.io",
	Version:  "v2",
	Resource: "ciliumnetworkpolicies",
}

func (k *K8sDryRunner) DryRun(ctx context.Context, parsed *ParsedPolicy, rawYAML string) error {
	if k == nil || parsed == nil {
		return fmt.Errorf("kubernetes dry-run client not configured")
	}
	if parsed.Kind == "NetworkPolicy" && parsed.NetworkPol != nil {
		if k.Clientset == nil {
			return fmt.Errorf("kubernetes typed client not configured")
		}
		npCopy := parsed.NetworkPol.DeepCopy()
		npCopy.ResourceVersion = ""
		_, err := k.Clientset.NetworkingV1().NetworkPolicies(npCopy.Namespace).Create(
			ctx,
			npCopy,
			metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}},
		)
		if apierrors.IsAlreadyExists(err) {
			// If policy already exists, fetch its RV and dry-run Update!
			existing, getErr := k.Clientset.NetworkingV1().NetworkPolicies(npCopy.Namespace).Get(ctx, npCopy.Name, metav1.GetOptions{})
			if getErr != nil {
				return fmt.Errorf("server-side dry-run get existing: %w", getErr)
			}
			npCopy.ResourceVersion = existing.ResourceVersion
			_, err = k.Clientset.NetworkingV1().NetworkPolicies(npCopy.Namespace).Update(
				ctx,
				npCopy,
				metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}},
			)
		}
		if err != nil {
			return fmt.Errorf("kubernetes server-side dry-run rejected NetworkPolicy: %w", err)
		}
		return nil
	}

	if parsed.Kind == "CiliumNetworkPolicy" {
		if k.DynamicClient == nil {
			return fmt.Errorf("kubernetes dynamic client not configured for CiliumNetworkPolicy dry-run")
		}
		var objMap map[string]any
		if err := yaml.Unmarshal([]byte(rawYAML), &objMap); err != nil {
			return err
		}
		u := &unstructured.Unstructured{Object: objMap}
		u.SetResourceVersion("")
		_, err := k.DynamicClient.Resource(ciliumNetPolGVR).Namespace(parsed.Namespace).Create(
			ctx,
			u,
			metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}},
		)
		if apierrors.IsAlreadyExists(err) {
			existing, getErr := k.DynamicClient.Resource(ciliumNetPolGVR).Namespace(parsed.Namespace).Get(ctx, parsed.Name, metav1.GetOptions{})
			if getErr != nil {
				return fmt.Errorf("server-side dry-run get existing CiliumNetworkPolicy: %w", getErr)
			}
			u.SetResourceVersion(existing.GetResourceVersion())
			_, err = k.DynamicClient.Resource(ciliumNetPolGVR).Namespace(parsed.Namespace).Update(
				ctx,
				u,
				metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}},
			)
		}
		if err != nil {
			return fmt.Errorf("kubernetes server-side dry-run rejected CiliumNetworkPolicy: %w", err)
		}
		return nil
	}

	return fmt.Errorf("unsupported kind %q for server-side dry-run", parsed.Kind)
}

// RunServerSideValidation executes Stage D strictly within allowlisted namespaces.
func RunServerSideValidation(
	ctx context.Context,
	req ValidationRequest,
	parsed *ParsedPolicy,
	runner ServerSideDryRunner,
) StageResult {
	res := StageResult{Passed: true, Checks: []CheckItem{}}
	if parsed == nil {
		res.Passed = false
		res.Summary = "Skipped due to schema failure"
		return res
	}
	if runner == nil {
		res.Skipped = true
		res.Summary = "Server-side dry-run client not configured (offline validation mode)"
		res.Warnings = append(res.Warnings, "Kubernetes API server-side dry-run was skipped because no cluster dry-run client was configured.")
		res.Checks = append(res.Checks, CheckItem{
			Stage: "server_side", Check: "dry_run_skipped", Passed: true, Severity: "warning",
			Message: res.Summary,
		})
		return res
	}
	if len(req.AllowlistedNamespaces) > 0 && !req.AllowlistedNamespaces[parsed.Namespace] {
		res.Skipped = true
		res.Summary = fmt.Sprintf("Skipped server-side dry-run: namespace %q is outside governance write/dry-run allowlist", parsed.Namespace)
		res.Warnings = append(res.Warnings, res.Summary)
		res.Checks = append(res.Checks, CheckItem{
			Stage: "server_side", Check: "namespace_allowlist_scope", Passed: true, Severity: "info",
			Message: res.Summary,
		})
		return res
	}

	if err := runner.DryRun(ctx, parsed, req.ProposedYAML); err != nil {
		res.Passed = false
		res.Errors = append(res.Errors, err.Error())
		res.Summary = "Kubernetes API server-side dry-run rejected manifest"
		res.Checks = append(res.Checks, CheckItem{
			Stage: "server_side", Check: "api_server_dry_run", Passed: false, Severity: "error",
			Message: err.Error(),
		})
		return res
	}

	res.Summary = fmt.Sprintf("Kubernetes API accepted %s/%s via --dry-run=server (not persisted)", parsed.Kind, parsed.Name)
	res.Checks = append(res.Checks, CheckItem{
		Stage: "server_side", Check: "api_server_dry_run", Passed: true, Severity: "info",
		Message: res.Summary,
	})
	return res
}
