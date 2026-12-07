package kubernetes

import (
	"errors"
	"fmt"
	"log/slog"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
)

// ResourceSpec describes a Kubernetes or Cilium API resource to collect.
type ResourceSpec struct {
	GVR        schema.GroupVersionResource
	Kind       string
	Namespaced bool
	Optional   bool
}

// Key returns a stable canonical string for logging and snapshot grouping.
func (r ResourceSpec) Key() string {
	if r.GVR.Group == "" {
		return fmt.Sprintf("%s/%s", r.GVR.Version, r.GVR.Resource)
	}
	return fmt.Sprintf("%s/%s/%s", r.GVR.Group, r.GVR.Version, r.GVR.Resource)
}

// TargetResources returns the ordered list of core Kubernetes resources and
// optional Cilium CRDs supported by the Phase 2 configuration retriever.
// Secrets are intentionally excluded by design.
func TargetResources(includeConfigMapMetadata bool) []ResourceSpec {
	specs := []ResourceSpec{
		{GVR: schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}, Kind: "Namespace", Namespaced: false},
		{GVR: schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}, Kind: "Node", Namespaced: false},
		{GVR: schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}, Kind: "Pod", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}, Kind: "Service", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "", Version: "v1", Resource: "serviceaccounts"}, Kind: "ServiceAccount", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, Kind: "Deployment", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}, Kind: "ReplicaSet", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, Kind: "StatefulSet", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, Kind: "DaemonSet", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, Kind: "Job", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, Kind: "CronJob", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"}, Kind: "EndpointSlice", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}, Kind: "NetworkPolicy", Namespaced: true},
		// RBAC resources (Phase 7B — read-only inventory, zero Secret or token access)
		{GVR: schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}, Kind: "Role", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, Kind: "RoleBinding", Namespaced: true},
		{GVR: schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}, Kind: "ClusterRole", Namespaced: false},
		{GVR: schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}, Kind: "ClusterRoleBinding", Namespaced: false},
	}

	if includeConfigMapMetadata {
		specs = append(specs, ResourceSpec{
			GVR:        schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"},
			Kind:       "ConfigMap",
			Namespaced: true,
			Optional:   true,
		})
	}

	// Optional Cilium CRDs — discovered dynamically before registering informers.
	specs = append(specs,
		ResourceSpec{
			GVR:        schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"},
			Kind:       "CiliumNetworkPolicy",
			Namespaced: true,
			Optional:   true,
		},
		ResourceSpec{
			GVR:        schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"},
			Kind:       "CiliumClusterwideNetworkPolicy",
			Namespaced: false,
			Optional:   true,
		},
		ResourceSpec{
			GVR:        schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"},
			Kind:       "CiliumEndpoint",
			Namespaced: true,
			Optional:   true,
		},
	)

	return specs
}

// DiscoverResources probes the Kubernetes API server for each target resource
// and cleanly skips unavailable optional CRDs without failing startup.
func DiscoverResources(
	disco discovery.DiscoveryInterface,
	includeConfigMapMetadata bool,
	logger *slog.Logger,
) (discovered []ResourceSpec, skippedOptional []string, err error) {
	if logger == nil {
		logger = slog.Default()
	}

	targets := TargetResources(includeConfigMapMetadata)

	// Cache ServerResourcesForGroupVersion responses per GV to minimize API calls.
	gvResources := make(map[string]map[string]bool)
	gvMissing := make(map[string]bool)

	for _, spec := range targets {
		gv := spec.GVR.GroupVersion().String()
		if _, checked := gvResources[gv]; !checked && !gvMissing[gv] {
			resList, discoErr := disco.ServerResourcesForGroupVersion(gv)
			if discoErr != nil {
				if apierrors.IsNotFound(discoErr) || discovery.IsGroupDiscoveryFailedError(discoErr) || isNotFoundDiscoveryErr(discoErr) {
					if resList == nil || len(resList.APIResources) == 0 {
						gvMissing[gv] = true
					}
				} else if spec.Optional {
					logger.Warn("optional API group discovery failed; skipping",
						"group_version", gv,
						"error", discoErr,
					)
					gvMissing[gv] = true
				} else {
					return nil, nil, fmt.Errorf("discover required API group %s: %w", gv, discoErr)
				}
			}
			if resList != nil {
				available := make(map[string]bool, len(resList.APIResources))
				for _, r := range resList.APIResources {
					available[r.Name] = true
				}
				gvResources[gv] = available
			}
		}

		if gvMissing[gv] || !gvResources[gv][spec.GVR.Resource] {
			if spec.Optional {
				skippedOptional = append(skippedOptional, spec.Key())
				logger.Info("optional Kubernetes resource not installed; skipping",
					"resource", spec.Key(),
				)
				continue
			}
			return nil, nil, fmt.Errorf("required Kubernetes resource %s is not available on cluster", spec.Key())
		}

		discovered = append(discovered, spec)
	}

	return discovered, skippedOptional, nil
}

func isNotFoundDiscoveryErr(err error) bool {
	if err == nil {
		return false
	}
	var statusErr *apierrors.StatusError
	if errors.As(err, &statusErr) && statusErr.ErrStatus.Code == 404 {
		return true
	}
	return false
}
