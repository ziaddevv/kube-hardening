package kubernetes

import (
	"errors"
	"fmt"
	"strings"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kube-hardening/collector/internal/config"
)

// BuildRESTConfig builds a Kubernetes client-go REST config for either local
// kubeconfig execution (requiring an explicit context) or in-cluster execution.
func BuildRESTConfig(mode, kubeconfigPath, kubeContext string) (*rest.Config, error) {
	switch mode {
	case config.ModeInCluster:
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("load in-cluster kubernetes config: %w", err)
		}
		return cfg, nil

	case config.ModeLocal:
		if strings.TrimSpace(kubeContext) == "" {
			return nil, errors.New("kube_context is required in local mode")
		}
		loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
		if strings.TrimSpace(kubeconfigPath) != "" {
			loadingRules.ExplicitPath = kubeconfigPath
		}
		rawCfg, err := loadingRules.Load()
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig %q: %w", kubeconfigPath, err)
		}
		if _, ok := rawCfg.Contexts[kubeContext]; !ok {
			return nil, fmt.Errorf("kubeconfig context %q not found (refusing to fall back to another cluster)", kubeContext)
		}
		clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			loadingRules,
			&clientcmd.ConfigOverrides{CurrentContext: kubeContext},
		)
		restCfg, err := clientCfg.ClientConfig()
		if err != nil {
			return nil, fmt.Errorf("build rest config for context %q: %w", kubeContext, err)
		}
		return restCfg, nil

	default:
		return nil, fmt.Errorf("unsupported execution mode %q", mode)
	}
}

// NewClients creates Kubernetes dynamic and discovery clients from a REST config.
func NewClients(restCfg *rest.Config) (dynamic.Interface, discovery.DiscoveryInterface, error) {
	dynClient, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create dynamic kubernetes client: %w", err)
	}
	discoClient, err := discovery.NewDiscoveryClientForConfig(restCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create kubernetes discovery client: %w", err)
	}
	return dynClient, discoClient, nil
}
