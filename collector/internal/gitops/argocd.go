package gitops

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

var argoAppGVR = schema.GroupVersionResource{
	Group:    "argoproj.io",
	Version:  "v1alpha1",
	Resource: "applications",
}

// ArgoSyncResult captures real Argo CD Application synchronization status & health.
type ArgoSyncResult struct {
	ApplicationName  string `json:"application_name"`
	Revision         string `json:"revision"`
	SyncStatus       string `json:"sync_status"`
	HealthStatus     string `json:"health_status"`
	OperationPhase   string `json:"operation_phase"`
	OperationMessage string `json:"operation_message"`
}

// ArgoCDSynchronizer triggers revision-pinned manual syncs on a single explicitly restricted
// Argo CD Application using a narrowly scoped Kubernetes Role (no Argo CD admin credentials required).
type ArgoCDSynchronizer struct {
	DynamicClient   dynamic.Interface
	ArgoNamespace   string
	ApplicationName string
	PollInterval    time.Duration
	SyncTimeout     time.Duration
}

func NewArgoCDSynchronizer(dyn dynamic.Interface, argoNS, appName string) *ArgoCDSynchronizer {
	if argoNS == "" {
		argoNS = "argocd"
	}
	if appName == "" {
		appName = "argus-policy-test-netpols"
	}
	return &ArgoCDSynchronizer{
		DynamicClient:   dyn,
		ArgoNamespace:   argoNS,
		ApplicationName: appName,
		PollInterval:    2 * time.Second,
		SyncTimeout:     90 * time.Second,
	}
}

// SyncRevision pins the Argo CD Application to exact commitSHA, triggers a manual sync operation
// (with prune enabled only when allowPrune=true, e.g. rollback deleting a created policy), and waits for completion.
func (a *ArgoCDSynchronizer) SyncRevision(ctx context.Context, commitSHA string, allowPrune bool) (*ArgoSyncResult, error) {
	if a == nil || a.DynamicClient == nil {
		return nil, fmt.Errorf("Argo CD dynamic client is not configured")
	}

	patchPayload := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				"argocd.argoproj.io/refresh": "hard",
			},
		},
		"spec": map[string]any{
			"source": map[string]any{
				"targetRevision": commitSHA,
			},
		},
		"operation": map[string]any{
			"initiatedBy": map[string]any{
				"username": "argus-governance",
			},
			"sync": map[string]any{
				"revision": commitSHA,
				"prune":    allowPrune,
			},
		},
	}

	patchBytes, err := json.Marshal(patchPayload)
	if err != nil {
		return nil, err
	}

	_, err = a.DynamicClient.Resource(argoAppGVR).Namespace(a.ArgoNamespace).Patch(
		ctx,
		a.ApplicationName,
		types.MergePatchType,
		patchBytes,
		metav1.PatchOptions{},
	)
	if err != nil {
		return nil, fmt.Errorf("trigger Argo CD sync on %s/%s: %w", a.ArgoNamespace, a.ApplicationName, err)
	}

	deadline := time.Now().Add(a.SyncTimeout)
	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for Argo CD Application %s to sync revision %s", a.ApplicationName, commitSHA)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(a.PollInterval):
		}

		app, err := a.DynamicClient.Resource(argoAppGVR).Namespace(a.ArgoNamespace).Get(ctx, a.ApplicationName, metav1.GetOptions{})
		if err != nil {
			continue
		}

		res := extractArgoStatus(app, a.ApplicationName)
		// Check if operation completed for our exact revision
		opRev, _, _ := unstructured.NestedString(app.Object, "status", "operationState", "operation", "sync", "revision")
		syncRev := res.Revision
		matchesRev := opRev == commitSHA || syncRev == commitSHA

		if matchesRev {
			switch res.OperationPhase {
			case "Succeeded":
				if res.SyncStatus == "Synced" {
					return res, nil
				}
			case "Failed", "Error":
				return res, fmt.Errorf("Argo CD sync %s: %s", res.OperationPhase, res.OperationMessage)
			}
		}
	}
}

func extractArgoStatus(app *unstructured.Unstructured, appName string) *ArgoSyncResult {
	syncStatus, _, _ := unstructured.NestedString(app.Object, "status", "sync", "status")
	syncRev, _, _ := unstructured.NestedString(app.Object, "status", "sync", "revision")
	healthStatus, _, _ := unstructured.NestedString(app.Object, "status", "health", "status")
	opPhase, _, _ := unstructured.NestedString(app.Object, "status", "operationState", "phase")
	opMsg, _, _ := unstructured.NestedString(app.Object, "status", "operationState", "message")
	return &ArgoSyncResult{
		ApplicationName:  appName,
		Revision:         syncRev,
		SyncStatus:       syncStatus,
		HealthStatus:     healthStatus,
		OperationPhase:   opPhase,
		OperationMessage: opMsg,
	}
}
