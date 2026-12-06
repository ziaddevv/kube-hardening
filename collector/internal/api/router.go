package api

import (
	"log/slog"
	"net/http"

	"github.com/kube-hardening/collector/internal/api/handlers"
	"github.com/kube-hardening/collector/internal/api/middleware"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// RouterOptions configures the HTTP router and middleware stack.
type RouterOptions struct {
	DefaultClusterID   string
	AllowedCORSOrigins []string
	StorageBudgetMB    int64
	StorageWarnPct     int
	StorageCriticalPct int
	Logger             *slog.Logger
}

// NewRouter constructs the read-only Phase 4 REST API router using Go's stdlib net/http ServeMux.
func NewRouter(store *postgres.Store, opts RouterOptions) http.Handler {
	srv := handlers.NewServer(store, handlers.ServerOptions{
		DefaultClusterID:   opts.DefaultClusterID,
		StorageBudgetMB:    opts.StorageBudgetMB,
		StorageWarnPct:     opts.StorageWarnPct,
		StorageCriticalPct: opts.StorageCriticalPct,
		Logger:             opts.Logger,
	})

	mux := http.NewServeMux()

	// Health & operational status
	mux.HandleFunc("GET /healthz", srv.HandleHealthz)
	mux.HandleFunc("GET /readyz", srv.HandleReadyz)
	mux.HandleFunc("GET /api/v1/status", srv.HandleStatus)

	// Cluster discovery & overview
	mux.HandleFunc("GET /api/v1/clusters", srv.HandleListClusters)
	mux.HandleFunc("GET /api/v1/clusters/{clusterId}/overview", srv.HandleClusterOverview)
	mux.HandleFunc("GET /api/v1/clusters/{clusterId}/namespaces", srv.HandleClusterNamespaces)

	// Communication graph
	mux.HandleFunc("GET /api/v1/graph", srv.HandleGraph)

	// Workload discovery, communication, configuration, policies, ANL, and Security Context
	mux.HandleFunc("GET /api/v1/workloads", srv.HandleListWorkloads)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}", srv.HandleGetWorkload)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/connections", srv.HandleWorkloadConnections)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/flows", srv.HandleWorkloadFlows)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/configuration", srv.HandleWorkloadConfiguration)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/pods", srv.HandleWorkloadPods)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/services", srv.HandleWorkloadServices)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/policies", srv.HandleWorkloadPolicies)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/anl", srv.HandleWorkloadANL)
	mux.HandleFunc("GET /api/v1/workloads/{workloadId}/security-context", srv.HandleWorkloadSecurityContext)

	// Edge details & flows
	mux.HandleFunc("GET /api/v1/edges/{edgeId}", srv.HandleGetEdge)
	mux.HandleFunc("GET /api/v1/edges/{edgeId}/flows", srv.HandleEdgeFlows)

	// Cluster-wide network flow explorer
	mux.HandleFunc("GET /api/v1/flows", srv.HandleListFlows)
	mux.HandleFunc("GET /api/v1/flows/{flowId}", srv.HandleGetFlow)

	// Kubernetes resources & history
	mux.HandleFunc("GET /api/v1/resources", srv.HandleListResources)
	mux.HandleFunc("GET /api/v1/resources/{resourceId}", srv.HandleGetResource)
	mux.HandleFunc("GET /api/v1/resources/{resourceId}/history", srv.HandleResourceHistory)

	// Network policies (candidate associations only)
	mux.HandleFunc("GET /api/v1/policies", srv.HandleListPolicies)
	mux.HandleFunc("GET /api/v1/policies/{policyId}", srv.HandleGetPolicy)

	var h http.Handler = mux
	h = middleware.ReadOnly(h)
	h = middleware.CORS(opts.AllowedCORSOrigins)(h)
	h = middleware.SecurityHeaders(h)
	h = middleware.RequestLogger(opts.Logger)(h)
	return h
}
