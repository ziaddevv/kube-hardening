package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kube-hardening/collector/internal/gitops"
	"github.com/kube-hardening/collector/internal/rbacgov"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	listenAddr := envOr("GOV_LISTEN_ADDR", ":8083")
	clusterID := envOr("CLUSTER_ID", "security-lab")
	dsn := strings.TrimSpace(os.Getenv("GOV_DATABASE_URL"))
	if dsn == "" {
		logger.Error("GOV_DATABASE_URL is required")
		os.Exit(1)
	}
	allowedNS := splitCSV(envOr("ALLOWED_RBAC_NAMESPACES", "argus-rbac-test"))
	repoURL := envOr("GITOPS_REPO_URL", "http://argus-gitops.kube-hardening.svc.cluster.local:8085/argus-policies.git")
	pushToken := os.Getenv("GITOPS_PUSH_TOKEN")
	argoNS := envOr("ARGOCD_NAMESPACE", "argocd")
	argoRBACApp := envOr("ARGOCD_RBAC_APP", "argus-rbac-test-rbac")
	opToken := os.Getenv("ARGUS_OPERATOR_TOKEN")

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		logger.Error("connect governance postgres", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	store := rbacgov.NewGovStore(pool)
	if err := store.RunMigrations(ctx); err != nil {
		logger.Error("run argus_gov migrations", "error", err)
		os.Exit(1)
	}
	if n, err := store.MarkInterruptedRuns(ctx); err == nil && n > 0 {
		logger.Warn("marked interrupted governance runs after restart", "count", n)
	}

	k8sCfg, err := loadKubeConfig()
	if err != nil {
		logger.Error("load kubernetes config", "error", err)
		os.Exit(1)
	}
	kubeClient, err := kubernetes.NewForConfig(k8sCfg)
	if err != nil {
		logger.Error("create kubernetes clientset", "error", err)
		os.Exit(1)
	}
	dynClient, err := dynamic.NewForConfig(k8sCfg)
	if err != nil {
		logger.Error("create dynamic client", "error", err)
		os.Exit(1)
	}

	svc := &rbacgov.Service{
		ClusterID:         clusterID,
		AllowedNamespaces: allowedNS,
		Store:             store,
		KubeClient:        kubeClient,
		SAR:               &rbacgov.SubjectAccessReviewer{Client: kubeClient},
		AppVerifier:       &rbacgov.AppVerifier{KubeClient: kubeClient, Pool: pool},
		Repo:              gitops.NewRepoClient(repoURL, "main", pushToken),
		ArgoSync:          gitops.NewArgoCDSynchronizer(dynClient, argoNS, argoRBACApp),
		AppVerifyWait:     16 * time.Second,
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           rbacgov.NewServer(svc, opToken),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("starting Argus RBAC Governance API", "addr", listenAddr, "cluster_id", clusterID, "allowed_namespaces", allowedNS, "argocd_app", argoRBACApp)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("governance http server failed", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shCtx)
}

func loadKubeConfig() (*rest.Config, error) {
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	overrides := &clientcmd.ConfigOverrides{CurrentContext: envOr("KUBE_CONTEXT", "kind-security-lab")}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides).ClientConfig()
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
