package main

import (
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	repoRoot := envOr("GITOPS_REPO_ROOT", "/var/lib/argus-gitops")
	repoName := envOr("GITOPS_REPO_NAME", "argus-policies.git")
	listenAddr := envOr("GITOPS_LISTEN_ADDR", ":8085")
	pushToken := strings.TrimSpace(os.Getenv("GITOPS_PUSH_TOKEN"))
	gitHTTPBackend := envOr("GIT_HTTP_BACKEND", "/usr/libexec/git-core/git-http-backend")

	barePath := filepath.Join(repoRoot, repoName)
	if err := ensureBareRepoInitialized(barePath, logger); err != nil {
		logger.Error("failed to initialize bare gitops repo", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	cgiHandler := &cgi.Handler{
		Path: gitHTTPBackend,
		Dir:  repoRoot,
		Env: []string{
			"GIT_PROJECT_ROOT=" + repoRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Enforce shared token on git-receive-pack (push) while allowing read-only fetch
		// from NetworkPolicy-authorized Argo CD repo-server pods.
		isPush := strings.Contains(r.URL.Path, "git-receive-pack") ||
			strings.Contains(r.URL.RawQuery, "service=git-receive-pack")
		if isPush && pushToken != "" {
			_, pass, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(pushToken)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="Argus GitOps Push"`)
				http.Error(w, "unauthorized push", http.StatusUnauthorized)
				return
			}
		}
		cgiHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	logger.Info("argus gitops server listening", "addr", listenAddr, "repo", barePath, "push_auth", pushToken != "")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func ensureBareRepoInitialized(barePath string, logger *slog.Logger) error {
	if _, err := os.Stat(filepath.Join(barePath, "HEAD")); err == nil {
		// Ensure http.receivepack is enabled on existing repo
		_ = runGit(barePath, "config", "http.receivepack", "true")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(barePath), 0o755); err != nil {
		return err
	}
	if err := runGit("", "init", "--bare", "--initial-branch=main", barePath); err != nil {
		return fmt.Errorf("git init --bare: %w", err)
	}
	if err := runGit(barePath, "config", "http.receivepack", "true"); err != nil {
		return err
	}

	// Create initial commit with the canonical policy-configs layout so Argo CD has a valid HEAD
	tmpWork, err := os.MkdirTemp("", "argus-git-init-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpWork)

	if err := runGit("", "clone", barePath, tmpWork); err != nil {
		return err
	}
	_ = runGit(tmpWork, "config", "user.name", "Argus GitOps Bootstrap")
	_ = runGit(tmpWork, "config", "user.email", "argus-gitops@kube-hardening.local")

	polDir := filepath.Join(tmpWork, "clusters", "security-lab", "namespaces", "argus-policy-test", "network-policies")
	if err := os.MkdirAll(polDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(polDir, ".gitkeep"), []byte("# Argus approved policies directory\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmpWork, "README.md"), []byte("# Argus Cluster-Internal Policy GitOps Repository\n"), 0o644); err != nil {
		return err
	}
	if err := runGit(tmpWork, "add", "."); err != nil {
		return err
	}
	if err := runGit(tmpWork, "commit", "-m", "chore(gitops): initialize argus policy repository"); err != nil {
		return err
	}
	if err := runGit(tmpWork, "branch", "-M", "main"); err != nil {
		return err
	}
	if err := runGit(tmpWork, "push", "-u", "origin", "main"); err != nil {
		return err
	}
	logger.Info("initialized bare gitops repository with main branch", "path", barePath)
	return nil
}

func runGit(dir string, args ...string) error {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
