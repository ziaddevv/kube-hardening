package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultsAreWorkloadAgnosticAndContextSafe(t *testing.T) {
	cfg := Defaults()
	if cfg.KubeContext != DefaultKubeContext {
		t.Fatalf("expected default kube context %q, got %q", DefaultKubeContext, cfg.KubeContext)
	}
	if len(cfg.FilterNamespaces) != 0 {
		t.Fatalf("expected no hardcoded namespace filters, got %v", cfg.FilterNamespaces)
	}
	if cfg.IncludeConfigMapMetadata {
		t.Fatalf("expected IncludeConfigMapMetadata to be false by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected defaults to validate, got: %v", err)
	}
}

func TestLoadPrecedenceFileEnvFlags(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "collector.json")
	raw := `{
		"cluster_id": "from-file",
		"hubble_address": "file-host:4245",
		"output_dir": "/tmp/from-file",
		"filter_namespaces": ["ns-a", "ns-b"]
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	t.Setenv("HUBBLE_ADDRESS", "env-host:4245")
	t.Setenv("LOG_LEVEL", "debug")

	cfg, err := Load([]string{
		"--config", cfgPath,
		"--output-dir", "/tmp/from-flag",
		"--duration", "15s",
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ClusterID != "from-file" {
		t.Errorf("ClusterID = %q, want from-file", cfg.ClusterID)
	}
	if cfg.HubbleAddress != "env-host:4245" {
		t.Errorf("HubbleAddress = %q, want env-host:4245 (env overrides file)", cfg.HubbleAddress)
	}
	if cfg.OutputDir != "/tmp/from-flag" {
		t.Errorf("OutputDir = %q, want /tmp/from-flag (flag overrides file)", cfg.OutputDir)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.LogLevel)
	}
	if cfg.MaxDuration != 15*time.Second {
		t.Errorf("MaxDuration = %v, want 15s", cfg.MaxDuration)
	}
	if len(cfg.FilterNamespaces) != 2 || cfg.FilterNamespaces[0] != "ns-a" {
		t.Errorf("FilterNamespaces = %v, want [ns-a ns-b]", cfg.FilterNamespaces)
	}
}

func TestLocalModeRequiresExplicitKubeContext(t *testing.T) {
	_, err := Load([]string{"--mode", "local", "--kube-context", ""})
	if err == nil {
		t.Fatalf("expected error when kube-context is empty in local mode")
	}
}

func TestInClusterModeDefaults(t *testing.T) {
	t.Setenv("HUBBLE_ADDRESS", "")
	t.Setenv("KUBE_CONTEXT", "")

	cfg, err := Load([]string{"--mode", "in-cluster"})
	if err != nil {
		t.Fatalf("Load in-cluster failed: %v", err)
	}
	if cfg.HubbleAddress != DefaultInClusterHubbleAddress {
		t.Errorf("HubbleAddress = %q, want %q", cfg.HubbleAddress, DefaultInClusterHubbleAddress)
	}
}
