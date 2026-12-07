package policyanalysis

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// NPGuardRunner wraps the pinned NP-Guard `netpolicy` (netpol-analyzer v1.4.4) CLI binary
// via controlled exec.CommandContext on isolated temporary snapshot directories.
type NPGuardRunner struct {
	BinaryPath string
	Timeout    time.Duration
}

// NewNPGuardRunner resolves `netpolicy` from explicit path, PATH, or ~/.local/bin/netpolicy.
func NewNPGuardRunner(explicitPath string) *NPGuardRunner {
	bin := strings.TrimSpace(explicitPath)
	if bin == "" {
		if found, err := exec.LookPath("netpolicy"); err == nil {
			bin = found
		} else if home, err := os.UserHomeDir(); err == nil {
			candidate := filepath.Join(home, ".local", "bin", "netpolicy")
			if st, statErr := os.Stat(candidate); statErr == nil && !st.IsDir() {
				bin = candidate
			}
		}
	}
	return &NPGuardRunner{
		BinaryPath: bin,
		Timeout:    20 * time.Second,
	}
}

// Available returns true when the NP-Guard binary exists on disk.
func (r *NPGuardRunner) Available() bool {
	if r == nil || r.BinaryPath == "" {
		return false
	}
	st, err := os.Stat(r.BinaryPath)
	return err == nil && !st.IsDir()
}

type npGuardListRow struct {
	Src  string `json:"src"`
	Dst  string `json:"dst"`
	Conn string `json:"conn"`
}

// WriteSnapshotDir materializes Namespaces, representative workload Pods, and standard NetworkPolicies
// into dir so NP-Guard evaluates an identical consistent snapshot for before and after.
func WriteSnapshotDir(dir string, snap ClusterSnapshot, policies []PolicyObject) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	var docs []string

	// 1. Namespaces
	seenNS := map[string]bool{}
	nsLabelMap := BuildNamespaceLabelMap(snap.Namespaces)
	for _, ns := range snap.Namespaces {
		if ns.Name == "" || seenNS[ns.Name] {
			continue
		}
		seenNS[ns.Name] = true
		obj := corev1.Namespace{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
			ObjectMeta: metav1.ObjectMeta{
				Name:   ns.Name,
				Labels: nsLabelMap[ns.Name],
			},
		}
		b, err := yaml.Marshal(obj)
		if err != nil {
			return err
		}
		docs = append(docs, string(b))
	}

	// Ensure namespaces referenced by workloads also exist
	for _, wl := range snap.Workloads {
		if wl.Namespace != "" && !seenNS[wl.Namespace] {
			seenNS[wl.Namespace] = true
			obj := corev1.Namespace{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
				ObjectMeta: metav1.ObjectMeta{
					Name:   wl.Namespace,
					Labels: map[string]string{corev1.LabelMetadataName: wl.Namespace},
				},
			}
			b, err := yaml.Marshal(obj)
			if err != nil {
				return err
			}
			docs = append(docs, string(b))
		}
	}

	// 2. Workloads modeled as representative Pods (preserves exact pod labels & container ports/names)
	for _, wl := range snap.Workloads {
		if !wl.Active || wl.Namespace == "" || wl.Name == "" {
			continue
		}
		var cPorts []corev1.ContainerPort
		for _, p := range wl.Ports {
			proto := corev1.ProtocolTCP
			switch strings.ToUpper(p.Protocol) {
			case "UDP":
				proto = corev1.ProtocolUDP
			case "SCTP":
				proto = corev1.ProtocolSCTP
			}
			cPorts = append(cPorts, corev1.ContainerPort{
				Name:          p.Name,
				ContainerPort: p.ContainerPort,
				Protocol:      proto,
			})
		}
		pod := corev1.Pod{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      wl.Name,
				Namespace: wl.Namespace,
				Labels:    wl.Labels,
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name:  "workload",
						Image: "argus-model/placeholder",
						Ports: cPorts,
					},
				},
			},
		}
		b, err := yaml.Marshal(pod)
		if err != nil {
			return err
		}
		docs = append(docs, string(b))
	}

	if err := os.WriteFile(filepath.Join(dir, "01-workloads.yaml"), []byte(strings.Join(docs, "\n---\n")), 0o600); err != nil {
		return err
	}

	// 3. Standard Kubernetes NetworkPolicies
	var polDocs []string
	for _, p := range policies {
		if p.Kind != "NetworkPolicy" || strings.TrimSpace(p.RawYAML) == "" {
			continue
		}
		polDocs = append(polDocs, strings.TrimSpace(p.RawYAML))
	}
	if len(polDocs) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "02-policies.yaml"), []byte(strings.Join(polDocs, "\n---\n")), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ListConnectivity executes `netpolicy list --dirpath <dir> -o json`.
func (r *NPGuardRunner) ListConnectivity(ctx context.Context, dir string) ([]ConnectivityEntry, error) {
	runCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, r.BinaryPath, "list", "--dirpath", dir, "-o", "json", "-q")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("netpolicy list failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	raw := strings.TrimSpace(stdout.String())
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var rows []npGuardListRow
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil, fmt.Errorf("parse netpolicy list JSON: %w", err)
	}

	out := make([]ConnectivityEntry, 0, len(rows))
	for _, row := range rows {
		out = append(out, ConnectivityEntry{
			Source:      normalizeNPGuardPeer(row.Src),
			Destination: normalizeNPGuardPeer(row.Dst),
			Connections: row.Conn,
			SourceNS:    extractNPGuardNS(row.Src),
			DestNS:      extractNPGuardNS(row.Dst),
			IsExternal:  isNPGuardExternal(row.Src) || isNPGuardExternal(row.Dst),
		})
	}
	return out, nil
}

// DiffConnectivity executes `netpolicy diff --dir1 <before> --dir2 <after> -o csv`.
func (r *NPGuardRunner) DiffConnectivity(ctx context.Context, beforeDir, afterDir string) ([]ConnectivityDiffEntry, error) {
	runCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, r.BinaryPath, "diff", "--dir1", beforeDir, "--dir2", afterDir, "-o", "csv", "-q")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("netpolicy diff failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}

	// Filter out any log lines before the CSV header `diff-type,source,destination,...`
	lines := strings.Split(stdout.String(), "\n")
	var csvLines []string
	foundHeader := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if !foundHeader {
			if strings.HasPrefix(trimmed, "diff-type,") {
				foundHeader = true
				csvLines = append(csvLines, trimmed)
			}
			continue
		}
		if trimmed != "" {
			csvLines = append(csvLines, trimmed)
		}
	}
	if !foundHeader || len(csvLines) <= 1 {
		return nil, nil
	}

	reader := csv.NewReader(strings.NewReader(strings.Join(csvLines, "\n")))
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse netpolicy diff CSV: %w", err)
	}

	var diffs []ConnectivityDiffEntry
	for i := 1; i < len(records); i++ {
		rec := records[i]
		if len(rec) < 5 {
			continue
		}
		rawType := strings.TrimSpace(rec[0])
		src := normalizeNPGuardPeer(rec[1])
		dst := normalizeNPGuardPeer(rec[2])
		before := strings.TrimSpace(rec[3])
		after := strings.TrimSpace(rec[4])

		changeType := classifyNPGuardDiff(rawType, before, after)
		diffs = append(diffs, ConnectivityDiffEntry{
			Source:      src,
			Destination: dst,
			Before:      before,
			After:       after,
			ChangeType:  changeType,
			IsExternal:  isNPGuardExternal(rec[1]) || isNPGuardExternal(rec[2]),
		})
	}
	return diffs, nil
}

func normalizeNPGuardPeer(p string) string {
	p = strings.TrimSpace(p)
	// NP-Guard outputs "ns/name[Pod]" -> clean to "ns/name" for readability
	if idx := strings.Index(p, "["); idx > 0 && strings.HasSuffix(p, "]") {
		return p[:idx]
	}
	return p
}

func extractNPGuardNS(p string) string {
	p = normalizeNPGuardPeer(p)
	if strings.Contains(p, "/") && !isNPGuardExternal(p) {
		return strings.SplitN(p, "/", 2)[0]
	}
	return ""
}

func isNPGuardExternal(p string) bool {
	p = strings.TrimSpace(p)
	return strings.Contains(p, "-") && !strings.Contains(p, "/") ||
		strings.HasPrefix(p, "0.0.0.0") ||
		strings.Contains(p, "::")
}

func classifyNPGuardDiff(rawType, before, after string) string {
	switch strings.ToLower(rawType) {
	case "added":
		return "newly_allowed"
	case "removed":
		return "newly_denied"
	case "changed":
		if strings.EqualFold(before, "All Connections") && !strings.EqualFold(after, "All Connections") {
			return "newly_denied" // narrowed from All Connections -> specific allowed ports
		}
		if strings.EqualFold(after, "All Connections") && !strings.EqualFold(before, "All Connections") {
			return "newly_allowed"
		}
		return "narrowed"
	default:
		return "unknown"
	}
}
