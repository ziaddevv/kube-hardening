package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryAuditWriter struct {
	mu      sync.Mutex
	records []RawAuditRecord
	cp      Checkpoint
	hasCP   bool
}

func (m *memoryAuditWriter) InsertRawBatch(_ context.Context, records []RawAuditRecord) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, records...)
	return int64(len(records)), nil
}

func (m *memoryAuditWriter) LoadCheckpoint(_ context.Context, clusterID, sourcePath string) (Checkpoint, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasCP {
		return Checkpoint{ClusterID: clusterID, SourcePath: sourcePath}, false, nil
	}
	return m.cp, true, nil
}

func (m *memoryAuditWriter) SaveCheckpoint(_ context.Context, cp Checkpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cp = cp
	m.hasCP = true
	return nil
}

func TestParseAndNormalizeAuthorizationVsHTTPStatusAndSubresource(t *testing.T) {
	// 1. Authorized request that returned HTTP 404 (must be DecisionAllowed, NOT DecisionDenied!)
	allowed404 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"aud-1","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/argus-rbac-test/configmaps/missing?token=secret123","verb":"get","user":{"username":"system:serviceaccount:argus-rbac-test:inventory-reader","groups":["system:serviceaccounts"],"extra":{"credential-id":["secret-jti"]}},"objectRef":{"resource":"configmaps","namespace":"argus-rbac-test","name":"missing","apiVersion":"v1"},"responseStatus":{"code":404,"status":"Failure","reason":"NotFound"},"stageTimestamp":"2026-12-07T16:36:00.123456Z","annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by RoleBinding","custom.secret/key":"should-be-dropped"}}`

	rec, err := ParseAndSanitize("security-lab", []byte(allowed404), time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseAndSanitize failed: %v", err)
	}
	if strings.Contains(string(rec.OriginalEvent), "secret123") || strings.Contains(string(rec.OriginalEvent), "secret-jti") || strings.Contains(string(rec.OriginalEvent), "should-be-dropped") {
		t.Fatalf("sanitizer failed to strip sensitive fields: %s", string(rec.OriginalEvent))
	}

	norm, err := Normalize(1, rec)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if norm.PrincipalType != PrincipalServiceAccount || norm.ServiceAccountNamespace != "argus-rbac-test" || norm.ServiceAccountName != "inventory-reader" {
		t.Fatalf("unexpected principal resolution: %+v", norm)
	}
	if norm.AuthorizationDecision != DecisionAllowed || norm.ResponseCode != 404 {
		t.Fatalf("expected allowed + 404, got decision=%s code=%d", norm.AuthorizationDecision, norm.ResponseCode)
	}
	if norm.Resource != "configmaps" || norm.ResourceName != "missing" || norm.TargetNamespace != "argus-rbac-test" {
		t.Fatalf("unexpected objectRef fields: %+v", norm)
	}

	// 2. Denied subresource request (pods/log must stay distinct from pods!)
	deniedSubres := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"aud-2","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/argus-rbac-test/pods/demo/log","verb":"get","user":{"username":"system:serviceaccount:argus-rbac-test:inventory-reader"},"objectRef":{"resource":"pods","subresource":"log","namespace":"argus-rbac-test","name":"demo","apiVersion":"v1"},"responseStatus":{"code":403},"stageTimestamp":"2026-12-07T16:36:01Z","annotations":{"authorization.k8s.io/decision":"forbid","authorization.k8s.io/reason":"RBAC denied"}}`
	rec2, err := ParseAndSanitize("security-lab", []byte(deniedSubres), time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseAndSanitize denied failed: %v", err)
	}
	norm2, err := Normalize(2, rec2)
	if err != nil {
		t.Fatalf("Normalize denied failed: %v", err)
	}
	if norm2.AuthorizationDecision != DecisionDenied || norm2.Resource != "pods" || norm2.Subresource != "log" {
		t.Fatalf("expected denied pods/log, got %+v", norm2)
	}

	// 3. HTTP 401 without authz annotation => DecisionAuthFailed
	authFail := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"aud-3","stage":"ResponseComplete","requestURI":"/api/v1/pods","verb":"list","user":{"username":"system:anonymous"},"responseStatus":{"code":401},"stageTimestamp":"2026-12-07T16:36:02Z"}`
	rec3, _ := ParseAndSanitize("security-lab", []byte(authFail), time.Now().UTC())
	norm3, _ := Normalize(3, rec3)
	if norm3.AuthorizationDecision != DecisionAuthFailed || norm3.PrincipalType != PrincipalAnonymous {
		t.Fatalf("expected auth_failed/anonymous, got %+v", norm3)
	}

	// 4. Stage priority ensures ResponseComplete supersedes ResponseStarted
	if !(StagePriority("ResponseComplete") > StagePriority("ResponseStarted")) {
		t.Fatal("expected ResponseComplete priority > ResponseStarted")
	}
}

func TestFileTailerRotationAndCheckpointRecovery(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	cpPath := filepath.Join(dir, "checkpoint.json")

	line1 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"rot-1","stage":"ResponseStarted","verb":"watch","user":{"username":"system:serviceaccount:argus-rbac-test:inventory-reader"},"objectRef":{"resource":"configmaps","namespace":"argus-rbac-test"},"responseStatus":{"code":200},"annotations":{"authorization.k8s.io/decision":"allow"}}` + "\n"
	line2 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"rot-1","stage":"ResponseComplete","verb":"watch","user":{"username":"system:serviceaccount:argus-rbac-test:inventory-reader"},"objectRef":{"resource":"configmaps","namespace":"argus-rbac-test"},"responseStatus":{"code":200},"annotations":{"authorization.k8s.io/decision":"allow"}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1+line2), 0o600); err != nil {
		t.Fatal(err)
	}

	writer := &memoryAuditWriter{}
	tailer, err := NewFileTailer(TailerOptions{
		ClusterID:           "security-lab",
		FilePath:            logPath,
		LocalCheckpointPath: cpPath,
		PollInterval:        30 * time.Millisecond,
		BatchSize:           10,
		FlushInterval:       40 * time.Millisecond,
	}, writer)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tailer.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		writer.mu.Lock()
		n := len(writer.records)
		writer.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Simulate log rotation: rename old file and write a brand-new inode with a new event
	if err := os.Rename(logPath, filepath.Join(dir, "audit.log.1")); err != nil {
		t.Fatal(err)
	}
	line3 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"rot-2","stage":"ResponseComplete","verb":"list","user":{"username":"system:serviceaccount:argus-rbac-test:pod-observer"},"objectRef":{"resource":"pods","namespace":"argus-rbac-test"},"responseStatus":{"code":200},"annotations":{"authorization.k8s.io/decision":"allow"}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line3), 0o600); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		writer.mu.Lock()
		n := len(writer.records)
		writer.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-done

	writer.mu.Lock()
	got := len(writer.records)
	writer.mu.Unlock()
	if got != 3 {
		t.Fatalf("expected 3 records across rotation, got %d", got)
	}
	if tailer.Stats().RotationsSeen < 1 {
		t.Fatalf("expected rotation detection >= 1, got %d", tailer.Stats().RotationsSeen)
	}

	// Verify restart recovery: second tailer resumes from saved checkpoint without re-reading line3
	tailer2, err := NewFileTailer(TailerOptions{
		ClusterID:           "security-lab",
		FilePath:            logPath,
		LocalCheckpointPath: cpPath,
		PollInterval:        30 * time.Millisecond,
		BatchSize:           10,
		FlushInterval:       40 * time.Millisecond,
	}, writer)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	_ = tailer2.Run(ctx2)

	writer.mu.Lock()
	gotAfterRestart := len(writer.records)
	writer.mu.Unlock()
	if gotAfterRestart != 3 {
		t.Fatalf("expected checkpoint recovery to avoid re-reading already processed records, got %d", gotAfterRestart)
	}
}
