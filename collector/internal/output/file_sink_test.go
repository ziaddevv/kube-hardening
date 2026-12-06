package output

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/models"
)

func TestFileSinkConcurrentWritesAndAtomicSnapshot(t *testing.T) {
	dir := t.TempDir()
	sink, err := NewFileSink(FileSinkOptions{
		Dir:           dir,
		MaxFileBytes:  1024 * 1024,
		QueueSize:     512,
		FlushInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if err := sink.PublishNetworkEvent(ctx, models.NetworkEvent{
					SchemaVersion:        models.SchemaVersion,
					ClusterID:            "test-cluster",
					CollectedAt:          time.Now().UTC(),
					EventKind:            models.NetworkEventKindFlow,
					OriginalNetworkEvent: json.RawMessage(`{"verdict":"FORWARDED"}`),
				}); err != nil {
					t.Errorf("PublishNetworkEvent: %v", err)
				}
				if err := sink.PublishResourceEvent(ctx, models.ResourceEvent{
					SchemaVersion:   models.SchemaVersion,
					ClusterID:       "test-cluster",
					CollectedAt:     time.Now().UTC(),
					EventType:       models.ResourceEventAdded,
					APIVersion:      "v1",
					Kind:            "Pod",
					Namespace:       "demo",
					Name:            "pod-a",
					UID:             "uid-1",
					ResourceVersion: "1",
					Resource:        json.RawMessage(`{"kind":"Pod"}`),
				}); err != nil {
					t.Errorf("PublishResourceEvent: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()

	snap := models.ResourceSnapshot{
		SchemaVersion:       models.SchemaVersion,
		ClusterID:           "test-cluster",
		CapturedAt:          time.Now().UTC(),
		Synced:              true,
		DiscoveredResources: []string{"v1/pods"},
		ResourceCounts:      map[string]int{"v1/pods": 1},
		Items:               map[string][]json.RawMessage{"v1/pods": {json.RawMessage(`{"kind":"Pod"}`)}},
	}
	if err := sink.WriteResourceSnapshot(ctx, snap); err != nil {
		t.Fatalf("WriteResourceSnapshot: %v", err)
	}

	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	stats := sink.Stats()
	if stats.NetworkEventsWritten != 100 {
		t.Errorf("NetworkEventsWritten = %d, want 100", stats.NetworkEventsWritten)
	}
	if stats.ResourceEventsWritten != 100 {
		t.Errorf("ResourceEventsWritten = %d, want 100", stats.ResourceEventsWritten)
	}
	if stats.SnapshotsWritten != 1 {
		t.Errorf("SnapshotsWritten = %d, want 1", stats.SnapshotsWritten)
	}

	// Validate every JSONL line is valid JSON.
	assertValidJSONL(t, filepath.Join(dir, NetworkFlowsFilename), 100)
	assertValidJSONL(t, filepath.Join(dir, ResourceEventsFilename), 100)

	// Validate snapshot is valid JSON and no temp files remain.
	rawSnap, err := os.ReadFile(filepath.Join(dir, ResourceSnapshotFilename))
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var parsed models.ResourceSnapshot
	if err := json.Unmarshal(rawSnap, &parsed); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if !parsed.Synced || parsed.ResourceCounts["v1/pods"] != 1 {
		t.Errorf("unexpected snapshot content: %+v", parsed)
	}

	matches, _ := filepath.Glob(filepath.Join(dir, ".resource-snapshot-*.tmp"))
	if len(matches) != 0 {
		t.Errorf("expected no leftover temp snapshot files, found %v", matches)
	}
}

func TestFileSinkRotationBoundsSize(t *testing.T) {
	dir := t.TempDir()
	sink, err := NewFileSink(FileSinkOptions{
		Dir:           dir,
		MaxFileBytes:  400, // Force rotation after a few lines.
		QueueSize:     128,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < 15; i++ {
		_ = sink.PublishNetworkEvent(ctx, models.NetworkEvent{
			SchemaVersion:        models.SchemaVersion,
			ClusterID:            "test-cluster",
			CollectedAt:          time.Now().UTC(),
			EventKind:            models.NetworkEventKindFlow,
			OriginalNetworkEvent: json.RawMessage(`{"summary":"padding-to-trigger-rotation-quickly"}`),
		})
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, NetworkFlowsFilename+".1")); err != nil {
		t.Fatalf("expected rotated backup file .1 to exist: %v", err)
	}
	curInfo, err := os.Stat(filepath.Join(dir, NetworkFlowsFilename))
	if err != nil {
		t.Fatalf("stat current file: %v", err)
	}
	if curInfo.Size() > 400 {
		t.Errorf("current file size %d exceeds maxBytes 400", curInfo.Size())
	}
}

func assertValidJSONL(t *testing.T, path string, wantLines int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()

	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Bytes()
		if !json.Valid(line) {
			t.Fatalf("invalid JSON line %d in %s: %s", count+1, path, string(line))
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	if count != wantLines {
		t.Errorf("%s has %d lines, want %d", path, count, wantLines)
	}
}
