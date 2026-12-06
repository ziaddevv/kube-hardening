package hubble

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/output"
)

type memorySink struct {
	mu      sync.Mutex
	network []models.NetworkEvent
}

func (m *memorySink) PublishNetworkEvent(_ context.Context, evt models.NetworkEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.network = append(m.network, evt)
	return nil
}
func (m *memorySink) PublishResourceEvent(context.Context, models.ResourceEvent) error { return nil }
func (m *memorySink) WriteResourceSnapshot(context.Context, models.ResourceSnapshot) error {
	return nil
}
func (m *memorySink) Stats() output.SinkStats { return output.SinkStats{} }
func (m *memorySink) Close() error            { return nil }
func (m *memorySink) events() []models.NetworkEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]models.NetworkEvent(nil), m.network...)
}

type mockObserverServer struct {
	observerpb.UnimplementedObserverServer
	streamCalls atomic.Int32
	onGetFlows  func(callNum int32, req *observerpb.GetFlowsRequest, stream observerpb.Observer_GetFlowsServer) error
}

func (m *mockObserverServer) ServerStatus(context.Context, *observerpb.ServerStatusRequest) (*observerpb.ServerStatusResponse, error) {
	return &observerpb.ServerStatusResponse{
		Version:           "hubble-relay-mock",
		NumFlows:          100,
		MaxFlows:          4095,
		NumConnectedNodes: wrapperspb.UInt32(2),
	}, nil
}

func (m *mockObserverServer) GetFlows(req *observerpb.GetFlowsRequest, stream observerpb.Observer_GetFlowsServer) error {
	call := m.streamCalls.Add(1)
	if m.onGetFlows != nil {
		return m.onGetFlows(call, req, stream)
	}
	return nil
}

func startMockObserver(t *testing.T, srv *mockObserverServer) (string, []grpc.DialOption, func()) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer()
	observerpb.RegisterObserverServer(grpcSrv, srv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()

	dialer := func(context.Context, string) (net.Conn, error) {
		return lis.Dial()
	}
	cleanup := func() {
		grpcSrv.Stop()
		_ = lis.Close()
	}
	return "passthrough:///bufnet", []grpc.DialOption{grpc.WithContextDialer(dialer)}, cleanup
}

func TestCollectorStreamsInternalExternalDroppedReplyAndReconnects(t *testing.T) {
	obsTime := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)

	mockSrv := &mockObserverServer{
		onGetFlows: func(callNum int32, _ *observerpb.GetFlowsRequest, stream observerpb.Observer_GetFlowsServer) error {
			if callNum == 1 {
				// 1) Internal pod-to-pod flow
				if err := stream.Send(&observerpb.GetFlowsResponse{
					Time:     timestamppb.New(obsTime),
					NodeName: "security-lab-worker",
					ResponseTypes: &observerpb.GetFlowsResponse_Flow{
						Flow: &flowpb.Flow{
							Time:             timestamppb.New(obsTime),
							Uuid:             "uuid-internal-1",
							Verdict:          flowpb.Verdict_FORWARDED,
							TrafficDirection: flowpb.TrafficDirection_EGRESS,
							Type:             flowpb.FlowType_L3_L4,
							NodeName:         "security-lab-worker",
							IP:               &flowpb.IP{Source: "10.244.1.10", Destination: "10.244.2.20", IpVersion: flowpb.IPVersion_IPv4},
							L4:               &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 45123, DestinationPort: 8080, Flags: &flowpb.TCPFlags{SYN: true}}}},
							Source:           &flowpb.Endpoint{Identity: 23525, Namespace: "boutique", PodName: "loadgenerator-abc", Workloads: []*flowpb.Workload{{Name: "loadgenerator", Kind: "Deployment"}}},
							Destination:      &flowpb.Endpoint{Identity: 29727, Namespace: "boutique", PodName: "frontend-xyz", Workloads: []*flowpb.Workload{{Name: "frontend", Kind: "Deployment"}}},
						},
					},
				}); err != nil {
					return err
				}
				// Simulate transient Hubble Relay disconnection to test recovery.
				return status.Error(codes.Unavailable, "simulated relay restart")
			}

			// After reconnect (callNum == 2):
			// 2) External flow with no destination pod/namespace or DNS names
			if err := stream.Send(&observerpb.GetFlowsResponse{
				Time:     timestamppb.New(obsTime.Add(time.Second)),
				NodeName: "security-lab-worker2",
				ResponseTypes: &observerpb.GetFlowsResponse_Flow{
					Flow: &flowpb.Flow{
						Time:             timestamppb.New(obsTime.Add(time.Second)),
						Verdict:          flowpb.Verdict_FORWARDED,
						TrafficDirection: flowpb.TrafficDirection_EGRESS,
						Type:             flowpb.FlowType_L3_L4,
						IP:               &flowpb.IP{Source: "10.244.2.50", Destination: "104.20.23.154", IpVersion: flowpb.IPVersion_IPv4},
						L4:               &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 50001, DestinationPort: 443}}},
						Source:           &flowpb.Endpoint{Identity: 60271, Namespace: "demo", PodName: "probe"},
						Destination:      &flowpb.Endpoint{Identity: 2, Labels: []string{"reserved:world"}},
					},
				},
			}); err != nil {
				return err
			}

			// 3) Dropped flow with drop reason + reply indicator + missing L4 ports
			if err := stream.Send(&observerpb.GetFlowsResponse{
				Time:     timestamppb.New(obsTime.Add(2 * time.Second)),
				NodeName: "security-lab-worker2",
				ResponseTypes: &observerpb.GetFlowsResponse_Flow{
					Flow: &flowpb.Flow{
						Time:             timestamppb.New(obsTime.Add(2 * time.Second)),
						Verdict:          flowpb.Verdict_DROPPED,
						DropReasonDesc:   flowpb.DropReason_POLICY_DENIED,
						TrafficDirection: flowpb.TrafficDirection_EGRESS,
						IsReply:          wrapperspb.Bool(false),
						IP:               &flowpb.IP{Source: "10.244.2.50", Destination: "1.1.1.1", IpVersion: flowpb.IPVersion_IPv4},
						Source:           &flowpb.Endpoint{Identity: 60271, Namespace: "demo", PodName: "probe"},
						Destination:      &flowpb.Endpoint{Identity: 2, Labels: []string{"reserved:world"}},
					},
				},
			}); err != nil {
				return err
			}

			// 4) LostEvents notification
			if err := stream.Send(&observerpb.GetFlowsResponse{
				Time:     timestamppb.New(obsTime.Add(3 * time.Second)),
				NodeName: "security-lab-worker2",
				ResponseTypes: &observerpb.GetFlowsResponse_LostEvents{
					LostEvents: &flowpb.LostEvent{
						Source:        flowpb.LostEventSource_HUBBLE_RING_BUFFER,
						NumEventsLost: 7,
					},
				},
			}); err != nil {
				return err
			}

			// 5) L7 HTTP flow with sensitive header + query param + reply=true
			if err := stream.Send(&observerpb.GetFlowsResponse{
				Time:     timestamppb.New(obsTime.Add(4 * time.Second)),
				NodeName: "security-lab-worker",
				ResponseTypes: &observerpb.GetFlowsResponse_Flow{
					Flow: &flowpb.Flow{
						Time:    timestamppb.New(obsTime.Add(4 * time.Second)),
						Verdict: flowpb.Verdict_FORWARDED,
						IsReply: wrapperspb.Bool(true),
						Type:    flowpb.FlowType_L7,
						L7: &flowpb.Layer7{
							Type: flowpb.L7FlowType_REQUEST,
							Record: &flowpb.Layer7_Http{
								Http: &flowpb.HTTP{
									Method: "GET",
									Url:    "http://frontend/api?token=secret123&item=abc",
									Headers: []*flowpb.HTTPHeader{
										{Key: "Authorization", Value: "Bearer super-secret-jwt"},
										{Key: "User-Agent", Value: "locust/2.0"},
									},
								},
							},
						},
					},
				},
			}); err != nil {
				return err
			}

			<-stream.Context().Done()
			return nil
		},
	}

	addr, dialOpts, cleanup := startMockObserver(t, mockSrv)
	defer cleanup()

	sink := &memorySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	col, err := NewCollector(Options{
		ClusterID:      "security-lab",
		Address:        addr,
		Insecure:       true,
		BackoffInitial: 20 * time.Millisecond,
		BackoffMax:     100 * time.Millisecond,
		DialTimeout:    2 * time.Second,
		MaxFlowEvents:  4,
		OnMaxFlows:     cancel,
		DialOptions:    dialOpts,
	}, sink)
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}

	if err := col.Run(ctx); err != nil {
		t.Fatalf("Collector.Run returned unexpected error: %v", err)
	}

	stats := col.Stats()
	if stats.FlowsReceived != 4 {
		t.Fatalf("FlowsReceived = %d, want 4", stats.FlowsReceived)
	}
	if stats.StreamInterruptions < 1 || stats.ReconnectAttempts < 1 {
		t.Fatalf("expected reconnect after interruption, got stats=%+v", stats)
	}
	if stats.LostEventNotices != 1 {
		t.Fatalf("LostEventNotices = %d, want 1", stats.LostEventNotices)
	}

	events := sink.events()
	var sawInternal, sawExternal, sawDropped, sawInterruption, sawLost, sawSanitizedL7 bool
	for _, evt := range events {
		if evt.SchemaVersion != models.SchemaVersion || evt.ClusterID != "security-lab" {
			t.Errorf("invalid envelope metadata: %+v", evt)
		}
		switch evt.EventKind {
		case models.NetworkEventKindStreamInterruption:
			sawInterruption = true
		case models.NetworkEventKindLostEvents:
			sawLost = true
			if evt.StreamMetadata == nil || evt.StreamMetadata.NumEventsLost != 7 {
				t.Errorf("unexpected lost events metadata: %+v", evt.StreamMetadata)
			}
		case models.NetworkEventKindFlow:
			raw := string(evt.OriginalNetworkEvent)
			if evt.ObservedAt == nil {
				t.Errorf("expected ObservedAt to be populated on flow event")
			}
			if strings.Contains(raw, `"uuid-internal-1"`) {
				sawInternal = true
			}
			if strings.Contains(raw, `"reserved:world"`) && strings.Contains(raw, `"104.20.23.154"`) {
				sawExternal = true
			}
			if strings.Contains(raw, `"DROPPED"`) && strings.Contains(raw, `"POLICY_DENIED"`) {
				sawDropped = true
			}
			if strings.Contains(raw, `"User-Agent"`) {
				sawSanitizedL7 = true
				if !strings.Contains(raw, `"is_reply":true`) && !strings.Contains(raw, `"is_reply": true`) {
					t.Errorf("expected is_reply:true to be preserved: %s", raw)
				}
				if strings.Contains(raw, "super-secret-jwt") || strings.Contains(raw, "secret123") {
					t.Errorf("sensitive L7 header or query param leaked into output: %s", raw)
				}
				if !strings.Contains(raw, redactedValue) {
					t.Errorf("expected redacted placeholder in sanitized L7 flow: %s", raw)
				}
			}
		}
	}

	if !sawInternal || !sawExternal || !sawDropped || !sawInterruption || !sawLost || !sawSanitizedL7 {
		t.Fatalf("missing expected event categories: internal=%v external=%v dropped=%v interruption=%v lost=%v sanitizedL7=%v",
			sawInternal, sawExternal, sawDropped, sawInterruption, sawLost, sawSanitizedL7)
	}
}

func TestBuildWhitelistPreservesExternalWhenNamespaceFiltered(t *testing.T) {
	wl, err := BuildWhitelist(FilterConfig{
		Namespaces: []string{"boutique"},
		Verdicts:   []string{"FORWARDED", "DROPPED"},
		Protocols:  []string{"TCP"},
		EventTypes: []string{"DROP", "4"},
	})
	if err != nil {
		t.Fatalf("BuildWhitelist: %v", err)
	}
	if len(wl) != 2 {
		t.Fatalf("expected 2 OR whitelist filters (source OR destination), got %d", len(wl))
	}
	if len(wl[0].SourcePod) != 1 || wl[0].SourcePod[0] != "boutique/" || len(wl[0].DestinationPod) != 0 {
		t.Errorf("unexpected first filter (should match SourcePod only so external destinations are kept): %+v", wl[0])
	}
	if len(wl[1].DestinationPod) != 1 || wl[1].DestinationPod[0] != "boutique/" || len(wl[1].SourcePod) != 0 {
		t.Errorf("unexpected second filter (should match DestinationPod only): %+v", wl[1])
	}
}

func TestPhase1SampleFixturesUnmarshalWithOfficialProtobuf(t *testing.T) {
	fixtures := []string{
		filepath.Join("..", "..", "..", "data", "samples", "flows.jsonl"),
		filepath.Join("..", "..", "..", "data", "samples", "external-flows.jsonl"),
	}
	unmarshal := protojson.UnmarshalOptions{DiscardUnknown: true}

	for _, path := range fixtures {
		f, err := os.Open(path)
		if err != nil {
			t.Skipf("Phase 1 fixture %s not present: %v", path, err)
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
		checked := 0
		for scanner.Scan() && checked < 20 {
			var resp observerpb.GetFlowsResponse
			if err := unmarshal.Unmarshal(scanner.Bytes(), &resp); err != nil {
				_ = f.Close()
				t.Fatalf("fixture %s line %d failed protojson unmarshal: %v", path, checked+1, err)
			}
			if resp.GetFlow() == nil {
				_ = f.Close()
				t.Fatalf("fixture %s line %d had nil Flow", path, checked+1)
			}
			checked++
		}
		_ = f.Close()
		if checked == 0 {
			t.Fatalf("fixture %s contained 0 flow lines", path)
		}
	}
}
