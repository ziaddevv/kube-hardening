package hubble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"sync/atomic"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/output"
)

// Options configures the Hubble Relay gRPC flow collector.
type Options struct {
	ClusterID      string
	Address        string
	Insecure       bool
	TLSServerName  string
	TLSCAFile      string
	TLSCertFile    string
	TLSKeyFile     string
	BackoffInitial time.Duration
	BackoffMax     time.Duration
	DialTimeout    time.Duration
	Filters        FilterConfig
	MaxFlowEvents  int64
	OnMaxFlows     func()
	DialOptions    []grpc.DialOption
	Logger         *slog.Logger
}

// CollectorStats exposes runtime counters for diagnostics and testing.
type CollectorStats struct {
	FlowsReceived       uint64
	LostEventNotices    uint64
	NodeStatusNotices   uint64
	StreamInterruptions uint64
	ReconnectAttempts   uint64
}

// Collector streams raw network flow events directly from Hubble Relay via gRPC.
type Collector struct {
	opts    Options
	sink    output.Sink
	logger  *slog.Logger
	marshal protojson.MarshalOptions

	flowsReceived       atomic.Uint64
	lostEventNotices    atomic.Uint64
	nodeStatusNotices   atomic.Uint64
	streamInterruptions atomic.Uint64
	reconnectAttempts   atomic.Uint64
}

// NewCollector creates a configured Hubble gRPC collector.
func NewCollector(opts Options, sink output.Sink) (*Collector, error) {
	if sink == nil {
		return nil, errors.New("output sink must not be nil")
	}
	if opts.Address == "" {
		return nil, errors.New("hubble address must not be empty")
	}
	if opts.ClusterID == "" {
		opts.ClusterID = "unknown"
	}
	if opts.BackoffInitial <= 0 {
		opts.BackoffInitial = 1 * time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = 30 * time.Second
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	// Validate filters early so misconfigurations fail fast.
	if _, err := BuildWhitelist(opts.Filters); err != nil {
		return nil, fmt.Errorf("invalid hubble filter configuration: %w", err)
	}

	return &Collector{
		opts:   opts,
		sink:   sink,
		logger: opts.Logger,
		marshal: protojson.MarshalOptions{
			UseProtoNames:   true,
			EmitUnpopulated: false,
		},
	}, nil
}

// Run continuously connects to Hubble Relay, streams flow events, and reconnects
// with exponential backoff until ctx is canceled or MaxFlowEvents is reached.
func (c *Collector) Run(ctx context.Context) error {
	whitelist, err := BuildWhitelist(c.opts.Filters)
	if err != nil {
		return err
	}

	creds, err := c.transportCredentials()
	if err != nil {
		return fmt.Errorf("configure hubble gRPC credentials: %w", err)
	}

	backoff := c.opts.BackoffInitial
	attempt := 0

	for {
		if ctx.Err() != nil {
			return nil
		}

		attempt++
		if attempt > 1 {
			c.reconnectAttempts.Add(1)
		}

		reachedLimit, receivedAny, streamErr := c.streamOnce(ctx, creds, whitelist)
		if reachedLimit || ctx.Err() != nil {
			return nil
		}

		if receivedAny {
			// Reset backoff after a healthy stream session.
			backoff = c.opts.BackoffInitial
		}

		interruptions := c.streamInterruptions.Add(1)
		reason := "stream closed"
		if streamErr != nil {
			reason = streamErr.Error()
		}

		c.logger.Warn("Hubble Relay stream interrupted; scheduling reconnect",
			"address", c.opts.Address,
			"attempt", attempt,
			"interruptions", interruptions,
			"backoff", backoff.String(),
			"error", reason,
		)

		c.publishStreamInterruption(ctx, reason, attempt)

		waitDur := addJitter(backoff)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}

		backoff *= 2
		if backoff > c.opts.BackoffMax {
			backoff = c.opts.BackoffMax
		}
	}
}

func (c *Collector) streamOnce(
	ctx context.Context,
	creds credentials.TransportCredentials,
	whitelist []*flowpb.FlowFilter,
) (reachedLimit bool, receivedAny bool, err error) {
	dialOpts := append([]grpc.DialOption{grpc.WithTransportCredentials(creds)}, c.opts.DialOptions...)
	conn, err := grpc.NewClient(c.opts.Address, dialOpts...)
	if err != nil {
		return false, false, fmt.Errorf("create gRPC client for %s: %w", c.opts.Address, err)
	}
	defer func() {
		_ = conn.Close()
	}()

	client := observerpb.NewObserverClient(conn)

	// Query ServerStatus to verify connectivity and log Relay telemetry metadata.
	statusCtx, cancelStatus := context.WithTimeout(ctx, c.opts.DialTimeout)
	statusResp, statusErr := client.ServerStatus(statusCtx, &observerpb.ServerStatusRequest{})
	cancelStatus()
	if statusErr != nil {
		return false, false, fmt.Errorf("hubble ServerStatus failed: %w", statusErr)
	}

	c.logger.Info("connected to Hubble Relay",
		"address", c.opts.Address,
		"insecure", c.opts.Insecure,
		"version", statusResp.GetVersion(),
		"num_flows", statusResp.GetNumFlows(),
		"max_flows", statusResp.GetMaxFlows(),
		"flows_rate", statusResp.GetFlowsRate(),
		"connected_nodes", statusResp.GetNumConnectedNodes().GetValue(),
		"unavailable_nodes", statusResp.GetNumUnavailableNodes().GetValue(),
	)

	req := &observerpb.GetFlowsRequest{
		Follow:    true,
		Whitelist: whitelist,
	}

	stream, err := client.GetFlows(ctx, req)
	if err != nil {
		return false, false, fmt.Errorf("open GetFlows stream: %w", err)
	}

	for {
		resp, recvErr := stream.Recv()
		if recvErr != nil {
			if ctx.Err() != nil {
				return false, receivedAny, nil
			}
			if errors.Is(recvErr, io.EOF) {
				return false, receivedAny, io.EOF
			}
			return false, receivedAny, fmt.Errorf("recv GetFlows response: %w", recvErr)
		}

		receivedAny = true
		now := time.Now().UTC()

		switch payload := resp.GetResponseTypes().(type) {
		case *observerpb.GetFlowsResponse_Flow:
			flow := SanitizeFlow(payload.Flow)
			raw, marshalErr := c.marshal.Marshal(flow)
			if marshalErr != nil {
				c.logger.Error("failed to marshal Hubble flow", "error", marshalErr)
				continue
			}

			observedAt := protoTimestampPtr(flow.GetTime())
			if observedAt == nil {
				observedAt = protoTimestampPtr(resp.GetTime())
			}
			nodeName := flow.GetNodeName()
			if nodeName == "" {
				nodeName = resp.GetNodeName()
			}

			evt := models.NetworkEvent{
				SchemaVersion:        models.SchemaVersion,
				ClusterID:            c.opts.ClusterID,
				CollectedAt:          now,
				ObservedAt:           observedAt,
				EventKind:            models.NetworkEventKindFlow,
				NodeName:             nodeName,
				OriginalNetworkEvent: json.RawMessage(raw),
			}
			if pubErr := c.sink.PublishNetworkEvent(ctx, evt); pubErr != nil && ctx.Err() == nil {
				c.logger.Error("failed to publish network flow event", "error", pubErr)
			}

			count := c.flowsReceived.Add(1)
			if c.opts.MaxFlowEvents > 0 && int64(count) >= c.opts.MaxFlowEvents {
				c.logger.Info("reached configured max_flow_events limit", "flows_received", count)
				if c.opts.OnMaxFlows != nil {
					c.opts.OnMaxFlows()
				}
				return true, receivedAny, nil
			}

		case *observerpb.GetFlowsResponse_LostEvents:
			le := payload.LostEvents
			c.lostEventNotices.Add(1)
			raw, _ := c.marshal.Marshal(le)
			c.logger.Warn("Hubble reported lost flow events",
				"node", resp.GetNodeName(),
				"source", le.GetSource().String(),
				"num_events_lost", le.GetNumEventsLost(),
			)
			evt := models.NetworkEvent{
				SchemaVersion:        models.SchemaVersion,
				ClusterID:            c.opts.ClusterID,
				CollectedAt:          now,
				ObservedAt:           protoTimestampPtr(resp.GetTime()),
				EventKind:            models.NetworkEventKindLostEvents,
				NodeName:             resp.GetNodeName(),
				OriginalNetworkEvent: json.RawMessage(raw),
				StreamMetadata: &models.StreamMetadata{
					LostSource:    le.GetSource().String(),
					NumEventsLost: le.GetNumEventsLost(),
					FirstLostAt:   protoTimestampPtr(le.GetFirst()),
					LastLostAt:    protoTimestampPtr(le.GetLast()),
				},
			}
			_ = c.sink.PublishNetworkEvent(ctx, evt)

		case *observerpb.GetFlowsResponse_NodeStatus:
			ns := payload.NodeStatus
			c.nodeStatusNotices.Add(1)
			raw, _ := c.marshal.Marshal(ns)
			c.logger.Info("Hubble node status notification",
				"state", ns.GetStateChange().String(),
				"nodes", ns.GetNodeNames(),
				"message", ns.GetMessage(),
			)
			evt := models.NetworkEvent{
				SchemaVersion:        models.SchemaVersion,
				ClusterID:            c.opts.ClusterID,
				CollectedAt:          now,
				ObservedAt:           protoTimestampPtr(resp.GetTime()),
				EventKind:            models.NetworkEventKindNodeStatus,
				NodeName:             resp.GetNodeName(),
				OriginalNetworkEvent: json.RawMessage(raw),
				StreamMetadata: &models.StreamMetadata{
					NodeState:     ns.GetStateChange().String(),
					AffectedNodes: ns.GetNodeNames(),
					Message:       ns.GetMessage(),
				},
			}
			_ = c.sink.PublishNetworkEvent(ctx, evt)

		default:
			c.logger.Debug("received unhandled GetFlowsResponse variant", "node", resp.GetNodeName())
		}
	}
}

func (c *Collector) publishStreamInterruption(ctx context.Context, reason string, attempt int) {
	if ctx.Err() != nil {
		return
	}
	evt := models.NetworkEvent{
		SchemaVersion: models.SchemaVersion,
		ClusterID:     c.opts.ClusterID,
		CollectedAt:   time.Now().UTC(),
		EventKind:     models.NetworkEventKindStreamInterruption,
		StreamMetadata: &models.StreamMetadata{
			Reason:  reason,
			Attempt: attempt,
		},
	}
	_ = c.sink.PublishNetworkEvent(ctx, evt)
}

func (c *Collector) transportCredentials() (credentials.TransportCredentials, error) {
	if c.opts.Insecure {
		return insecure.NewCredentials(), nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: c.opts.TLSServerName,
	}

	if c.opts.TLSCAFile != "" {
		caPEM, err := os.ReadFile(c.opts.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("read TLS CA file %s: %w", c.opts.TLSCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse TLS CA file %s: no valid certificates found", c.opts.TLSCAFile)
		}
		tlsCfg.RootCAs = pool
	}

	if c.opts.TLSCertFile != "" && c.opts.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(c.opts.TLSCertFile, c.opts.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client TLS keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return credentials.NewTLS(tlsCfg), nil
}

// Stats returns current collector counters.
func (c *Collector) Stats() CollectorStats {
	return CollectorStats{
		FlowsReceived:       c.flowsReceived.Load(),
		LostEventNotices:    c.lostEventNotices.Load(),
		NodeStatusNotices:   c.nodeStatusNotices.Load(),
		StreamInterruptions: c.streamInterruptions.Load(),
		ReconnectAttempts:   c.reconnectAttempts.Load(),
	}
}

func protoTimestampPtr(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil || !ts.IsValid() {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

func addJitter(base time.Duration) time.Duration {
	// Add up to +20% jitter so reconnecting collectors do not synchronize.
	if base <= 0 {
		return base
	}
	jitterMax := base / 5
	if jitterMax <= 0 {
		return base
	}
	return base + time.Duration(rand.Int64N(int64(jitterMax)))
}
