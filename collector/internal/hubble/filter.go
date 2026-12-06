package hubble

import (
	"fmt"
	"strconv"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
)

// FilterConfig controls optional Hubble GetFlows whitelist filters.
// When empty, no flow filters are sent so all internal, cross-namespace,
// infrastructure, and external ('reserved:world') flows are collected.
type FilterConfig struct {
	Namespaces []string
	Verdicts   []string
	Protocols  []string
	EventTypes []string
}

// BuildWhitelist constructs Hubble FlowFilter entries from FilterConfig.
//
// Important: Hubble evaluates fields inside a single FlowFilter with logical AND
// and entries across Whitelist with logical OR. To preserve external egress and
// cross-namespace traffic when Namespaces is set, we emit two FlowFilter entries:
// one matching SourcePod in the namespaces and one matching DestinationPod in the
// namespaces.
func BuildWhitelist(fc FilterConfig) ([]*flowpb.FlowFilter, error) {
	verdicts, err := parseVerdicts(fc.Verdicts)
	if err != nil {
		return nil, err
	}
	protocols := normalizeProtocols(fc.Protocols)
	eventTypes, err := parseEventTypes(fc.EventTypes)
	if err != nil {
		return nil, err
	}

	hasCommon := len(verdicts) > 0 || len(protocols) > 0 || len(eventTypes) > 0
	if len(fc.Namespaces) == 0 {
		if !hasCommon {
			return nil, nil
		}
		return []*flowpb.FlowFilter{
			{
				Verdict:   verdicts,
				Protocol:  protocols,
				EventType: eventTypes,
			},
		}, nil
	}

	podPrefixes := make([]string, 0, len(fc.Namespaces))
	for _, ns := range fc.Namespaces {
		trimmed := strings.TrimSpace(ns)
		if trimmed == "" {
			continue
		}
		if !strings.HasSuffix(trimmed, "/") {
			trimmed += "/"
		}
		podPrefixes = append(podPrefixes, trimmed)
	}
	if len(podPrefixes) == 0 {
		if !hasCommon {
			return nil, nil
		}
		return []*flowpb.FlowFilter{
			{
				Verdict:   verdicts,
				Protocol:  protocols,
				EventType: eventTypes,
			},
		}, nil
	}

	return []*flowpb.FlowFilter{
		{
			SourcePod: podPrefixes,
			Verdict:   verdicts,
			Protocol:  protocols,
			EventType: eventTypes,
		},
		{
			DestinationPod: podPrefixes,
			Verdict:        verdicts,
			Protocol:       protocols,
			EventType:      eventTypes,
		},
	}, nil
}

func parseVerdicts(raw []string) ([]flowpb.Verdict, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]flowpb.Verdict, 0, len(raw))
	for _, item := range raw {
		key := strings.ToUpper(strings.TrimSpace(item))
		if key == "" {
			continue
		}
		v, ok := flowpb.Verdict_value[key]
		if !ok {
			return nil, fmt.Errorf("unknown Hubble verdict filter %q", item)
		}
		out = append(out, flowpb.Verdict(v))
	}
	return out, nil
}

func normalizeProtocols(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// Well-known Cilium monitor event type IDs (cilium/pkg/monitor/api/types.go).
var namedEventTypes = map[string]int32{
	"DROP":           1,
	"DEBUG":          2,
	"CAPTURE":        3,
	"TRACE":          4,
	"L7":             129,
	"AGENT":          130,
	"POLICY_VERDICT": 131,
	"REC_CAPTURE":    132,
	"TRACE_SOCK":     133,
}

func parseEventTypes(raw []string) ([]*flowpb.EventTypeFilter, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]*flowpb.EventTypeFilter, 0, len(raw))
	for _, item := range raw {
		token := strings.TrimSpace(item)
		if token == "" {
			continue
		}
		var typeID int32
		if n, err := strconv.Atoi(token); err == nil {
			typeID = int32(n)
		} else if mapped, ok := namedEventTypes[strings.ToUpper(token)]; ok {
			typeID = mapped
		} else {
			return nil, fmt.Errorf("unknown Hubble event type filter %q (use numeric ID or DROP, TRACE, L7, POLICY_VERDICT, TRACE_SOCK)", item)
		}
		out = append(out, &flowpb.EventTypeFilter{Type: typeID})
	}
	return out, nil
}
