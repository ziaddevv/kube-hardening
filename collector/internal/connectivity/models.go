package connectivity

import (
	"math"
	"time"
)

type ExpectedResult string

const (
	ExpectAllow ExpectedResult = "ALLOW"
	ExpectDeny  ExpectedResult = "DENY"
)

type ActualResult string

const (
	ActualAllowed      ActualResult = "ALLOWED"
	ActualDenied       ActualResult = "DENIED"
	ActualInconclusive ActualResult = "INCONCLUSIVE"
	ActualError        ActualResult = "ERROR"
)

// TestCase defines a single ground-truth network connectivity expectation.
type TestCase struct {
	TestID          string         `json:"test_id"`
	SourceNamespace string         `json:"source_namespace"`
	SourceWorkload  string         `json:"source_workload"`
	SourceSelector  string         `json:"source_selector,omitempty"` // e.g. app=web
	Destination     string         `json:"destination"`               // Service host, Pod IP, or external IP
	DestNamespace   string         `json:"dest_namespace,omitempty"`
	DestWorkload    string         `json:"dest_workload,omitempty"`
	Protocol        string         `json:"protocol"` // TCP | UDP | HTTP
	DestinationPort int32          `json:"destination_port"`
	HTTPPath        string         `json:"http_path,omitempty"`
	TimeoutSeconds  int            `json:"timeout_seconds,omitempty"`
	ExpectedResult  ExpectedResult `json:"expected_result"`
	Description     string         `json:"description,omitempty"`
}

// TestResult captures the observed execution outcome for one TestCase.
type TestResult struct {
	TestID          string         `json:"test_id"`
	SourceWorkload  string         `json:"source_workload"`
	SourcePod       string         `json:"source_pod"`
	Destination     string         `json:"destination"`
	Protocol        string         `json:"protocol"`
	DestinationPort int32          `json:"destination_port"`
	ExpectedResult  ExpectedResult `json:"expected_result"`
	ActualResult    ActualResult   `json:"actual_result"`
	Passed          bool           `json:"passed"`
	Classification  string         `json:"classification"` // TP | FP | TN | FN | INCONCLUSIVE | ERROR
	LatencyMS       int            `json:"latency_ms"`
	HubbleVerdict   string         `json:"hubble_verdict,omitempty"`
	Detail          string         `json:"detail"`
	Description     string         `json:"description,omitempty"`
	ExecutedAt      time.Time      `json:"executed_at"`
}

// EvaluationMetrics reports binary classification metrics where Positive = permitted communication (ALLOW).
// Inconclusive/Error outcomes are NEVER counted as successful security outcomes.
// Undefined metrics (division by zero) are nil (serialized as null) and listed in UndefinedMetrics.
type EvaluationMetrics struct {
	TP                       int      `json:"tp"`
	FP                       int      `json:"fp"`
	TN                       int      `json:"tn"`
	FN                       int      `json:"fn"`
	Inconclusive             int      `json:"inconclusive"`
	Errors                   int      `json:"errors"`
	Precision                *float64 `json:"precision"`
	Recall                   *float64 `json:"recall"`
	F1                       *float64 `json:"f1"`
	UnnecessaryAccessBlocked *float64 `json:"unnecessary_access_blocked"`
	UndefinedMetrics         []string `json:"undefined_metrics,omitempty"`
	PositiveClassDefinition  string   `json:"positive_class_definition"`
}

// AppEndpointResult holds results for one HTTP endpoint in an application functionality test.
type AppEndpointResult struct {
	Path        string `json:"path"`
	Method      string `json:"method"`
	Requests    int    `json:"requests"`
	Succeeded   int    `json:"succeeded"`
	Failed      int    `json:"failed"`
	LastStatus  int    `json:"last_status"`
	AvgLatency  int    `json:"avg_latency_ms"`
	ErrorSample string `json:"error_sample,omitempty"`
}

// AppTestResult captures application-layer functional verification metrics (baseline vs post-enforcement).
type AppTestResult struct {
	TargetName         string              `json:"target_name"`
	SourcePod          string              `json:"source_pod,omitempty"`
	TotalRequests      int                 `json:"total_requests"`
	SuccessfulRequests int                 `json:"successful_requests"`
	FailedRequests     int                 `json:"failed_requests"`
	FailureRatePct     float64             `json:"failure_rate_pct"`
	AvgLatencyMS       int                 `json:"avg_latency_ms"`
	P95LatencyMS       int                 `json:"p95_latency_ms"`
	Status             string              `json:"status"` // passed | failed | error | skipped
	Endpoints          []AppEndpointResult `json:"endpoints,omitempty"`
	ErrorMessage       string              `json:"error_message,omitempty"`
	ExecutedAt         time.Time           `json:"executed_at"`
}

// TestRunSummary aggregates a full connectivity & optional app-functionality test run.
type TestRunSummary struct {
	TestRunID         string            `json:"test_run_id"`
	ClusterID         string            `json:"cluster_id"`
	Namespace         string            `json:"namespace"`
	ScenarioID        string            `json:"scenario_id,omitempty"`
	EnforcementID     string            `json:"enforcement_id,omitempty"`
	RollbackID        string            `json:"rollback_id,omitempty"`
	Phase             string            `json:"phase"`  // baseline | post_enforcement | post_rollback | manual
	Status            string            `json:"status"` // passed | failed | inconclusive | error
	TotalTests        int               `json:"total_tests"`
	PassedTests       int               `json:"passed_tests"`
	FailedTests       int               `json:"failed_tests"`
	InconclusiveTests int               `json:"inconclusive_tests"`
	ErrorTests        int               `json:"error_tests"`
	Metrics           EvaluationMetrics `json:"metrics"`
	AppTestResult     *AppTestResult    `json:"app_test_result,omitempty"`
	Results           []TestResult      `json:"results"`
	StartedAt         time.Time         `json:"started_at"`
	CompletedAt       time.Time         `json:"completed_at"`
}

// ClassifyOutcome maps (expected, actual) -> (passed, classification).
// Positive = permitted communication (ALLOW).
func ClassifyOutcome(expected ExpectedResult, actual ActualResult) (bool, string) {
	switch actual {
	case ActualInconclusive:
		return false, "INCONCLUSIVE"
	case ActualError:
		return false, "ERROR"
	case ActualAllowed:
		if expected == ExpectAllow {
			return true, "TP"
		}
		return false, "FP"
	case ActualDenied:
		if expected == ExpectDeny {
			return true, "TN"
		}
		return false, "FN"
	default:
		return false, "ERROR"
	}
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// ComputeMetrics computes Precision, Recall, F1, and Unnecessary Access Blocked honestly,
// marking any division-by-zero metric as nil and recording it in UndefinedMetrics.
func ComputeMetrics(results []TestResult) EvaluationMetrics {
	m := EvaluationMetrics{
		PositiveClassDefinition: "Positive = permitted communication (ALLOW). TP=expected ALLOW & ALLOWED; FP=expected DENY & ALLOWED; TN=expected DENY & DENIED; FN=expected ALLOW & DENIED. Inconclusive/Error excluded from success.",
	}
	for _, r := range results {
		switch r.Classification {
		case "TP":
			m.TP++
		case "FP":
			m.FP++
		case "TN":
			m.TN++
		case "FN":
			m.FN++
		case "INCONCLUSIVE":
			m.Inconclusive++
		default:
			m.Errors++
		}
	}

	if m.TP+m.FP > 0 {
		v := round4(float64(m.TP) / float64(m.TP+m.FP))
		m.Precision = &v
	} else {
		m.UndefinedMetrics = append(m.UndefinedMetrics, "precision (TP+FP=0)")
	}

	if m.TP+m.FN > 0 {
		v := round4(float64(m.TP) / float64(m.TP+m.FN))
		m.Recall = &v
	} else {
		m.UndefinedMetrics = append(m.UndefinedMetrics, "recall (TP+FN=0)")
	}

	if m.Precision != nil && m.Recall != nil && (*m.Precision+*m.Recall) > 0 {
		v := round4(2 * (*m.Precision) * (*m.Recall) / (*m.Precision + *m.Recall))
		m.F1 = &v
	} else {
		m.UndefinedMetrics = append(m.UndefinedMetrics, "f1 (precision+recall=0 or undefined)")
	}

	if m.TN+m.FP > 0 {
		v := round4(float64(m.TN) / float64(m.TN+m.FP))
		m.UnnecessaryAccessBlocked = &v
	} else {
		m.UndefinedMetrics = append(m.UndefinedMetrics, "unnecessary_access_blocked (TN+FP=0)")
	}
	return m
}
