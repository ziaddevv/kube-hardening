package connectivity

import (
	"testing"
)

func TestComputeMetrics_PrecisionRecallF1AndUndefinedHandling(t *testing.T) {
	results := []TestResult{
		{TestID: "t1", ExpectedResult: ExpectAllow, ActualResult: ActualAllowed, Passed: true, Classification: "TP"},
		{TestID: "t2", ExpectedResult: ExpectAllow, ActualResult: ActualAllowed, Passed: true, Classification: "TP"},
		{TestID: "t3", ExpectedResult: ExpectDeny, ActualResult: ActualDenied, Passed: true, Classification: "TN"},
		{TestID: "t4", ExpectedResult: ExpectDeny, ActualResult: ActualAllowed, Passed: false, Classification: "FP"},
		{TestID: "t5", ExpectedResult: ExpectAllow, ActualResult: ActualInconclusive, Passed: false, Classification: "INCONCLUSIVE"},
	}

	m := ComputeMetrics(results)
	if m.TP != 2 || m.TN != 1 || m.FP != 1 || m.FN != 0 || m.Inconclusive != 1 {
		t.Fatalf("unexpected confusion counts: %+v", m)
	}
	if m.Precision == nil || *m.Precision < 0.666 || *m.Precision > 0.667 {
		t.Fatalf("expected precision ~0.6667, got %v", m.Precision)
	}
	if m.Recall == nil || *m.Recall != 1.0 {
		t.Fatalf("expected recall 1.0, got %v", m.Recall)
	}
	if m.UnnecessaryAccessBlocked == nil || *m.UnnecessaryAccessBlocked != 0.5 {
		t.Fatalf("expected unnecessary_access_blocked=0.5, got %v", m.UnnecessaryAccessBlocked)
	}

	// All inconclusive -> metrics must be nil/undefined (never fabricated 0 or 1!)
	empty := ComputeMetrics([]TestResult{
		{TestID: "t1", ExpectedResult: ExpectAllow, ActualResult: ActualInconclusive, Classification: "INCONCLUSIVE"},
	})
	if empty.Precision != nil || empty.Recall != nil || empty.F1 != nil || empty.UnnecessaryAccessBlocked != nil {
		t.Fatalf("expected all metrics nil when all outcomes are inconclusive, got %+v", empty)
	}
	if len(empty.UndefinedMetrics) < 4 {
		t.Fatalf("expected undefined_metrics to list all 4 undefined metrics, got %v", empty.UndefinedMetrics)
	}
}

func TestClassifyProbeOutput_DistinguishesDNSFromPolicyDenial(t *testing.T) {
	actual, _ := classifyProbeOutput("TCP", "", "nc: bad address 'api'", errStub("exit status 1"))
	if actual != ActualInconclusive {
		t.Fatalf("expected DNS failure to be INCONCLUSIVE, got %s", actual)
	}
	actual2, _ := classifyProbeOutput("TCP", "", "nc: timed out", errStub("exit status 1"))
	if actual2 != ActualDenied {
		t.Fatalf("expected TCP timeout to be DENIED, got %s", actual2)
	}
	actual3, _ := classifyProbeOutput("HTTP", "HTTP_STATUS=200", "", nil)
	if actual3 != ActualAllowed {
		t.Fatalf("expected HTTP 200 to be ALLOWED, got %s", actual3)
	}
}

type errStub string

func (e errStub) Error() string { return string(e) }
