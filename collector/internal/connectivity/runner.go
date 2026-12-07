package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

// HubbleVerdictLookup optionally queries recent Hubble verdicts from PostgreSQL normalized_flows
// to corroborate whether a denied test matched a DROPPED/POLICY_DENIED flow observation.
type HubbleVerdictLookup interface {
	LatestVerdict(ctx context.Context, clusterID, srcNS, srcWorkload, dstHost string, dstPort int32, since time.Time) (string, error)
}

// PodExecutor runs a single non-interactive command inside a target container via client-go SPDY exec.
type PodExecutor interface {
	ExecInPod(ctx context.Context, namespace, podName, container string, command []string) (stdout string, stderr string, err error)
}

// K8sSPDYExecutor implements PodExecutor using client-go remotecommand (no kubectl binary needed in container).
type K8sSPDYExecutor struct {
	Clientset  kubernetes.Interface
	RestConfig *rest.Config
}

func (e *K8sSPDYExecutor) ExecInPod(ctx context.Context, namespace, podName, container string, command []string) (string, string, error) {
	req := e.Clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(podName).
		Namespace(namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdout:    true,
			Stderr:    true,
		}, scheme.ParameterCodec)

	exec, err := remotecommand.NewSPDYExecutor(e.RestConfig, "POST", req.URL())
	if err != nil {
		return "", "", fmt.Errorf("create SPDY executor: %w", err)
	}
	var stdout, stderr bytes.Buffer
	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	return stdout.String(), stderr.String(), err
}

// Runner executes live connectivity and application functionality verification suites
// from inside the actual selected workload Pods using fresh connections.
type Runner struct {
	Clientset    kubernetes.Interface
	Executor     PodExecutor
	HubbleLookup HubbleVerdictLookup
	ClusterID    string
}

func NewRunner(clientset kubernetes.Interface, restCfg *rest.Config, clusterID string, hubble HubbleVerdictLookup) *Runner {
	var exec PodExecutor
	if clientset != nil && restCfg != nil {
		exec = &K8sSPDYExecutor{Clientset: clientset, RestConfig: restCfg}
	}
	return &Runner{
		Clientset:    clientset,
		Executor:     exec,
		HubbleLookup: hubble,
		ClusterID:    clusterID,
	}
}

func newRunID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "trun_" + hex.EncodeToString(b)
}

// RunMatrix executes all test cases sequentially with fresh connections and computes honest classification metrics.
func (r *Runner) RunMatrix(ctx context.Context, namespace, scenarioID, phase string, cases []TestCase) *TestRunSummary {
	started := time.Now().UTC()
	summary := &TestRunSummary{
		TestRunID:  newRunID(),
		ClusterID:  r.ClusterID,
		Namespace:  namespace,
		ScenarioID: scenarioID,
		Phase:      phase,
		TotalTests: len(cases),
		Results:    make([]TestResult, 0, len(cases)),
		StartedAt:  started,
	}

	for _, tc := range cases {
		res := r.runOne(ctx, namespace, tc)
		summary.Results = append(summary.Results, res)
		switch {
		case res.ActualResult == ActualInconclusive:
			summary.InconclusiveTests++
		case res.ActualResult == ActualError:
			summary.ErrorTests++
		case res.Passed:
			summary.PassedTests++
		default:
			summary.FailedTests++
		}
	}

	summary.Metrics = ComputeMetrics(summary.Results)
	summary.CompletedAt = time.Now().UTC()

	switch {
	case summary.ErrorTests > 0:
		summary.Status = "error"
	case summary.FailedTests > 0:
		summary.Status = "failed"
	case summary.InconclusiveTests > 0:
		summary.Status = "inconclusive"
	default:
		summary.Status = "passed"
	}
	return summary
}

func (r *Runner) runOne(ctx context.Context, defaultNS string, tc TestCase) TestResult {
	t0 := time.Now()
	ns := tc.SourceNamespace
	if ns == "" {
		ns = defaultNS
	}
	timeoutSec := tc.TimeoutSeconds
	if timeoutSec <= 0 || timeoutSec > 20 {
		timeoutSec = 4
	}

	res := TestResult{
		TestID:          tc.TestID,
		SourceWorkload:  fmt.Sprintf("%s/%s", ns, tc.SourceWorkload),
		Destination:     tc.Destination,
		Protocol:        strings.ToUpper(tc.Protocol),
		DestinationPort: tc.DestinationPort,
		ExpectedResult:  tc.ExpectedResult,
		Description:     tc.Description,
		ExecutedAt:      t0.UTC(),
	}

	if r.Clientset == nil || r.Executor == nil {
		res.ActualResult = ActualError
		res.Passed, res.Classification = ClassifyOutcome(tc.ExpectedResult, res.ActualResult)
		res.Detail = "Kubernetes clientset/executor is not configured."
		return res
	}

	// 1. Find the actual Running & Ready Pod belonging to source_workload (never an unrelated probe pod!)
	selector := tc.SourceSelector
	if selector == "" {
		selector = fmt.Sprintf("app=%s", tc.SourceWorkload)
	}
	srcPod, err := r.findReadyPod(ctx, ns, selector)
	if err != nil {
		res.ActualResult = ActualError
		res.Passed, res.Classification = ClassifyOutcome(tc.ExpectedResult, res.ActualResult)
		res.Detail = fmt.Sprintf("Source workload pod not ready (%s selector=%q): %v", ns, selector, err)
		return res
	}
	res.SourcePod = srcPod.Name

	// 2. If destination is an in-cluster workload, verify it is actually Running & Ready so a crashed
	// destination is never mistaken for NetworkPolicy denial!
	if tc.DestWorkload != "" {
		dstNS := tc.DestNamespace
		if dstNS == "" {
			dstNS = ns
		}
		if _, dErr := r.findReadyPod(ctx, dstNS, fmt.Sprintf("app=%s", tc.DestWorkload)); dErr != nil {
			res.ActualResult = ActualInconclusive
			res.Passed, res.Classification = ClassifyOutcome(tc.ExpectedResult, res.ActualResult)
			res.Detail = fmt.Sprintf("Destination workload %s/%s is not Ready (%v); cannot attribute failure to NetworkPolicy.", dstNS, tc.DestWorkload, dErr)
			return res
		}
	}

	// 3. Build a strictly fresh-connection probe command (zero connection reuse)
	cmd := buildProbeCommand(tc, timeoutSec)
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+5)*time.Second)
	defer cancel()

	container := ""
	if len(srcPod.Spec.Containers) > 0 {
		container = srcPod.Spec.Containers[0].Name
	}
	stdout, stderr, execErr := r.Executor.ExecInPod(execCtx, ns, srcPod.Name, container, cmd)
	res.LatencyMS = int(time.Since(t0).Milliseconds())

	actual, detail := classifyProbeOutput(strings.ToUpper(tc.Protocol), stdout, stderr, execErr)
	res.ActualResult = actual
	res.Detail = detail
	res.Passed, res.Classification = ClassifyOutcome(tc.ExpectedResult, actual)

	// 4. Optional Hubble verdict corroboration
	if r.HubbleLookup != nil {
		if verdict, hErr := r.HubbleLookup.LatestVerdict(ctx, r.ClusterID, ns, tc.SourceWorkload, tc.Destination, tc.DestinationPort, t0.Add(-2*time.Second)); hErr == nil && verdict != "" {
			res.HubbleVerdict = verdict
		}
	}
	return res
}

func (r *Runner) findReadyPod(ctx context.Context, namespace, selector string) (*corev1.Pod, error) {
	pods, err := r.Clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		return nil, err
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				return p, nil
			}
		}
	}
	return nil, fmt.Errorf("no Ready pod matching %q in namespace %q", selector, namespace)
}

func buildProbeCommand(tc TestCase, timeoutSec int) []string {
	proto := strings.ToUpper(tc.Protocol)
	host := tc.Destination
	port := strconv.Itoa(int(tc.DestinationPort))
	tStr := strconv.Itoa(timeoutSec)

	switch proto {
	case "HTTP":
		path := tc.HTTPPath
		if path == "" {
			path = "/"
		}
		url := fmt.Sprintf("http://%s:%s%s", host, port, path)
		// Fresh HTTP request via busybox wget or curl (never pooled)
		script := fmt.Sprintf(
			`if command -v curl >/dev/null 2>&1; then curl -sS -o /dev/null -w "HTTP_STATUS=%%{http_code}\n" --max-time %s --connect-timeout %s "%s"; `+
				`elif command -v wget >/dev/null 2>&1; then wget -q -O /dev/null -T %s "%s" && echo "HTTP_STATUS=200"; `+
				`else echo "PROBE_TOOL_MISSING" >&2; exit 127; fi`,
			tStr, tStr, url, tStr, url,
		)
		return []string{"sh", "-c", script}
	case "UDP":
		// DNS / UDP probe (port 53 uses nslookup)
		if tc.DestinationPort == 53 {
			script := fmt.Sprintf(
				`if command -v nslookup >/dev/null 2>&1; then nslookup -timeout=%s kubernetes.default.svc.cluster.local "%s" >/dev/null 2>&1 && echo "UDP_OK" || (echo "DNS_FAILED" >&2; exit 1); `+
					`else echo "PROBE_TOOL_MISSING" >&2; exit 127; fi`,
				tStr, host,
			)
			return []string{"sh", "-c", script}
		}
		script := fmt.Sprintf(`nc -u -z -w %s "%s" "%s" && echo "UDP_OK"`, tStr, host, port)
		return []string{"sh", "-c", script}
	default:
		// TCP fresh-connection probe using nc (busybox/netcat) or bash /dev/tcp
		script := fmt.Sprintf(
			`if command -v nc >/dev/null 2>&1; then nc -z -w %s "%s" "%s" && echo "TCP_OK"; `+
				`elif command -v wget >/dev/null 2>&1; then wget -q --spider -T %s "http://%s:%s/" 2>&1 && echo "TCP_OK"; `+
				`else echo "PROBE_TOOL_MISSING" >&2; exit 127; fi`,
			tStr, host, port, tStr, host, port,
		)
		return []string{"sh", "-c", script}
	}
}

func classifyProbeOutput(proto, stdout, stderr string, execErr error) (ActualResult, string) {
	combined := strings.TrimSpace(stdout + " " + stderr)
	lower := strings.ToLower(combined)

	if strings.Contains(combined, "PROBE_TOOL_MISSING") {
		return ActualError, "Required probe utility (nc/curl/wget/nslookup) not installed in workload container."
	}

	if execErr == nil {
		if proto == "HTTP" && strings.Contains(stdout, "HTTP_STATUS=") {
			statusPart := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(stdout), "HTTP_STATUS="))
			if strings.HasPrefix(statusPart, "2") || strings.HasPrefix(statusPart, "3") {
				return ActualAllowed, fmt.Sprintf("HTTP %s received over fresh connection", statusPart)
			}
			// App returned 4xx/5xx -> network connection succeeded!
			return ActualAllowed, fmt.Sprintf("Network allowed (application returned HTTP %s)", statusPart)
		}
		return ActualAllowed, fmt.Sprintf("%s connection succeeded (%s)", proto, strings.TrimSpace(stdout))
	}

	// Distinguish DNS resolution failure (when not testing DNS port 53) from policy denial!
	if proto != "UDP" && (strings.Contains(lower, "bad address") || strings.Contains(lower, "could not resolve host") || strings.Contains(lower, "name does not resolve") || strings.Contains(lower, "try again")) {
		return ActualInconclusive, fmt.Sprintf("DNS resolution failed before connecting (%s); check CoreDNS egress rule separately", combined)
	}

	// Timeout or connection refused/reset on a Ready destination indicates policy drop / denial
	if strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "connection refused") || strings.Contains(lower, "no route") ||
		strings.Contains(lower, "dns_failed") || strings.Contains(lower, "exit status 1") ||
		strings.Contains(lower, "exit status 28") || strings.Contains(lower, "exit status 7") {
		return ActualDenied, fmt.Sprintf("Connection blocked/timed out (%s)", combined)
	}

	return ActualError, fmt.Sprintf("Probe execution error: %v (%s)", execErr, combined)
}

// RunHTTPAppWorkflow executes a multi-request functional test against an application HTTP endpoint
// from inside a designated client workload Pod (e.g. web or test-client) and reports success/failure & latency.
func (r *Runner) RunHTTPAppWorkflow(
	ctx context.Context,
	namespace, sourceSelector, targetName, baseURL string,
	paths []string,
	requestsPerPath int,
) *AppTestResult {
	res := &AppTestResult{
		TargetName: targetName,
		ExecutedAt: time.Now().UTC(),
	}
	if requestsPerPath <= 0 {
		requestsPerPath = 5
	}
	if r.Clientset == nil || r.Executor == nil {
		res.Status = "skipped"
		res.ErrorMessage = "Kubernetes executor unavailable"
		return res
	}
	srcPod, err := r.findReadyPod(ctx, namespace, sourceSelector)
	if err != nil {
		res.Status = "error"
		res.ErrorMessage = fmt.Sprintf("App test client pod not ready: %v", err)
		return res
	}
	res.SourcePod = srcPod.Name
	container := ""
	if len(srcPod.Spec.Containers) > 0 {
		container = srcPod.Spec.Containers[0].Name
	}

	var allLatencies []int
	for _, path := range paths {
		ep := AppEndpointResult{Path: path, Method: "GET", Requests: requestsPerPath}
		var epLatSum int
		for i := 0; i < requestsPerPath; i++ {
			t0 := time.Now()
			fullURL := strings.TrimRight(baseURL, "/") + path
			script := fmt.Sprintf(
				`if command -v wget >/dev/null 2>&1; then wget -q -O /dev/null -T 4 "%s" && echo "OK=200" || echo "FAIL=0"; `+
					`elif command -v curl >/dev/null 2>&1; then curl -sS -o /dev/null -w "OK=%%{http_code}\n" --max-time 4 "%s" || echo "FAIL=0"; `+
					`else echo "NO_TOOL"; exit 127; fi`,
				fullURL, fullURL,
			)
			execCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			stdout, stderr, execErr := r.Executor.ExecInPod(execCtx, namespace, srcPod.Name, container, []string{"sh", "-c", script})
			cancel()
			lat := int(time.Since(t0).Milliseconds())
			allLatencies = append(allLatencies, lat)
			epLatSum += lat
			res.TotalRequests++

			if execErr == nil && strings.Contains(stdout, "OK=2") {
				ep.Succeeded++
				ep.LastStatus = 200
				res.SuccessfulRequests++
			} else {
				ep.Failed++
				res.FailedRequests++
				if ep.ErrorSample == "" {
					ep.ErrorSample = strings.TrimSpace(stdout + " " + stderr)
				}
			}
		}
		if ep.Requests > 0 {
			ep.AvgLatency = epLatSum / ep.Requests
		}
		res.Endpoints = append(res.Endpoints, ep)
	}

	if res.TotalRequests > 0 {
		res.FailureRatePct = round4(float64(res.FailedRequests) * 100.0 / float64(res.TotalRequests))
		sort.Ints(allLatencies)
		sum := 0
		for _, l := range allLatencies {
			sum += l
		}
		res.AvgLatencyMS = sum / len(allLatencies)
		p95Idx := int(float64(len(allLatencies)-1) * 0.95)
		res.P95LatencyMS = allLatencies[p95Idx]
	}

	if res.FailedRequests == 0 && res.TotalRequests > 0 {
		res.Status = "passed"
	} else {
		res.Status = "failed"
	}
	return res
}
