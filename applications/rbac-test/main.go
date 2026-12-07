package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mode := strings.TrimSpace(os.Getenv("WORKER_MODE"))
	if mode == "" {
		mode = "inventory-reader"
	}
	ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ns == "" {
		ns = "argus-rbac-test"
	}
	interval := 12 * time.Second
	if raw := os.Getenv("POLL_INTERVAL_SECONDS"); raw != "" {
		if d, err := time.ParseDuration(raw + "s"); err == nil && d >= 3*time.Second {
			interval = d
		}
	}

	cfg, err := rest.InClusterConfig()
	if err != nil {
		logger.Error("failed to load in-cluster kube config", "error", err)
		os.Exit(1)
	}
	cfg.UserAgent = fmt.Sprintf("argus-rbac-test-%s/v0.1.0", mode)
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		logger.Error("failed to create kubernetes clientset", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("starting controlled RBAC test worker", "mode", mode, "namespace", ns, "interval", interval.String())

	// Start a lightweight watch for modes that require watch semantics
	if mode == "inventory-reader" || mode == "pod-observer" {
		go runWatchLoop(ctx, logger, clientset, mode, ns)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	runOnce(ctx, logger, clientset, mode, ns)
	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down worker", "mode", mode)
			return
		case <-ticker.C:
			runOnce(ctx, logger, clientset, mode, ns)
		}
	}
}

func runWatchLoop(ctx context.Context, logger *slog.Logger, cs *kubernetes.Clientset, mode, ns string) {
	for {
		if ctx.Err() != nil {
			return
		}
		var err error
		timeout := int64(60)
		if mode == "inventory-reader" {
			w, wErr := cs.CoreV1().ConfigMaps(ns).Watch(ctx, metav1.ListOptions{TimeoutSeconds: &timeout})
			if wErr != nil {
				err = wErr
			} else {
				for range w.ResultChan() {
				}
				w.Stop()
			}
		} else {
			w, wErr := cs.CoreV1().Pods(ns).Watch(ctx, metav1.ListOptions{TimeoutSeconds: &timeout})
			if wErr != nil {
				err = wErr
			} else {
				for range w.ResultChan() {
				}
				w.Stop()
			}
		}
		if err != nil {
			logger.Warn("watch ended with error", "mode", mode, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func runOnce(ctx context.Context, logger *slog.Logger, cs *kubernetes.Clientset, mode, ns string) {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	switch mode {
	case "inventory-reader":
		cms, err := cs.CoreV1().ConfigMaps(ns).List(reqCtx, metav1.ListOptions{})
		logger.Info("list configmaps", "count", lenSafeCM(cms), "err", errStr(err))
		_, err = cs.CoreV1().ConfigMaps(ns).Get(reqCtx, "argus-test-inventory", metav1.GetOptions{})
		logger.Info("get configmap argus-test-inventory", "err", errStr(err))
		// Scenario D: intentional denied request on disposable non-existent resource (never granted!)
		if strings.ToLower(os.Getenv("ENABLE_DENIED_PROBE")) == "true" {
			dErr := cs.CoreV1().ConfigMaps(ns).Delete(reqCtx, "argus-disposable-probe", metav1.DeleteOptions{})
			logger.Info("denied probe delete configmap", "err", errStr(dErr))
		}

	case "pod-observer":
		pods, err := cs.CoreV1().Pods(ns).List(reqCtx, metav1.ListOptions{})
		logger.Info("list pods", "count", lenSafePod(pods), "err", errStr(err))
		if pods != nil && len(pods.Items) > 0 {
			name := pods.Items[0].Name
			_, err = cs.CoreV1().Pods(ns).Get(reqCtx, name, metav1.GetOptions{})
			logger.Info("get pod", "pod", name, "err", errStr(err))
		}

	case "config-writer":
		target := os.Getenv("TARGET_CONFIGMAP")
		if target == "" {
			target = "argus-test-target"
		}
		_, err := cs.CoreV1().ConfigMaps(ns).Get(reqCtx, target, metav1.GetOptions{})
		logger.Info("get target configmap", "target", target, "err", errStr(err))
		patch := fmt.Sprintf(`{"data":{"last_heartbeat":"%s"}}`, time.Now().UTC().Format(time.RFC3339))
		_, err = cs.CoreV1().ConfigMaps(ns).Patch(reqCtx, target, types.MergePatchType, []byte(patch), metav1.PatchOptions{})
		logger.Info("patch target configmap", "target", target, "err", errStr(err))

	case "rare-worker":
		cms, err := cs.CoreV1().ConfigMaps(ns).List(reqCtx, metav1.ListOptions{})
		logger.Info("rare-worker list configmaps", "count", lenSafeCM(cms), "err", errStr(err))
		_, err = cs.CoreV1().ConfigMaps(ns).Get(reqCtx, "argus-test-inventory", metav1.GetOptions{})
		logger.Info("rare-worker get configmap", "err", errStr(err))
		// Scenario C & H: conditional rare permission (create events) disabled by default
		if strings.ToLower(os.Getenv("RARE_EVENT_ENABLED")) == "true" {
			ev := &corev1.Event{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: "argus-rare-worker-",
					Namespace:    ns,
				},
				InvolvedObject: corev1.ObjectReference{
					Kind:      "ConfigMap",
					Namespace: ns,
					Name:      "argus-test-inventory",
				},
				Reason:  "RareDiagnosticCheck",
				Message: "Controlled Argus RBAC Scenario C/H rare event emitted",
				Type:    corev1.EventTypeNormal,
			}
			_, err = cs.CoreV1().Events(ns).Create(reqCtx, ev, metav1.CreateOptions{})
			logger.Info("rare-worker create event", "err", errStr(err))
		}

	case "shared-worker-a":
		cms, err := cs.CoreV1().ConfigMaps(ns).List(reqCtx, metav1.ListOptions{})
		logger.Info("shared-worker-a list configmaps", "count", lenSafeCM(cms), "err", errStr(err))

	case "shared-worker-b":
		svcs, err := cs.CoreV1().Services(ns).List(reqCtx, metav1.ListOptions{})
		count := 0
		if svcs != nil {
			count = len(svcs.Items)
		}
		logger.Info("shared-worker-b list services", "count", count, "err", errStr(err))
	}
}

func lenSafeCM(list *corev1.ConfigMapList) int {
	if list == nil {
		return 0
	}
	return len(list.Items)
}

func lenSafePod(list *corev1.PodList) int {
	if list == nil {
		return 0
	}
	return len(list.Items)
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
