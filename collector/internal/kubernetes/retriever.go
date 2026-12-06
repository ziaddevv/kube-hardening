package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"

	"github.com/kube-hardening/collector/internal/models"
	"github.com/kube-hardening/collector/internal/output"
)

// Options configures the Kubernetes configuration retriever.
type Options struct {
	ClusterID                string
	Namespaces               []string
	ResyncPeriod             time.Duration
	IncludeConfigMapMetadata bool
	SnapshotDebounce         time.Duration
	Logger                   *slog.Logger
}

// RetrieverStats summarizes runtime inventory and watch activity.
type RetrieverStats struct {
	Synced              bool
	DiscoveredResources []string
	SkippedOptionalCRDs []string
	SnapshotEvents      uint64
	AddedEvents         uint64
	ModifiedEvents      uint64
	DeletedEvents       uint64
	WatchErrors         uint64
}

type watchedResource struct {
	spec     ResourceSpec
	informer informers.GenericInformer
}

// Retriever discovers supported Kubernetes and Cilium resources, builds an
// initial synchronized snapshot, and watches live resource mutations.
type Retriever struct {
	opts      Options
	dynClient dynamic.Interface
	disco     discovery.DiscoveryInterface
	sink      output.Sink
	logger    *slog.Logger

	nsFilter map[string]struct{}

	mu              sync.RWMutex
	synced          bool
	discoveredKeys  []string
	skippedOptional []string
	watched         []watchedResource
	resyncTrigger   chan struct{}

	snapshotEvents atomic.Uint64
	addedEvents    atomic.Uint64
	modifiedEvents atomic.Uint64
	deletedEvents  atomic.Uint64
	watchErrors    atomic.Uint64
}

// NewRetriever constructs a Retriever backed by the given dynamic and discovery clients.
func NewRetriever(
	opts Options,
	dynClient dynamic.Interface,
	disco discovery.DiscoveryInterface,
	sink output.Sink,
) (*Retriever, error) {
	if dynClient == nil {
		return nil, errors.New("dynamic kubernetes client must not be nil")
	}
	if disco == nil {
		return nil, errors.New("discovery kubernetes client must not be nil")
	}
	if sink == nil {
		return nil, errors.New("output sink must not be nil")
	}
	if opts.ClusterID == "" {
		opts.ClusterID = "unknown"
	}
	if opts.ResyncPeriod <= 0 {
		opts.ResyncPeriod = 5 * time.Minute
	}
	if opts.SnapshotDebounce <= 0 {
		opts.SnapshotDebounce = 1 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	var nsFilter map[string]struct{}
	if len(opts.Namespaces) > 0 {
		nsFilter = make(map[string]struct{}, len(opts.Namespaces))
		for _, ns := range opts.Namespaces {
			if trimmed := strings.TrimSpace(ns); trimmed != "" {
				nsFilter[trimmed] = struct{}{}
			}
		}
	}

	return &Retriever{
		opts:          opts,
		dynClient:     dynClient,
		disco:         disco,
		sink:          sink,
		logger:        opts.Logger,
		nsFilter:      nsFilter,
		resyncTrigger: make(chan struct{}, 1),
	}, nil
}

// TriggerResync requests an immediate fresh ResourceSnapshot write from the
// synchronized informer cache (for example, after a transient DB outage).
func (r *Retriever) TriggerResync() {
	if !r.isSynced() {
		return
	}
	select {
	case r.resyncTrigger <- struct{}{}:
	default:
	}
}

// Run discovers resources, synchronizes informer caches, publishes the initial
// snapshot, and continuously watches for Added, Modified, and Deleted events
// until ctx is canceled.
func (r *Retriever) Run(ctx context.Context) error {
	discovered, skippedOptional, err := DiscoverResources(r.disco, r.opts.IncludeConfigMapMetadata, r.logger)
	if err != nil {
		return fmt.Errorf("discover kubernetes resources: %w", err)
	}

	r.logger.Info("discovered Kubernetes API resources",
		"discovered_count", len(discovered),
		"skipped_optional_crds", skippedOptional,
	)

	// When filtering to a single namespace, scope namespaced informers directly
	// at the API server while keeping cluster-scoped informers cluster-wide.
	clusterFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(
		r.dynClient,
		r.opts.ResyncPeriod,
		"",
		nil,
	)
	var nsFactory dynamicinformer.DynamicSharedInformerFactory
	if len(r.nsFilter) == 1 {
		for singleNS := range r.nsFilter {
			nsFactory = dynamicinformer.NewFilteredDynamicSharedInformerFactory(
				r.dynClient,
				r.opts.ResyncPeriod,
				singleNS,
				nil,
			)
		}
	} else {
		nsFactory = clusterFactory
	}

	snapshotTrigger := make(chan struct{}, 1)
	triggerSnapshot := func() {
		select {
		case snapshotTrigger <- struct{}{}:
		default:
		}
	}

	watched := make([]watchedResource, 0, len(discovered))
	discoveredKeys := make([]string, 0, len(discovered))
	cacheSyncFuncs := make([]cache.InformerSynced, 0, len(discovered))

	for _, spec := range discovered {
		specCopy := spec
		factory := clusterFactory
		if specCopy.Namespaced {
			factory = nsFactory
		}
		genericInf := factory.ForResource(specCopy.GVR)
		inf := genericInf.Informer()

		_ = inf.SetWatchErrorHandler(func(_ *cache.Reflector, watchErr error) {
			if ctx.Err() != nil {
				return
			}
			count := r.watchErrors.Add(1)
			r.logger.Warn("kubernetes watch error; informer reflector will retry/resync",
				"resource", specCopy.Key(),
				"watch_errors", count,
				"error", watchErr,
			)
		})

		_, err = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				if !r.isSynced() {
					return
				}
				r.handleWatchEvent(ctx, models.ResourceEventAdded, specCopy, obj)
				triggerSnapshot()
			},
			UpdateFunc: func(oldObj, newObj any) {
				if !r.isSynced() {
					return
				}
				oldU, okOld := toUnstructured(oldObj)
				newU, okNew := toUnstructured(newObj)
				if !okNew {
					return
				}
				// Skip periodic resync notifications where the object did not change.
				if okOld && oldU.GetResourceVersion() == newU.GetResourceVersion() {
					return
				}
				r.handleWatchEvent(ctx, models.ResourceEventModified, specCopy, newU)
				triggerSnapshot()
			},
			DeleteFunc: func(obj any) {
				if !r.isSynced() {
					return
				}
				r.handleWatchEvent(ctx, models.ResourceEventDeleted, specCopy, obj)
				triggerSnapshot()
			},
		})
		if err != nil {
			return fmt.Errorf("register event handler for %s: %w", specCopy.Key(), err)
		}

		watched = append(watched, watchedResource{spec: specCopy, informer: genericInf})
		discoveredKeys = append(discoveredKeys, specCopy.Key())
		cacheSyncFuncs = append(cacheSyncFuncs, inf.HasSynced)
	}

	r.mu.Lock()
	r.watched = watched
	r.discoveredKeys = discoveredKeys
	r.skippedOptional = skippedOptional
	r.mu.Unlock()

	clusterFactory.Start(ctx.Done())
	if nsFactory != clusterFactory {
		nsFactory.Start(ctx.Done())
	}

	r.logger.Info("waiting for Kubernetes informer caches to synchronize...")
	if !cache.WaitForCacheSync(ctx.Done(), cacheSyncFuncs...) {
		if ctx.Err() != nil {
			r.logger.Info("stopped before Kubernetes informer cache synchronization completed")
			return nil
		}
		return errors.New("failed to synchronize Kubernetes informer caches")
	}

	// Publish initial synchronized snapshot and transition to live watch streaming.
	if err := r.publishInitialSnapshot(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("publish initial kubernetes snapshot: %w", err)
	}

	r.mu.Lock()
	r.synced = true
	r.mu.Unlock()

	r.logger.Info("Kubernetes configuration retriever synchronized and watching for live changes",
		"discovered_resources", len(discoveredKeys),
		"snapshot_events", r.snapshotEvents.Load(),
	)

	// Debounced snapshot writer loop keeps resource-snapshot.json fresh without
	// rewriting the file on every single burst event.
	var debounceTimer *time.Timer
	var timerCh <-chan time.Time
	dirty := false

	for {
		select {
		case <-ctx.Done():
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			if dirty {
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = r.writeCurrentSnapshot(flushCtx)
				cancel()
			}
			return nil

		case <-snapshotTrigger:
			dirty = true
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(r.opts.SnapshotDebounce)
				timerCh = debounceTimer.C
			} else {
				if !debounceTimer.Stop() {
					select {
					case <-debounceTimer.C:
					default:
					}
				}
				debounceTimer.Reset(r.opts.SnapshotDebounce)
			}

		case <-r.resyncTrigger:
			r.logger.Info("executing requested Kubernetes inventory snapshot resync")
			if err := r.writeCurrentSnapshot(ctx); err != nil && ctx.Err() == nil {
				r.logger.Error("failed writing resynced resource snapshot", "error", err)
			}

		case <-timerCh:
			dirty = false
			debounceTimer = nil
			timerCh = nil
			if err := r.writeCurrentSnapshot(ctx); err != nil && ctx.Err() == nil {
				r.logger.Error("failed updating resource snapshot", "error", err)
			}
		}
	}
}

func (r *Retriever) publishInitialSnapshot(ctx context.Context) error {
	snapshot, events, err := r.buildSnapshotAndEvents(true)
	if err != nil {
		return err
	}

	for _, evt := range events {
		if err := r.sink.PublishResourceEvent(ctx, evt); err != nil {
			return err
		}
		r.snapshotEvents.Add(1)
	}

	return r.sink.WriteResourceSnapshot(ctx, snapshot)
}

func (r *Retriever) writeCurrentSnapshot(ctx context.Context) error {
	snapshot, _, err := r.buildSnapshotAndEvents(false)
	if err != nil {
		return err
	}
	return r.sink.WriteResourceSnapshot(ctx, snapshot)
}

func (r *Retriever) buildSnapshotAndEvents(includeEvents bool) (models.ResourceSnapshot, []models.ResourceEvent, error) {
	r.mu.RLock()
	watched := append([]watchedResource(nil), r.watched...)
	discoveredKeys := append([]string(nil), r.discoveredKeys...)
	skippedOptional := append([]string(nil), r.skippedOptional...)
	r.mu.RUnlock()

	now := time.Now().UTC()
	itemsMap := make(map[string][]json.RawMessage, len(watched))
	counts := make(map[string]int, len(watched))
	var events []models.ResourceEvent

	for _, wr := range watched {
		objs, err := wr.informer.Lister().List(labels.Everything())
		if err != nil {
			return models.ResourceSnapshot{}, nil, fmt.Errorf("list cached %s: %w", wr.spec.Key(), err)
		}

		// Sort deterministically by namespace/name for reproducible snapshots.
		unstructuredList := make([]*unstructured.Unstructured, 0, len(objs))
		for _, rawObj := range objs {
			u, ok := toUnstructured(rawObj)
			if !ok {
				continue
			}
			if !r.matchesNamespace(wr.spec, u) {
				continue
			}
			unstructuredList = append(unstructuredList, u)
		}
		sort.Slice(unstructuredList, func(i, j int) bool {
			if unstructuredList[i].GetNamespace() != unstructuredList[j].GetNamespace() {
				return unstructuredList[i].GetNamespace() < unstructuredList[j].GetNamespace()
			}
			return unstructuredList[i].GetName() < unstructuredList[j].GetName()
		})

		serialized := make([]json.RawMessage, 0, len(unstructuredList))
		for _, u := range unstructuredList {
			sanitized, sanitizeErr := SanitizeObject(u)
			if sanitizeErr != nil {
				r.logger.Warn("skipping disallowed resource during snapshot",
					"resource", wr.spec.Key(),
					"name", u.GetName(),
					"error", sanitizeErr,
				)
				continue
			}
			rawJSON, marshalErr := json.Marshal(sanitized.Object)
			if marshalErr != nil {
				r.logger.Error("failed to marshal kubernetes resource", "resource", wr.spec.Key(), "error", marshalErr)
				continue
			}
			serialized = append(serialized, json.RawMessage(rawJSON))

			if includeEvents {
				events = append(events, r.buildResourceEvent(models.ResourceEventSnapshot, now, wr.spec, sanitized, rawJSON))
			}
		}

		itemsMap[wr.spec.Key()] = serialized
		counts[wr.spec.Key()] = len(serialized)
	}

	snapshot := models.ResourceSnapshot{
		SchemaVersion:       models.SchemaVersion,
		ClusterID:           r.opts.ClusterID,
		CapturedAt:          now,
		Synced:              true,
		DiscoveredResources: discoveredKeys,
		SkippedOptionalCRDs: skippedOptional,
		ResourceCounts:      counts,
		Items:               itemsMap,
	}
	return snapshot, events, nil
}

func (r *Retriever) handleWatchEvent(ctx context.Context, eventType string, spec ResourceSpec, rawObj any) {
	u, ok := toUnstructured(rawObj)
	if !ok {
		return
	}
	if !r.matchesNamespace(spec, u) {
		return
	}

	sanitized, err := SanitizeObject(u)
	if err != nil {
		r.logger.Warn("dropping disallowed resource event",
			"event_type", eventType,
			"resource", spec.Key(),
			"error", err,
		)
		return
	}

	rawJSON, err := json.Marshal(sanitized.Object)
	if err != nil {
		r.logger.Error("failed marshaling watched resource", "resource", spec.Key(), "error", err)
		return
	}

	evt := r.buildResourceEvent(eventType, time.Now().UTC(), spec, sanitized, rawJSON)
	if err := r.sink.PublishResourceEvent(ctx, evt); err != nil && ctx.Err() == nil {
		r.logger.Error("failed publishing resource watch event", "event_type", eventType, "resource", spec.Key(), "error", err)
		return
	}

	switch eventType {
	case models.ResourceEventAdded:
		r.addedEvents.Add(1)
	case models.ResourceEventModified:
		r.modifiedEvents.Add(1)
	case models.ResourceEventDeleted:
		r.deletedEvents.Add(1)
	}
}

func (r *Retriever) buildResourceEvent(
	eventType string,
	collectedAt time.Time,
	spec ResourceSpec,
	obj *unstructured.Unstructured,
	rawJSON []byte,
) models.ResourceEvent {
	apiVersion := obj.GetAPIVersion()
	if apiVersion == "" {
		apiVersion = spec.GVR.GroupVersion().String()
	}
	kind := obj.GetKind()
	if kind == "" {
		kind = spec.Kind
	}
	return models.ResourceEvent{
		SchemaVersion:   models.SchemaVersion,
		ClusterID:       r.opts.ClusterID,
		CollectedAt:     collectedAt,
		EventType:       eventType,
		APIVersion:      apiVersion,
		Kind:            kind,
		Namespace:       obj.GetNamespace(),
		Name:            obj.GetName(),
		UID:             string(obj.GetUID()),
		ResourceVersion: obj.GetResourceVersion(),
		Resource:        json.RawMessage(rawJSON),
	}
}

func (r *Retriever) matchesNamespace(spec ResourceSpec, obj *unstructured.Unstructured) bool {
	if len(r.nsFilter) == 0 {
		return true
	}
	if spec.Namespaced {
		_, ok := r.nsFilter[obj.GetNamespace()]
		return ok
	}
	if spec.Kind == "Namespace" {
		_, ok := r.nsFilter[obj.GetName()]
		return ok
	}
	// Preserve cluster-scoped infrastructure (Nodes, CiliumClusterwideNetworkPolicies).
	return true
}

func (r *Retriever) isSynced() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.synced
}

// Stats returns current retriever statistics.
func (r *Retriever) Stats() RetrieverStats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return RetrieverStats{
		Synced:              r.synced,
		DiscoveredResources: append([]string(nil), r.discoveredKeys...),
		SkippedOptionalCRDs: append([]string(nil), r.skippedOptional...),
		SnapshotEvents:      r.snapshotEvents.Load(),
		AddedEvents:         r.addedEvents.Load(),
		ModifiedEvents:      r.modifiedEvents.Load(),
		DeletedEvents:       r.deletedEvents.Load(),
		WatchErrors:         r.watchErrors.Load(),
	}
}

func toUnstructured(obj any) (*unstructured.Unstructured, bool) {
	switch t := obj.(type) {
	case *unstructured.Unstructured:
		return t, true
	case cache.DeletedFinalStateUnknown:
		u, ok := t.Obj.(*unstructured.Unstructured)
		return u, ok
	default:
		return nil, false
	}
}
