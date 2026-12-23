// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !nok8s

package policyfilter

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/metrics/policyfiltermetrics"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/podhelpers"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Periodic reconciliation of pod container registration.
//
// Pod events can race with container cgroup creation: when the updatePodHandler
// runs, the container cgroup directory might not be visible yet, so
// findCgroupID fails and the container is only logged ("failed to find cgroup
// id. Skipping container."). Such containers were previously retried only by
// the informer resync (~10h by default), leaving a long window where the
// container events are not audited by tracing policies with pod selectors.
//
// The reconcile loop re-processes every pod from the informer store through
// the regular UpdatePod path (idempotent: already registered containers are
// skipped by containerExists). It runs with three guards:
//
//  1. deletion-race guard: before processing a pod, and while holding state.mu
//     (the same critical section as UpdatePod), the pod is re-fetched from the
//     informer store and skipped unless it is still present with a matching
//     UID and no DeletionTimestamp. Otherwise a reconcile round could
//     re-create the state of a pod whose delete handler already ran, and the
//     resulting zombie entry would never be cleaned up (deleted pods never
//     trigger another resync).
//
//  2. fs-traversal guard: a failing findCgroupID does two full cgroup tree
//     walks under the fsscan global lock. The guard lives in addPodContainers
//     at the findCgroupID call site (common entry for the reconcile ticker and
//     informer resync replays): per window (the reconcile interval) at most
//     FailureBudget failing containers are processed, the rest is deferred to
//     the next window, and a container with BackoffThreshold consecutive
//     failures is backed off on an exponential ladder (BackoffLadder, capped
//     at BackoffDuration) and retried by the fast retry tick (RetryInterval).
//
//  3. log guard: the "failed to find cgroup id" WARN is deduplicated per
//     container so that reconcile rounds and resync replays do not flood the
//     logs every interval.
//
// In addition to the full reconcile round ticker (Interval), the loop runs a
// fast retry ticker (RetryInterval): it reprocesses only the containers whose
// findCgroupID failed and whose backoff expired, so the seconds-wide race
// between the pod event and the container cgroup creation is closed without
// waiting for the next round.

const (
	// DefaultReconcileInterval is the default period between reconcile rounds.
	DefaultReconcileInterval = 5 * time.Minute
	// defaultFailureBudget is the maximum number of failing containers
	// processed per reconcile interval window.
	defaultFailureBudget = 20
	// defaultBackoffThreshold is the number of consecutive findCgroupID
	// failures after which a container is put into backoff.
	defaultBackoffThreshold = 3
	// defaultBackoffDuration is how long a container stays in backoff.
	defaultBackoffDuration = 30 * time.Minute
	// defaultRetryInterval is the period of the fast retry tick that
	// reprocesses the failed containers whose backoff expired.
	defaultRetryInterval = 5 * time.Second
	// defaultWarnInterval is the per-container dedup window for the
	// "failed to find cgroup id" WARN.
	defaultWarnInterval = 30 * time.Minute
)

// defaultBackoffLadder is the exponential backoff ladder applied to a
// container that reached the consecutive failure threshold: the first
// backoff is short (the cgroup of a freshly started container is usually
// visible within seconds) and each further consecutive failure moves one
// step up, capped at defaultBackoffDuration.
var defaultBackoffLadder = []time.Duration{
	30 * time.Second,
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
}

// ReconcileConfig configures the reconcile loop and the fs-traversal guard.
type ReconcileConfig struct {
	// Interval is the period between reconcile rounds. It is also the window
	// over which the fs-traversal failure budget is accounted.
	Interval time.Duration
	// FailureBudget is the maximum number of failing containers processed per
	// Interval window (shared between the reconcile ticker and informer
	// resync replays via the addPodContainers common entry).
	FailureBudget int
	// BackoffThreshold is the number of consecutive findCgroupID failures
	// after which a container is backed off.
	BackoffThreshold int
	// BackoffDuration is how long a container stays in backoff.
	BackoffDuration time.Duration
	// BackoffLadder is the exponential backoff ladder: entry i is the backoff
	// after BackoffThreshold+i consecutive failures (the last entry repeats,
	// clamped by BackoffDuration). An empty ladder means the constant
	// BackoffDuration.
	BackoffLadder []time.Duration
	// RetryInterval is the period of the fast retry tick that reprocesses the
	// failed containers whose backoff expired.
	RetryInterval time.Duration
	// WarnInterval is the per-container dedup window for the cgroup lookup
	// failure WARN.
	WarnInterval time.Duration
}

// DefaultReconcileConfig returns the default reconcile configuration.
func DefaultReconcileConfig() ReconcileConfig {
	return ReconcileConfig{
		Interval:         DefaultReconcileInterval,
		FailureBudget:    defaultFailureBudget,
		BackoffThreshold: defaultBackoffThreshold,
		BackoffDuration:  defaultBackoffDuration,
		BackoffLadder:    defaultBackoffLadder,
		RetryInterval:    defaultRetryInterval,
		WarnInterval:     defaultWarnInterval,
	}
}

// reconcileConfigFromOption returns the reconcile configuration, with the
// interval overridden by the policy-filter-reconcile-interval flag when set.
func reconcileConfigFromOption() ReconcileConfig {
	cfg := DefaultReconcileConfig()
	if iv := option.Config.PolicyFilterReconcileInterval; iv > 0 {
		cfg.Interval = iv
	}
	return cfg
}

// PodSource provides read access to the pod informer store for the reconcile
// loop. pkg/manager implements it on top of the pod informer.
type PodSource interface {
	// ListPods returns all pods currently present in the informer store.
	ListPods() []*v1.Pod
	// GetPodByUID returns the pod with the given UID currently present in the
	// informer store, or nil if the pod is not (or no longer) present.
	GetPodByUID(podUID types.UID) *v1.Pod
}

// ReconcileStarter is an optional State extension implemented by the
// k8s-backed state: it starts the periodic reconcile loop. The disabled state
// and the test doubles do not implement it, so callers must type-assert.
type ReconcileStarter interface {
	// StartReconcile starts a background goroutine that periodically
	// re-processes all pods from the informer store. It returns once the
	// loop is started; the loop stops when ctx is cancelled.
	StartReconcile(ctx context.Context, src PodSource)
}

// cgFindState is the per-container bookkeeping of the fs-traversal guard.
type cgFindState struct {
	consecutive  int
	lastFailure  time.Time
	backoffUntil time.Time
}

// cgFindTracker implements the fs-traversal guard (guard 2) and the per
// container WARN dedup (guard 3) at the addPodContainers findCgroupID call
// site. Accounting uses its own lightweight lock and never takes state.mu:
// calls are serialized anyway because addPodContainers runs with state.mu
// held, but the tracker must stay lock-independent so it can also be unit
// tested in isolation.
type cgFindTracker struct {
	mu  sync.Mutex
	now func() time.Time

	cfg ReconcileConfig

	// budget accounting for the current window
	budget    int
	windowEnd time.Time

	failures map[string]*cgFindState
	lastWarn map[string]time.Time
	// deferredNow holds the containers deferred by the failure budget in the
	// current window; it is cleared when the window rolls over. The gauge
	// tetragon_policyfilter_reconcile_deferred_containers reports its size.
	deferredNow map[string]bool

	// counters, mainly for tests
	attempts int
	deferred int
}

func newCgFindTracker(cfg ReconcileConfig) *cgFindTracker {
	return &cgFindTracker{
		now:         time.Now,
		cfg:         cfg,
		budget:      cfg.FailureBudget,
		failures:    make(map[string]*cgFindState),
		lastWarn:    make(map[string]time.Time),
		deferredNow: make(map[string]bool),
	}
}

func cgFindKey(podID PodID, containerID string) string {
	return fmt.Sprintf("%s/%s", podID, containerID)
}

// refillLocked rolls the failure budget window if the previous window elapsed.
// It must be called with t.mu held.
func (t *cgFindTracker) refillLocked(now time.Time) {
	if t.windowEnd.IsZero() {
		t.windowEnd = now.Add(t.cfg.Interval)
		return
	}
	if now.Sub(t.windowEnd) >= 0 {
		t.budget = t.cfg.FailureBudget
		t.windowEnd = now.Add(t.cfg.Interval)
		// deferrals are accounted per window: the deferred containers are
		// retried (or re-deferred) in the new window
		t.deferredNow = make(map[string]bool)
	}
}

// canAttempt reports whether a findCgroupID call for the given container may
// proceed now. Containers in backoff, and containers beyond the failure
// budget of the current window, are deferred (returns false) so that
// persistent failures cannot turn the cgroup tree walks into a recurring
// stall of the pod event path.
func (t *cgFindTracker) canAttempt(podID PodID, containerID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	t.refillLocked(now)

	key := cgFindKey(podID, containerID)
	if st, ok := t.failures[key]; ok && now.Before(st.backoffUntil) {
		return false
	}
	if t.budget <= 0 {
		t.deferred++
		t.deferredNow[key] = true
		return false
	}
	t.attempts++
	return true
}

// recordFailure accounts a failed findCgroupID call: it consumes one unit of
// the current window budget and puts the container into backoff once it
// reached the consecutive failure threshold.
func (t *cgFindTracker) recordFailure(podID PodID, containerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	t.refillLocked(now)
	if t.budget > 0 {
		t.budget--
	}

	key := cgFindKey(podID, containerID)
	st := t.failures[key]
	if st == nil {
		st = &cgFindState{}
		t.failures[key] = st
	}
	st.consecutive++
	st.lastFailure = now
	if st.consecutive >= t.cfg.BackoffThreshold {
		st.backoffUntil = now.Add(t.backoffDurationLocked(st.consecutive))
	}
}

// backoffDurationLocked returns the backoff to apply after the given number
// of consecutive failures: the exponential BackoffLadder entry at level
// (consecutive - BackoffThreshold), the last entry repeating, clamped by
// BackoffDuration. An empty ladder falls back to the constant BackoffDuration.
// It must be called with t.mu held.
func (t *cgFindTracker) backoffDurationLocked(consecutive int) time.Duration {
	if len(t.cfg.BackoffLadder) == 0 {
		return t.cfg.BackoffDuration
	}
	level := consecutive - t.cfg.BackoffThreshold
	if level < 0 {
		level = 0
	}
	if level >= len(t.cfg.BackoffLadder) {
		level = len(t.cfg.BackoffLadder) - 1
	}
	d := t.cfg.BackoffLadder[level]
	if d > t.cfg.BackoffDuration {
		d = t.cfg.BackoffDuration
	}
	return d
}

// recordSuccess resets the bookkeeping of a container whose findCgroupID
// call succeeded.
func (t *cgFindTracker) recordSuccess(podID PodID, containerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	key := cgFindKey(podID, containerID)
	if _, ok := t.failures[key]; ok {
		// the container had a recorded failure: this success repaired it
		// through a retry, make it observable
		policyfiltermetrics.ReconcileReregistrationsInc()
	}
	delete(t.failures, key)
	delete(t.lastWarn, key)
}

// allowWarn reports whether the "failed to find cgroup id" WARN should be
// logged for the given container (guard 3: per container dedup over
// WarnInterval). It records the WARN time when it returns true.
func (t *cgFindTracker) allowWarn(podID PodID, containerID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	key := cgFindKey(podID, containerID)
	if last, ok := t.lastWarn[key]; ok && now.Sub(last) < t.cfg.WarnInterval {
		return false
	}
	t.lastWarn[key] = now
	return true
}

// failureCount returns the number of containers with recorded failures.
func (t *cgFindTracker) failureCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.failures)
}

// backoffCount returns the number of containers currently in backoff.
func (t *cgFindTracker) backoffCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	n := 0
	for _, st := range t.failures {
		if now.Before(st.backoffUntil) {
			n++
		}
	}
	return n
}

// deferredCount returns the number of containers deferred by the failure
// budget in the current window (the deferred containers gauge).
func (t *cgFindTracker) deferredCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.deferredNow)
}

// retryTarget identifies a failed container due for a fast retry.
type retryTarget struct {
	podID       PodID
	containerID string
}

// dueRetries returns the containers with a recorded findCgroupID failure whose
// backoff expired (or that never entered backoff), i.e. the containers the
// fast retry tick should reprocess. The returned list is a snapshot: the
// tracker lock is released before the callers process the pods.
func (t *cgFindTracker) dueRetries() []retryTarget {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	targets := make([]retryTarget, 0, len(t.failures))
	for key, st := range t.failures {
		if now.Before(st.backoffUntil) {
			continue
		}
		podIDStr, containerID, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		podID, err := uuid.Parse(podIDStr)
		if err != nil {
			continue
		}
		targets = append(targets, retryTarget{podID: PodID(podID), containerID: containerID})
	}
	return targets
}

// prune drops stale bookkeeping (containers whose pods are long gone) so the
// tracker maps do not grow with pod churn.
func (t *cgFindTracker) prune() {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	maxAge := 2 * t.cfg.BackoffDuration
	for key, st := range t.failures {
		if now.Sub(st.lastFailure) > maxAge {
			delete(t.failures, key)
		}
	}
	for key, last := range t.lastWarn {
		if now.Sub(last) > t.cfg.WarnInterval {
			delete(t.lastWarn, key)
		}
	}
}

// StartReconcile starts the periodic reconcile loop. See the file comment for
// the design and the guards.
func (m *state) StartReconcile(ctx context.Context, src PodSource) {
	m.mu.Lock()
	m.reconcileCfg = reconcileConfigFromOption()
	m.mu.Unlock()

	if m.reconcileCfg.Interval <= 0 {
		m.log.Info("policyfilter reconcile: disabled (interval <= 0)")
		return
	}

	m.log.Info("policyfilter reconcile: starting periodic reconcile",
		"interval", m.reconcileCfg.Interval,
		"failure-budget", m.reconcileCfg.FailureBudget,
		"backoff-threshold", m.reconcileCfg.BackoffThreshold,
		"backoff-duration", m.reconcileCfg.BackoffDuration,
		"backoff-ladder", m.reconcileCfg.BackoffLadder,
		"retry-interval", m.reconcileCfg.RetryInterval)
	go m.reconcileLoop(ctx, src)
}

func (m *state) reconcileLoop(ctx context.Context, src PodSource) {
	ticker := time.NewTicker(m.reconcileCfg.Interval)
	defer ticker.Stop()

	retryInterval := m.reconcileCfg.RetryInterval
	if retryInterval <= 0 {
		retryInterval = defaultRetryInterval
	}
	retryTicker := time.NewTicker(retryInterval)
	defer retryTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.log.Info("policyfilter reconcile: stopping (context cancelled)")
			return
		case <-ticker.C:
			m.reconcileRound(ctx, src)
		case <-retryTicker.C:
			m.reconcileDueRetries(ctx, src)
		}
	}
}

// reconcileDueRetries is the fast retry tick: it reprocesses only the
// containers with a recorded findCgroupID failure whose backoff expired. The
// race the retries repair is seconds-wide (the container cgroup appears
// shortly after the pod event), so waiting for the next full reconcile round
// would leave a multi-minute gap. Retries go through the regular
// reconcilePodHandler (same state.mu critical section, same deletion-race
// guard) and through the addPodContainers canAttempt gate (same failure
// budget and backoff accounting), so a burst of retries cannot turn into
// unbounded cgroup tree walks.
func (m *state) reconcileDueRetries(ctx context.Context, src PodSource) {
	for _, tgt := range m.cgFindTracker.dueRetries() {
		if ctx.Err() != nil {
			return
		}
		pod := src.GetPodByUID(types.UID(tgt.podID.String()))
		if pod == nil {
			// the pod is gone from the informer store: the tracker entry is
			// pruned by the next reconcile round
			continue
		}
		if err := m.reconcilePodHandler(pod, src); err != nil {
			m.log.Warn("policyfilter, reconcile: retry UpdatePod failed",
				logfields.Error, err,
				"pod-id", tgt.podID,
				"container-id", tgt.containerID)
		}
	}
}

// reconcileRound re-processes every pod from the informer store once. Pods
// are processed one by one, each acquiring and releasing state.mu
// independently: the round never holds state.mu across pods, so concurrent
// pod event handlers interleave normally.
func (m *state) reconcileRound(ctx context.Context, src PodSource) {
	failuresBefore := m.cgFindTracker.failureCount()

	pods := src.ListPods()
	roundFailed := false
	for _, pod := range pods {
		if ctx.Err() != nil {
			return
		}
		if err := m.reconcilePodHandler(pod, src); err != nil {
			roundFailed = true
		}
	}

	// count container registration failures of this round before pruning, so
	// that pruning cannot mask real failures
	failuresAfter := m.cgFindTracker.failureCount()

	m.cgFindTracker.prune()

	if roundFailed || failuresAfter > failuresBefore {
		policyfiltermetrics.ReconcileFailuresInc()
	}
	policyfiltermetrics.ReconcileBackoffContainersSet(m.cgFindTracker.backoffCount())
	policyfiltermetrics.ReconcileDeferredContainersSet(m.cgFindTracker.deferredCount())
}

// reconcilePodHandler re-processes a single pod during a reconcile round.
//
// Deletion-race guard (guard 1): the pod is re-fetched from the informer
// store while holding state.mu, i.e. in the same critical section in which
// the update runs. If the pod was deleted (or is terminating), the update is
// skipped: otherwise, if the delete event was fully dispatched between the
// reconcile snapshot and the update, UpdatePod would re-create the pod state
// (findPod == nil -> addNewPod), and since a deleted pod never shows up in a
// later resync, the zombie entry and its cgroup ids would stay in the maps
// forever.
func (m *state) reconcilePodHandler(pod *v1.Pod, src PodSource) error {
	// fix.5: kata 沙盒整体跳过 (宿主无 cgroup scope, 永远注册不上; 见
	// updatePodHandler 注释) —— 对账也不碰它。
	if katy := pod.Spec.RuntimeClassName; katy != nil && *katy == "kata" {
		return nil
	}
	podID, err := uuid.Parse(string(pod.UID))
	if err != nil {
		m.log.Warn("policyfilter, reconcile: failed to parse pod id", logfields.Error, err, "pod-id", pod.UID)
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	live := src.GetPodByUID(pod.UID)
	if live == nil || live.UID != pod.UID || live.DeletionTimestamp != nil {
		m.Debugf("policyfilter, reconcile: pod %s deleted or terminating, skipping", podID)
		return nil
	}

	err = m.updatePodLocked(PodID(podID), live.Namespace, maps.Clone(live.Labels),
		podhelpers.PodContainersIDs(live), podhelpers.PodContainersInfo(live))
	if err != nil {
		m.log.Warn("policyfilter, reconcile: UpdatePod failed",
			logfields.Error, err,
			"pod-id", podID,
			"namespace", live.Namespace)
		return err
	}

	return nil
}
