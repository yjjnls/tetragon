// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !nok8s

package policyfilter

import (
	"context"
	"fmt"
	"maps"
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
//     failures is backed off for BackoffDuration.
//
//  3. log guard: the "failed to find cgroup id" WARN is deduplicated per
//     container so that reconcile rounds and resync replays do not flood the
//     logs every interval.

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
	// defaultWarnInterval is the per-container dedup window for the
	// "failed to find cgroup id" WARN.
	defaultWarnInterval = 30 * time.Minute
)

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

	// counters, mainly for tests
	attempts int
	deferred int
}

func newCgFindTracker(cfg ReconcileConfig) *cgFindTracker {
	return &cgFindTracker{
		now:      time.Now,
		cfg:      cfg,
		budget:   cfg.FailureBudget,
		failures: make(map[string]*cgFindState),
		lastWarn: make(map[string]time.Time),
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
		st.backoffUntil = now.Add(t.cfg.BackoffDuration)
	}
}

// recordSuccess resets the bookkeeping of a container whose findCgroupID
// call succeeded.
func (t *cgFindTracker) recordSuccess(podID PodID, containerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	key := cgFindKey(podID, containerID)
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
		"backoff-duration", m.reconcileCfg.BackoffDuration)
	go m.reconcileLoop(ctx, src)
}

func (m *state) reconcileLoop(ctx context.Context, src PodSource) {
	ticker := time.NewTicker(m.reconcileCfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.log.Info("policyfilter reconcile: stopping (context cancelled)")
			return
		case <-ticker.C:
			m.reconcileRound(ctx, src)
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
