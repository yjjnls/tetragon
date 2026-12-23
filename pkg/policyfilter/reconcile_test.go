// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !nok8s && !windows

package policyfilter

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"
	"unsafe"
	"uuid"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"

	"github.com/cilium/tetragon/pkg/labels"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/metrics/policyfiltermetrics"
	"github.com/cilium/tetragon/pkg/podhelpers"
	"github.com/cilium/tetragon/pkg/sensors/program"
)

// fakeCgFinder is a cgidFinder stub counting findCgroupID calls, always
// failing (fail=true) or returning the configured cgroup ids.
type fakeCgFinder struct {
	mu    sync.Mutex
	calls int
	fail  bool
	cgids map[string]CgroupID
}

func (f *fakeCgFinder) findCgroupID(podID PodID, containerID string) (CgroupID, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()

	if f.fail {
		return CgroupID(0), fmt.Errorf("cgroup not ready (fake)")
	}
	if cg, ok := f.cgids[containerID]; ok {
		return cg, nil
	}
	return CgroupID(0), fmt.Errorf("unknown container id: %s", containerID)
}

func (f *fakeCgFinder) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakePodSource is a PodSource stub with explicit deletion/termination flags
// to simulate the informer store lagging behind the reconcile round snapshot.
type fakePodSource struct {
	pods        []*v1.Pod
	deleted     map[k8stypes.UID]bool
	terminating map[k8stypes.UID]bool
}

func (s *fakePodSource) ListPods() []*v1.Pod { return s.pods }

func (s *fakePodSource) GetPodByUID(podUID k8stypes.UID) *v1.Pod {
	if s.deleted[podUID] {
		return nil
	}
	for _, pod := range s.pods {
		if pod.UID != podUID {
			continue
		}
		if s.terminating[podUID] {
			pod.DeletionTimestamp = &metav1.Time{}
		}
		return pod
	}
	return nil
}

// fakeTestPfMap returns a PfMap with zero-valued bpf map handles: the map
// lookups of the registration path fail with a marshal error, which
// addPodContainers treats as a non-fatal WARN. This lets the tests drive the
// successful registration path (container registration, reregistrations
// metric) without bpffs.
func fakeTestPfMap() PfMap {
	return PfMap{
		policyMap: &program.Map{MapHandle: &ebpf.Map{}},
		cgroupMap: &program.Map{MapHandle: &ebpf.Map{}},
	}
}

// newReconcileTestState builds a state with a fake (always failing) policy
// map: the registration paths can be driven, the map updates error out as
// non-fatal WARNs and never touch bpffs.
func newReconcileTestState(t *testing.T, finder cgidFinder, cfg ReconcileConfig) *state {
	lc := &tlog{T: t}
	log := slog.New(slog.NewTextHandler(lc, nil))
	oldDefault := logger.DefaultSlogLogger
	logger.DefaultSlogLogger = log
	t.Cleanup(func() { logger.DefaultSlogLogger = oldDefault })

	return &state{
		log:           log,
		DebugLogger:   logger.NewDebugLogger(log, false),
		cgidFinder:    finder,
		reconcileCfg:  cfg,
		cgFindTracker: newCgFindTracker(cfg),
		pfMap:         fakeTestPfMap(),
	}
}

func reconcileTestConfig(failureBudget int) ReconcileConfig {
	return ReconcileConfig{
		Interval:         5 * time.Minute,
		FailureBudget:    failureBudget,
		BackoffThreshold: 3,
		BackoffDuration:  30 * time.Minute,
		WarnInterval:     30 * time.Minute,
	}
}

// testPodWithContainers builds a testPod with N running containers named
// cont-<i> and returns the pod together with its container ids.
func testPodWithContainers(name string, id uuid.UUID, namespace string, n int) (*testPod, *v1.Pod, []string) {
	tp := &testPod{name: name, id: id, namespace: namespace, labels: labels.Labels{}}
	for i := 0; i < n; i++ {
		tp.containers = append(tp.containers, testContainer{
			name: fmt.Sprintf("cont-%d", i),
			id:   fmt.Sprintf("cont-%d-aaaaaaaa", i),
			cgID: CgroupID(1000 + i),
		})
	}
	var ids []string
	for _, c := range tp.containers {
		ids = append(ids, c.id)
	}
	return tp, tp.Pod(), ids
}

// TestReconcileIdempotentSkip: a container that is already registered in the
// state is skipped by the reconcile (containerExists), without calling
// findCgroupID and without duplicating state.
func TestReconcileIdempotentSkip(t *testing.T) {
	finder := &fakeCgFinder{cgids: map[string]CgroupID{"cont1": 100}}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	podID := PodID(uuid.New())
	// seed the state as if the container was already registered
	st.pods = []podInfo{{
		id:        podID,
		namespace: "ns1",
		labels:    labels.Labels{},
		containers: []containerInfo{{
			id:   "cont1",
			cgID: 100,
			name: "main",
			repo: "repo",
		}},
	}}

	tp := &testPod{
		name:       "p1",
		id:         uuid.UUID(podID),
		namespace:  "ns1",
		labels:     labels.Labels{},
		containers: []testContainer{{name: "main", id: "cont1", cgID: 100}},
	}
	src := &fakePodSource{pods: []*v1.Pod{tp.Pod()}}

	// reconcile re-enters several times: no side effects
	for i := 0; i < 3; i++ {
		require.NoError(t, st.reconcilePodHandler(src.pods[0], src))
	}

	require.Len(t, st.pods, 1)
	require.Len(t, st.pods[0].containers, 1)
	require.Equal(t, CgroupID(100), st.pods[0].containers[0].cgID)
	// the finder was never called: the container was skipped by containerExists
	require.Equal(t, 0, finder.callCount())
	require.Equal(t, 0, st.cgFindTracker.attempts)
}

// TestReconcileDeletionRaceGuard: after DelPod completed, a reconcile round
// must not re-create the pod state (no zombie entries), and pods that are
// terminating must be skipped as well. A live pod is still processed.
func TestReconcileDeletionRaceGuard(t *testing.T) {
	finder := &fakeCgFinder{}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	podID := uuid.New()
	tp := &testPod{name: "p1", id: podID, namespace: "ns1"}
	pod := tp.Pod()

	// a live pod is processed (registered in the state)
	src := &fakePodSource{pods: []*v1.Pod{pod}}
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Len(t, st.pods, 1)

	// pod deleted after the reconcile snapshot: the store no longer has it.
	// The guard must skip the pod and leave no zombie entry.
	st.pods = nil
	src = &fakePodSource{pods: []*v1.Pod{pod}, deleted: map[k8stypes.UID]bool{pod.UID: true}}
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Empty(t, st.pods)

	// pod terminating (DeletionTimestamp set): skip as well
	src = &fakePodSource{pods: []*v1.Pod{pod}, terminating: map[k8stypes.UID]bool{pod.UID: true}}
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Empty(t, st.pods)

	// UID mismatch (pod name reused by a new pod): skip
	otherPod := *pod
	otherPod.UID = k8stypes.UID(uuid.New().String())
	src = &fakePodSource{pods: []*v1.Pod{&otherPod}}
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Empty(t, st.pods)
}

// TestReconcileRoundSkipsDeletedPods drives a full reconcile round with one
// live pod and one pod deleted after the snapshot: only the live pod must end
// up in the state.
func TestReconcileRoundSkipsDeletedPods(t *testing.T) {
	finder := &fakeCgFinder{}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	livePod := (&testPod{name: "live", id: uuid.New(), namespace: "ns1"}).Pod()
	deadPod := (&testPod{name: "dead", id: uuid.New(), namespace: "ns1"}).Pod()

	src := &fakePodSource{
		pods:    []*v1.Pod{livePod, deadPod},
		deleted: map[k8stypes.UID]bool{deadPod.UID: true},
	}

	st.reconcileRound(context.Background(), src)

	require.Len(t, st.pods, 1)
	liveID, err := uuid.Parse(string(livePod.UID))
	require.NoError(t, err)
	require.Equal(t, PodID(liveID), st.pods[0].id)
}

// TestReconcileBudgetDefersFailures: the failure budget (guard 2) limits the
// number of failing containers processed per window; the rest is deferred and
// retried in a later window (shared by reconcile rounds and resync replays
// through the addPodContainers common entry).
func TestReconcileBudgetDefersFailures(t *testing.T) {
	cfg := reconcileTestConfig(3) // budget of 3 per 5m window
	finder := &fakeCgFinder{fail: true}
	st := newReconcileTestState(t, finder, cfg)

	podID := uuid.New()
	_, pod, _ := testPodWithContainers("p1", podID, "ns1", 5)
	src := &fakePodSource{pods: []*v1.Pod{pod}}

	// pre-register the pod (empty container list) to avoid the addNewPod path
	// differences; the reconcile will then diff 5 new containers.
	st.pods = []podInfo{{id: PodID(podID), namespace: "ns1", labels: labels.Labels{}}}

	// window 1: budget 3 -> 3 attempts fail, 2 containers deferred
	now := time.Unix(1_700_000_000, 0)
	tracker := st.cgFindTracker
	tracker.now = func() time.Time { return now }

	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Empty(t, st.pods[0].containers)
	require.Equal(t, 3, finder.callCount())
	require.Equal(t, 3, tracker.attempts)
	require.Equal(t, 2, tracker.deferred)
	require.Equal(t, 3, tracker.failureCount())

	// same window (resync-like replay): everything deferred, no new attempts
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Equal(t, 3, finder.callCount())
	require.Equal(t, 7, tracker.deferred)

	// next window: budget refilled, the deferred containers are retried
	now = now.Add(6 * time.Minute)
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Equal(t, 6, finder.callCount())
	require.Equal(t, 6, tracker.attempts)
	require.Equal(t, 9, tracker.deferred)
}

// TestCgFindTrackerBackoff: a container with BackoffThreshold consecutive
// failures is backed off for BackoffDuration; a success resets the state.
func TestCgFindTrackerBackoff(t *testing.T) {
	tr := newCgFindTracker(reconcileTestConfig(20))

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }

	podID := PodID(uuid.New())

	// 3 consecutive failures put the container into backoff
	for i := 0; i < 3; i++ {
		require.True(t, tr.canAttempt(podID, "c1"))
		tr.recordFailure(podID, "c1")
	}
	require.Equal(t, 1, tr.backoffCount())
	// in backoff: no attempt even though budget remains
	require.False(t, tr.canAttempt(podID, "c1"))
	// other containers are not affected
	require.True(t, tr.canAttempt(podID, "c2"))

	// after the backoff duration the container is retried
	now = now.Add(31 * time.Minute)
	require.True(t, tr.canAttempt(podID, "c1"))
	// and failing again re-enters backoff
	tr.recordFailure(podID, "c1")
	require.Equal(t, 1, tr.backoffCount())
	require.False(t, tr.canAttempt(podID, "c1"))

	// a success resets the backoff
	now = now.Add(31 * time.Minute)
	tr.recordSuccess(podID, "c1")
	require.True(t, tr.canAttempt(podID, "c1"))
	require.Equal(t, 0, tr.backoffCount())
}

// TestCgFindTrackerBudget: the per-window failure budget defers containers
// until the next window.
func TestCgFindTrackerBudget(t *testing.T) {
	tr := newCgFindTracker(reconcileTestConfig(3))

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }

	podID := PodID(uuid.New())

	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("c%d", i)
		require.True(t, tr.canAttempt(podID, id))
		tr.recordFailure(podID, id)
	}
	// budget exhausted: further containers are deferred
	require.False(t, tr.canAttempt(podID, "c9"))
	require.Equal(t, 1, tr.deferred)

	// next window: budget refilled
	now = now.Add(6 * time.Minute)
	require.True(t, tr.canAttempt(podID, "c9"))
}

// TestCgFindTrackerWarnDedup: the "failed to find cgroup id" WARN is
// deduplicated per container over the warn interval (guard 3).
func TestCgFindTrackerWarnDedup(t *testing.T) {
	tr := newCgFindTracker(reconcileTestConfig(20))

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }

	podID := PodID(uuid.New())

	require.True(t, tr.allowWarn(podID, "c1"))
	require.False(t, tr.allowWarn(podID, "c1"))
	// other containers warn independently
	require.True(t, tr.allowWarn(podID, "c2"))

	// after the warn interval the container warns again
	now = now.Add(31 * time.Minute)
	require.True(t, tr.allowWarn(podID, "c1"))
}

// TestCgFindTrackerPrune: stale bookkeeping of long-gone containers is
// dropped so the tracker maps do not grow with pod churn.
func TestCgFindTrackerPrune(t *testing.T) {
	tr := newCgFindTracker(reconcileTestConfig(20))

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }

	podID := PodID(uuid.New())

	tr.recordFailure(podID, "c1")
	tr.allowWarn(podID, "c1")
	require.Equal(t, 1, tr.failureCount())

	// recent failures survive the prune
	tr.prune()
	require.Equal(t, 1, tr.failureCount())

	// failures older than 2x backoff duration are pruned
	now = now.Add(2*30*time.Minute + time.Minute)
	tr.prune()
	require.Equal(t, 0, tr.failureCount())
}

// TestReconcileRoundMetrics: a round with container registration failures
// increments the reconcile failures counter and publishes the backoff gauge.
func TestReconcileRoundMetrics(t *testing.T) {
	finder := &fakeCgFinder{fail: true}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	podID := uuid.New()
	_, pod, _ := testPodWithContainers("p1", podID, "ns1", 1)
	src := &fakePodSource{pods: []*v1.Pod{pod}}

	before := testutil.ToFloat64(policyfiltermetrics.GetReconcileFailures())
	st.reconcileRound(context.Background(), src)
	after := testutil.ToFloat64(policyfiltermetrics.GetReconcileFailures())
	require.Greater(t, after, before)

	// the gauge reflects the tracker backoff count (no backoff yet here)
	require.Equal(t, float64(st.cgFindTracker.backoffCount()),
		testutil.ToFloat64(policyfiltermetrics.GetReconcileBackoffContainers()))
}

// countMapKeys counts the keys of an ebpf map (K=key, V=value types).
func countMapKeys[V uint8 | uint32](t *testing.T, m *ebpf.Map) int {
	var key CgroupID
	var val V
	n := 0
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		n++
	}
	require.NoError(t, iter.Err())
	return n
}

// newTestPolMaps builds a policy inner map and a reverse cgroup map shaped
// like the production policyfilter maps (policy_filter.h). Skips when bpf
// maps are not available in the test environment (see TestPfMapOps).
func newTestPolMaps(t *testing.T) (inner *ebpf.Map, outer *ebpf.Map) {
	if !bpffsReady {
		t.Skip("failed to initialize bpffs")
	}

	inner, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "test_policy_inner",
		Type:       ebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(CgroupID(0))),
		ValueSize:  1,
		MaxEntries: 32,
	})
	require.NoError(t, err)
	t.Cleanup(func() { inner.Close() })

	outer, err = ebpf.NewMap(&ebpf.MapSpec{
		Name:       "test_cgroup_outer",
		Type:       ebpf.HashOfMaps,
		KeySize:    uint32(unsafe.Sizeof(CgroupID(0))),
		ValueSize:  4,
		MaxEntries: 32,
		InnerMap: &ebpf.MapSpec{
			Name:       "test_cgroup_inner",
			Type:       ebpf.Hash,
			KeySize:    uint32(unsafe.Sizeof(PolicyID(0))),
			ValueSize:  1,
			MaxEntries: 8,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { outer.Close() })

	return inner, outer
}

// addCgroupEntry seeds the reverse map with an entry for cgID whose inner map
// optionally contains polID.
func addCgroupEntry(t *testing.T, outer *ebpf.Map, polID PolicyID, cgID CgroupID, withPolicy bool) {
	cgInner, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       fmt.Sprintf("test_cg_%d_inner", cgID),
		Type:       ebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(PolicyID(0))),
		ValueSize:  1,
		MaxEntries: 8,
	})
	require.NoError(t, err)

	var zero uint8
	if withPolicy {
		require.NoError(t, cgInner.Update(polID, zero, ebpf.UpdateAny))
	}
	require.NoError(t, outer.Update(&cgID, uint32(cgInner.FD()), ebpf.UpdateNoExist))
	// the kernel map stays alive through the outer map reference
	cgInner.Close()
}

// TestDelCgroupIDsENOENTContinuesCleanup (dead-key fix): a delCgroupIDs batch
// that hits a missing (ENOENT) key must not abort: all remaining keys are
// removed from the policy map and the reverse cgroup map is cleaned as well,
// including stale (empty) outer entries.
func TestDelCgroupIDsENOENTContinuesCleanup(t *testing.T) {
	inner, outer := newTestPolMaps(t)

	pm := polMap{Inner: inner, cgroupMap: outer}
	polID := PolicyID(7)
	var zero uint8

	// cg 100 and 200 registered in both maps; cg 300 only in the reverse map
	// with an empty inner map (a stale dead key)
	for _, cg := range []CgroupID{100, 200} {
		require.NoError(t, inner.Update(&cg, zero, ebpf.UpdateAny))
	}
	addCgroupEntry(t, outer, polID, 100, true)
	addCgroupEntry(t, outer, polID, 200, true)
	addCgroupEntry(t, outer, polID, 300, false)

	require.Equal(t, 2, countMapKeys[uint8](t, inner))
	require.Equal(t, 3, countMapKeys[uint32](t, outer))

	// the batch contains cg 300 which is missing from the inner map (ENOENT).
	// Pre-fix, the batch aborted at 300: cg 200 stayed in the inner map and
	// the reverse entries of 200 and 300 were never cleaned.
	err := pm.delCgroupIDs(polID, []CgroupID{100, 300, 200})
	require.NoError(t, err)

	require.Equal(t, 0, countMapKeys[uint8](t, inner), "policy map must be empty")
	require.Equal(t, 0, countMapKeys[uint32](t, outer), "reverse cgroup map must be empty")
}

// TestDelCgroupIDsKeepsSharedCgroupEntry: the reverse cleanup must not drop
// an outer entry that other policies still reference.
func TestDelCgroupIDsKeepsSharedCgroupEntry(t *testing.T) {
	inner, outer := newTestPolMaps(t)

	pm := polMap{Inner: inner, cgroupMap: outer}
	polID := PolicyID(7)
	otherPolID := PolicyID(8)
	var zero uint8

	cg := CgroupID(100)
	require.NoError(t, inner.Update(&cg, zero, ebpf.UpdateAny))
	addCgroupEntry(t, outer, polID, cg, true)
	addCgroupEntry(t, outer, otherPolID, cg, true)

	// delete cg for polID: the outer entry stays because otherPolID still
	// references the cgroup; the inner policy map key is gone.
	err := pm.delCgroupIDs(polID, []CgroupID{cg})
	require.NoError(t, err)

	require.Equal(t, 0, countMapKeys[uint8](t, inner))
	require.Equal(t, 1, countMapKeys[uint32](t, outer))
}

// TestDelCgroupIDSMissingReverseEntry: deleting a cgroup whose reverse entry
// is missing entirely must succeed (no error, no panic).
func TestDelCgroupIDSMissingReverseEntry(t *testing.T) {
	inner, outer := newTestPolMaps(t)

	pm := polMap{Inner: inner, cgroupMap: outer}
	var zero uint8
	cg := CgroupID(100)
	require.NoError(t, inner.Update(&cg, zero, ebpf.UpdateAny))

	err := pm.delCgroupIDs(PolicyID(7), []CgroupID{cg})
	require.NoError(t, err)
	require.Equal(t, 0, countMapKeys[uint8](t, inner))
	require.Equal(t, 0, countMapKeys[uint32](t, outer))
}

// TestReconcileReregistrationsMetric: the reregistrations counter counts only
// the containers that previously failed findCgroupID and then got registered
// through a retry; a container registered on the first attempt does not count.
func TestReconcileReregistrationsMetric(t *testing.T) {
	finder := &fakeCgFinder{fail: true}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	podID := uuid.New()
	_, pod, _ := testPodWithContainers("p1", podID, "ns1", 1)
	src := &fakePodSource{pods: []*v1.Pod{pod}}

	before := testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations())

	// first attempt fails: the container stays unregistered
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Empty(t, st.pods[0].containers)
	require.Equal(t, before, testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations()))

	// the race resolves: the retry succeeds and increments the counter
	finder.mu.Lock()
	finder.fail = false
	finder.cgids = map[string]CgroupID{"cont-0-aaaaaaaa": 1000}
	finder.mu.Unlock()

	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Len(t, st.pods[0].containers, 1)
	require.Equal(t, CgroupID(1000), st.pods[0].containers[0].cgID)
	require.Equal(t, before+1, testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations()))

	// a pod whose container registers on the first attempt does not count
	_, pod2, _ := testPodWithContainers("p2", uuid.New(), "ns1", 1)
	src2 := &fakePodSource{pods: []*v1.Pod{pod2}}
	require.NoError(t, st.reconcilePodHandler(pod2, src2))
	require.Len(t, st.pods, 2)
	require.Len(t, st.pods[1].containers, 1)
	require.Equal(t, before+1, testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations()))
}

// TestCgFindTrackerBackoffLadder: once a container reaches the consecutive
// failure threshold, the backoff follows the exponential ladder
// 30s -> 1m -> 2m -> 5m -> 15m -> 30m (capped), and a success resets it.
func TestCgFindTrackerBackoffLadder(t *testing.T) {
	cfg := reconcileTestConfig(20)
	cfg.BackoffLadder = []time.Duration{
		30 * time.Second,
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		15 * time.Minute,
		30 * time.Minute,
	}
	tr := newCgFindTracker(cfg)

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }
	podID := PodID(uuid.New())

	// failures 1 and 2 (below the threshold): no backoff
	for i := 0; i < 2; i++ {
		require.True(t, tr.canAttempt(podID, "c1"))
		tr.recordFailure(podID, "c1")
		require.True(t, tr.canAttempt(podID, "c1"))
	}
	require.Equal(t, 0, tr.backoffCount())

	// failure 3 (threshold): 30s backoff
	require.True(t, tr.canAttempt(podID, "c1"))
	tr.recordFailure(podID, "c1")
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(31 * time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 4: 1m
	tr.recordFailure(podID, "c1")
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(61 * time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 5: 2m
	tr.recordFailure(podID, "c1")
	now = now.Add(2*time.Minute - time.Second)
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(2 * time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 6: 5m
	tr.recordFailure(podID, "c1")
	now = now.Add(4 * time.Minute)
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(time.Minute + time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 7: 15m
	tr.recordFailure(podID, "c1")
	now = now.Add(14 * time.Minute)
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(time.Minute + time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 8: 30m (the last ladder entry, capped)
	tr.recordFailure(podID, "c1")
	now = now.Add(29 * time.Minute)
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(time.Minute + time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// failure 9: still the 30m cap
	tr.recordFailure(podID, "c1")
	now = now.Add(29 * time.Minute)
	require.False(t, tr.canAttempt(podID, "c1"))
	now = now.Add(time.Minute + time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// a success resets the ladder: the next failure starts without backoff
	tr.recordSuccess(podID, "c1")
	require.Equal(t, 0, tr.backoffCount())
	require.True(t, tr.canAttempt(podID, "c1"))
	tr.recordFailure(podID, "c1")
	require.True(t, tr.canAttempt(podID, "c1"))
	tr.recordFailure(podID, "c1")
	require.True(t, tr.canAttempt(podID, "c1"))
	tr.recordFailure(podID, "c1")
	require.False(t, tr.canAttempt(podID, "c1")) // 30s again
	now = now.Add(31 * time.Second)
	require.True(t, tr.canAttempt(podID, "c1"))

	// the BackoffDuration cap clamps the ladder
	cfg2 := reconcileTestConfig(20)
	cfg2.BackoffDuration = 45 * time.Second
	cfg2.BackoffLadder = []time.Duration{30 * time.Second, time.Minute}
	tr2 := newCgFindTracker(cfg2)
	tr2.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		require.True(t, tr2.canAttempt(podID, "c1"))
		tr2.recordFailure(podID, "c1")
	}
	require.False(t, tr2.canAttempt(podID, "c1")) // 30s
	now = now.Add(31 * time.Second)
	require.True(t, tr2.canAttempt(podID, "c1"))
	// failure 4: ladder entry 1m clamped to the 45s cap
	tr2.recordFailure(podID, "c1")
	now = now.Add(44 * time.Second)
	require.False(t, tr2.canAttempt(podID, "c1"))
	now = now.Add(2 * time.Second)
	require.True(t, tr2.canAttempt(podID, "c1"))
}

// TestCgFindTrackerDueRetries: the fast retry picks up only the containers
// with a recorded failure whose backoff expired; a container still in backoff
// is not retried.
func TestCgFindTrackerDueRetries(t *testing.T) {
	tr := newCgFindTracker(reconcileTestConfig(20))

	now := time.Unix(1_700_000_000, 0)
	tr.now = func() time.Time { return now }
	podID := PodID(uuid.New())

	// c1: a single failure, no backoff yet -> due
	require.True(t, tr.canAttempt(podID, "c1"))
	tr.recordFailure(podID, "c1")

	// c2: reached the backoff threshold -> in backoff, not due
	for i := 0; i < 3; i++ {
		require.True(t, tr.canAttempt(podID, "c2"))
		tr.recordFailure(podID, "c2")
	}

	targets := tr.dueRetries()
	require.Len(t, targets, 1)
	require.Equal(t, "c1", targets[0].containerID)
	require.Equal(t, podID, targets[0].podID)

	// the backoff expires: c2 becomes due as well (the test config uses the
	// constant BackoffDuration backoff, empty ladder)
	now = now.Add(30*time.Minute + time.Second)
	targets = tr.dueRetries()
	require.Len(t, targets, 2)

	// a success removes the container from the retry set
	tr.recordSuccess(podID, "c1")
	targets = tr.dueRetries()
	require.Len(t, targets, 1)
	require.Equal(t, "c2", targets[0].containerID)
}

// TestReconcileDueRetriesFastRetry: the fast retry tick reprocesses the failed
// containers whose backoff expired through the regular pod handler, without
// waiting for the 5m reconcile round, and registers them once the cgroup
// appears.
func TestReconcileDueRetriesFastRetry(t *testing.T) {
	finder := &fakeCgFinder{fail: true}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	now := time.Unix(1_700_000_000, 0)
	tracker := st.cgFindTracker
	tracker.now = func() time.Time { return now }

	podID := uuid.New()
	_, pod, _ := testPodWithContainers("p1", podID, "ns1", 2)
	src := &fakePodSource{pods: []*v1.Pod{pod}}

	before := testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations())

	// initial attempt fails: both containers are due for the fast retry
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Equal(t, 2, finder.callCount())

	targets := tracker.dueRetries()
	require.Len(t, targets, 2)

	// the race resolves; the fast retry registers the containers
	finder.mu.Lock()
	finder.fail = false
	finder.cgids = map[string]CgroupID{"cont-0-aaaaaaaa": 1000, "cont-1-aaaaaaaa": 1001}
	finder.mu.Unlock()

	now = now.Add(5 * time.Second)
	st.reconcileDueRetries(context.Background(), src)

	require.Len(t, st.pods[0].containers, 2)
	require.Equal(t, 4, finder.callCount())
	require.Equal(t, before+2, testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations()))
	require.Equal(t, 0, tracker.failureCount())
	require.Empty(t, tracker.dueRetries())

	// a failure of a pod that left the informer store is not retried (the
	// handler would skip it): no pod state is re-created
	goneID := PodID(uuid.New())
	require.True(t, tracker.canAttempt(goneID, "gone"))
	tracker.recordFailure(goneID, "gone")
	st.reconcileDueRetries(context.Background(), src)
	require.Len(t, st.pods, 1)
	require.Equal(t, 1, tracker.failureCount())
}

// TestReconcileDeferredGauge: the deferred containers gauge reports the
// containers deferred by the failure budget; it resets when the window rolls
// over and drains once the containers register.
func TestReconcileDeferredGauge(t *testing.T) {
	cfg := reconcileTestConfig(2) // budget of 2 per 5m window
	finder := &fakeCgFinder{fail: true}
	st := newReconcileTestState(t, finder, cfg)

	now := time.Unix(1_700_000_000, 0)
	tracker := st.cgFindTracker
	tracker.now = func() time.Time { return now }

	podID := uuid.New()
	_, pod, _ := testPodWithContainers("p1", podID, "ns1", 3)
	src := &fakePodSource{pods: []*v1.Pod{pod}}

	before := testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations())

	// round 1: budget 2 -> 2 failures recorded, 1 container deferred
	st.reconcileRound(context.Background(), src)
	require.Equal(t, 2, finder.callCount())
	require.Equal(t, 2, tracker.failureCount())
	require.Equal(t, 1, tracker.deferredCount())
	require.Equal(t, float64(1), testutil.ToFloat64(policyfiltermetrics.GetReconcileDeferredContainers()))
	require.Equal(t, float64(0), testutil.ToFloat64(policyfiltermetrics.GetReconcileBackoffContainers()))

	// round 2 in the next window: the budget is refilled, the deferred
	// container is still deferred after the 2 attempts
	now = now.Add(6 * time.Minute)
	st.reconcileRound(context.Background(), src)
	require.Equal(t, 4, finder.callCount())
	require.Equal(t, 1, tracker.deferredCount())
	require.Equal(t, float64(1), testutil.ToFloat64(policyfiltermetrics.GetReconcileDeferredContainers()))

	// round 3: the cgroup appears; all containers register and the deferred
	// set drains. Only the 2 previously failed containers count as
	// reregistrations.
	finder.mu.Lock()
	finder.fail = false
	finder.cgids = map[string]CgroupID{"cont-0-aaaaaaaa": 1000, "cont-1-aaaaaaaa": 1001, "cont-2-aaaaaaaa": 1002}
	finder.mu.Unlock()

	now = now.Add(6 * time.Minute)
	st.reconcileRound(context.Background(), src)
	require.Len(t, st.pods[0].containers, 3)
	require.Equal(t, 0, tracker.failureCount())
	require.Equal(t, 0, tracker.deferredCount())
	require.Equal(t, float64(0), testutil.ToFloat64(policyfiltermetrics.GetReconcileDeferredContainers()))
	require.Equal(t, float64(0), testutil.ToFloat64(policyfiltermetrics.GetReconcileBackoffContainers()))
	require.Equal(t, before+2, testutil.ToFloat64(policyfiltermetrics.GetReconcileReregistrations()))
}

// TestKataPodSkipped: fix.5 (2026-12-23) — pods of the kata VM runtime have
// no cgroup scope on the host; policyfilter must skip them entirely: no
// registration, no cgroup lookup attempt, no failure bookkeeping (no WARN /
// backoff / budget drain).
func TestKataPodSkipped(t *testing.T) {
	finder := &fakeCgFinder{}
	st := newReconcileTestState(t, finder, reconcileTestConfig(20))

	rc := "kata"
	podID := uuid.New()
	tp := &testPod{name: "kata1", id: podID, namespace: "ns1"}
	pod := tp.Pod()
	pod.Spec.RuntimeClassName = &rc

	src := &fakePodSource{pods: []*v1.Pod{pod}}
	require.NoError(t, st.updatePodHandler(pod))
	require.NoError(t, st.reconcilePodHandler(pod, src))
	require.Len(t, st.pods, 0)
	require.Equal(t, 0, finder.callCount())
}

// TestInitContainerSkipped: fix.6 (2026-12-23) — init containers (short-lived
// bootstrap like execd-installer) must not be enumerated by PodContainersIDs
// (their cgroup scope is absent/short-lived; would WARN + leave a permanent
// tracker key per new sandbox).
func TestInitContainerSkipped(t *testing.T) {
	tp := &testPod{name: "p1", id: uuid.New(), namespace: "ns1",
		containers: []testContainer{{name: "sandbox", id: "cont1", cgID: 100}},
	}
	pod := tp.Pod()
	pod.Status.InitContainerStatuses = append(pod.Status.InitContainerStatuses, v1.ContainerStatus{
		Name:        "execd-installer",
		ContainerID: "containerd://init1",
		State: v1.ContainerState{
			Running: &v1.ContainerStateRunning{},
		},
	})
	ids := podhelpers.PodContainersIDs(pod)
	require.Len(t, ids, 1)
	require.Equal(t, "cont1", ids[0])
}
