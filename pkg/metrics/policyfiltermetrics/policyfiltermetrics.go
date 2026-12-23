// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package policyfiltermetrics

import (
	"maps"
	"slices"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/cilium/tetragon/pkg/metrics"
	"github.com/cilium/tetragon/pkg/metrics/consts"
)

type Subsys int

const (
	RTHooksSubsys Subsys = iota
	PodHandlersSubsys
)

var subsysLabelValues = map[Subsys]string{
	PodHandlersSubsys: "pod-handlers",
	RTHooksSubsys:     "rthooks",
}

func (s Subsys) String() string {
	return subsysLabelValues[s]
}

type Operation int

const (
	AddPodOperation Operation = iota
	UpdatePodOperation
	DeletePodOperation
	AddContainerOperation
)

var operationLabelValues = map[Operation]string{
	AddPodOperation:       "add",
	UpdatePodOperation:    "update",
	DeletePodOperation:    "delete",
	AddContainerOperation: "add-container",
}

func (s Operation) String() string {
	return operationLabelValues[s]
}

type OperationErr int

const (
	NoErr OperationErr = iota
	GenericErr
	PodNamespaceConflictErr
)

var operationErrLabels = map[OperationErr]string{
	NoErr:                   "",
	GenericErr:              "generic-error",
	PodNamespaceConflictErr: "pod-namespace-conflict",
}

func (s OperationErr) String() string {
	return operationErrLabels[s]
}

var (
	subsysLabel = metrics.ConstrainedLabel{
		Name:   "subsys",
		Values: slices.Collect(maps.Values(subsysLabelValues)),
	}

	operationLabel = metrics.ConstrainedLabel{
		Name:   "operation",
		Values: slices.Collect(maps.Values(operationLabelValues)),
	}

	errorLabel = metrics.ConstrainedLabel{
		Name:   "error",
		Values: slices.Collect(maps.Values(operationErrLabels)),
	}
)

var (
	PolicyFilterOpMetrics = metrics.MustNewCounter(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_operations_total",
		"Number of policy filter operations.",
		nil, []metrics.ConstrainedLabel{subsysLabel, operationLabel, errorLabel}, nil,
	), nil)

	PolicyFilterHookContainerNameMissingMetrics = metrics.MustNewCounter(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_hook_container_name_missing_total",
		"The total number of operations when the container name was missing in the OCI hook",
		nil, nil, nil,
	), nil)

	PolicyFilterHookContainerImageMissingMetrics = metrics.MustNewCounter(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_hook_container_image_missing_total",
		"The total number of operations when the container image was missing in the OCI hook",
		nil, nil, nil,
	), nil)

	// ReconcileFailuresMetrics counts reconcile rounds that ended with failures
	// (a pod handler error or a container registration failure during the
	// round). Reconcile failing silently would bring back the ~10h auditing
	// gap, so this counters feeds an alert.
	PolicyFilterReconcileFailuresMetrics = metrics.MustNewCounter(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_reconcile_failures_total",
		"The total number of policyfilter reconcile rounds that ended with failures. Includes pod handler errors and container cgroup id lookup failures registered during the round.",
		nil, nil, nil,
	), nil)

	// ReconcileBackoffContainersMetrics is the gauge of containers currently
	// in backoff due to consecutive cgroup id lookup failures. These
	// containers are skipped by reconcile rounds without a WARN and without
	// counting as a round failure, so they need their own alert.
	PolicyFilterReconcileBackoffContainersMetrics = metrics.MustNewGauge(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_reconcile_backoff_containers",
		"The number of containers currently in reconcile backoff due to consecutive container cgroup id lookup failures.",
		nil, nil, nil,
	), nil)

	// ReconcileReregistrationsMetrics counts containers that got registered
	// through a reconcile retry after a previous findCgroupID failure, i.e.
	// the races the reconcile loop actually repaired: a flat zero means the
	// retry path never succeeded.
	PolicyFilterReconcileReregistrationsMetrics = metrics.MustNewCounter(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_reconcile_reregistrations_total",
		"The total number of containers that got registered through a reconcile retry after a previous container cgroup id lookup failure.",
		nil, nil, nil,
	), nil)

	// ReconcileDeferredContainersMetrics is the gauge of containers currently
	// deferred by the fs-traversal failure budget (waiting to be retried in a
	// later window).
	PolicyFilterReconcileDeferredContainersMetrics = metrics.MustNewGauge(metrics.NewOpts(
		consts.MetricsNamespace, "", "policyfilter_reconcile_deferred_containers",
		"The number of containers currently deferred by the reconcile failure budget, waiting to be retried in a later window.",
		nil, nil, nil,
	), nil)
)

func RegisterMetrics(group metrics.Group) {
	group.MustRegister(PolicyFilterOpMetrics, PolicyFilterHookContainerNameMissingMetrics, PolicyFilterHookContainerImageMissingMetrics,
		PolicyFilterReconcileFailuresMetrics, PolicyFilterReconcileBackoffContainersMetrics,
		PolicyFilterReconcileReregistrationsMetrics, PolicyFilterReconcileDeferredContainersMetrics)
}

func OpInc(subsys Subsys, op Operation, err string) {
	PolicyFilterOpMetrics.WithLabelValues(subsys.String(), op.String(), err).Inc()
}

func ContNameMissInc() {
	PolicyFilterHookContainerNameMissingMetrics.WithLabelValues().Inc()
}

func ContImageMissInc() {
	PolicyFilterHookContainerImageMissingMetrics.WithLabelValues().Inc()
}

func ReconcileFailuresInc() {
	GetReconcileFailures().Inc()
}

func ReconcileBackoffContainersSet(n int) {
	GetReconcileBackoffContainers().Set(float64(n))
}

func GetReconcileFailures() prometheus.Counter {
	return PolicyFilterReconcileFailuresMetrics.WithLabelValues()
}

func GetReconcileBackoffContainers() prometheus.Gauge {
	return PolicyFilterReconcileBackoffContainersMetrics.WithLabelValues()
}

func ReconcileReregistrationsInc() {
	GetReconcileReregistrations().Inc()
}

func ReconcileDeferredContainersSet(n int) {
	GetReconcileDeferredContainers().Set(float64(n))
}

func GetReconcileReregistrations() prometheus.Counter {
	return PolicyFilterReconcileReregistrationsMetrics.WithLabelValues()
}

func GetReconcileDeferredContainers() prometheus.Gauge {
	return PolicyFilterReconcileDeferredContainersMetrics.WithLabelValues()
}
