// SPDX-License-Identifier: Apache-2.0

package evict

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8sChecks "github.com/falcosecurity/falco-talon/internal/kubernetes/checks"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

const (
	Name          = "evict"
	Category      = "kubernetes"
	Description   = "Request eviction of a pod, skipping pods without a matching PodDisruptionBudget by default"
	Source        = "syscalls"
	Continue      = false
	UseContext    = false
	AllowOutput   = false
	RequireOutput = false
	Permissions   = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: falco-talon
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get"]
- apiGroups: [""]
  resources: ["pods/eviction"]
  verbs: ["create"]
- apiGroups: ["policy"]
  resources: ["poddisruptionbudgets"]
  verbs: ["list"]
`
	Example = `- action: Evict the pod
  actionner: kubernetes:evict
  parameters:
    ignore_pods_without_pdb: true
    ignore_standalone_pods: true
    ignore_daemonsets: true
    ignore_statefulsets: true
    # Omit grace_period_seconds to use the pod's termination grace period.
    grace_period_seconds: 30
    # Zero returns on acceptance. Positive values wait for the original pod to disappear.
    max_wait_period: 60
`
)

const ignoredStr = "ignored"

type Parameters struct {
	GracePeriodSeconds *int64 `mapstructure:"grace_period_seconds" validate:"omitempty,gte=0"`
	// Bound whole seconds before converting to time.Duration.
	MaxWaitPeriod        int  `mapstructure:"max_wait_period" validate:"gte=0,lte=9223372036"`
	IgnoreDaemonsets     bool `mapstructure:"ignore_daemonsets"`
	IgnoreStatefulSets   bool `mapstructure:"ignore_statefulsets"`
	IgnoreStandalonePods bool `mapstructure:"ignore_standalone_pods"`
	IgnorePodsWithoutPDB bool `mapstructure:"ignore_pods_without_pdb"`
}

type Actionner struct{}

func Register() *Actionner { return new(Actionner) }

func (a Actionner) Init() error { return k8s.Init() }

func (a Actionner) Information() models.Information {
	return models.Information{
		Name:                 Name,
		Category:             Category,
		FullName:             Category + ":" + Name,
		Description:          Description,
		Source:               Source,
		RequiredOutputFields: []string{"k8s.ns.name", "k8s.pod.name"},
		Permissions:          Permissions,
		Example:              Example,
		Continue:             Continue,
		UseContext:           UseContext,
		AllowOutput:          AllowOutput,
		RequireOutput:        RequireOutput,
	}
}

func defaults() Parameters {
	return Parameters{IgnoreStandalonePods: true, IgnorePodsWithoutPDB: true}
}

func (a Actionner) Parameters() models.Parameters { return defaults() }

func parameters(action *rules.Action) (Parameters, error) {
	p := defaults()
	if err := utils.DecodeParams(action.GetParameters(), &p); err != nil {
		return p, err
	}
	return p, utils.ValidateStruct(p)
}

func (a Actionner) CheckParameters(action *rules.Action) error {
	_, err := parameters(action)
	return err
}

func (a Actionner) Checks(event *events.Event, _ *rules.Action) error {
	if err := k8sChecks.CheckPodName(event); err != nil {
		return err
	}
	return k8sChecks.CheckNamespace(event)
}

func (a Actionner) Run(event *events.Event, action *rules.Action) (utils.LogLine, *models.Data, error) {
	client := k8s.GetClient()
	if client == nil {
		err := errors.New("cannot initialize Kubernetes client")
		return utils.LogLine{Status: utils.FailureStr, Error: err.Error()}, nil, err
	}
	return a.RunWithClient(*client, event, action)
}

func (a Actionner) RunWithClient(client k8s.Client, event *events.Event, action *rules.Action) (utils.LogLine, *models.Data, error) {
	name, namespace := event.GetPodName(), event.GetNamespaceName()
	log := utils.LogLine{Objects: map[string]string{"pod": name, "namespace": namespace}}
	failure := func(err error) (utils.LogLine, *models.Data, error) {
		log.Status, log.Error = utils.FailureStr, err.Error()
		return log, nil, err
	}
	p, err := parameters(action)
	if err != nil {
		return failure(err)
	}
	pod, err := client.CoreV1().Pods(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		return failure(err)
	}

	reason, err := skipReason(client, pod, p)
	if err != nil {
		return failure(err)
	}
	if reason != "" {
		log.Status, log.Output = ignoredStr, reason
		return log, nil, nil
	}

	var options *metav1.DeleteOptions
	if p.GracePeriodSeconds != nil {
		options = &metav1.DeleteOptions{GracePeriodSeconds: p.GracePeriodSeconds}
	}
	if err = client.EvictPod(*pod, options); err != nil {
		if apierrors.IsTooManyRequests(err) {
			return failure(fmt.Errorf("eviction refused: %w", err))
		}
		return failure(fmt.Errorf("eviction request failed: %w", err))
	}
	log.Status, log.Output = utils.SuccessStr, "eviction accepted"
	if p.MaxWaitPeriod > 0 {
		if err = waitForRemoval(client, pod, time.Duration(p.MaxWaitPeriod)*time.Second); err != nil {
			return failure(err)
		}
		log.Output = "eviction accepted and original pod removed"
	}
	return log, nil, nil
}

func skipReason(client k8s.Client, pod *corev1.Pod, p Parameters) (string, error) {
	if pod.DeletionTimestamp != nil {
		return "pod is already terminating", nil
	}
	kind := k8s.PodKind(*pod)
	if (p.IgnoreDaemonsets && kind == utils.DaemonSetStr) ||
		(p.IgnoreStatefulSets && kind == utils.StatefulSetStr) ||
		(p.IgnoreStandalonePods && kind == utils.StandalonePodStr) {
		return "excluded pod type: " + kind, nil
	}
	if !p.IgnorePodsWithoutPDB {
		return "", nil
	}

	// Check coverage only. Eviction admission decides whether a disruption is allowed.
	budgets, err := client.PolicyV1().PodDisruptionBudgets(pod.Namespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return "", fmt.Errorf("list PodDisruptionBudgets: %w", err)
	}
	for i := range budgets.Items {
		budget := &budgets.Items[i]
		if budget.DeletionTimestamp != nil {
			continue
		}
		selector, err := metav1.LabelSelectorAsSelector(budget.Spec.Selector)
		if err != nil {
			return "", fmt.Errorf("invalid selector for PodDisruptionBudget %s: %w", budget.Name, err)
		}
		if selector.Matches(labels.Set(pod.Labels)) {
			return "", nil
		}
	}
	return "no matching PodDisruptionBudget", nil
}

func waitForRemoval(client k8s.Client, pod *corev1.Pod, timeout time.Duration) error {
	pods := client.CoreV1().Pods(pod.Namespace)
	// A deadline lets client-go's rate limiter reject a GET before the window
	// expires. Cancel at expiry so even a pending token wait ends with the poll.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := time.AfterFunc(timeout, cancel)
	defer timer.Stop()

	err := wait.PollUntilContextCancel(ctx, 500*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		current, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		// A StatefulSet can already have recreated the pod under the same name.
		return current.UID != pod.UID, nil
	})
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("eviction accepted but original pod removal was not observed within %s", timeout)
	}
	if err != nil {
		return fmt.Errorf("eviction accepted but checking pod removal failed: %w", err)
	}
	return nil
}
