package networkpolicy

import (
	"context"
	"fmt"
	"net"
	"strings"

	networkingv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	corev1 "k8s.io/api/core/v1"
	errorsv1 "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	calico "github.com/falcosecurity/falco-talon/internal/calico/client"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8sChecks "github.com/falcosecurity/falco-talon/internal/kubernetes/checks"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

const (
	Name          string = "networkpolicy"
	Category      string = "calico"
	Description   string = "Create a Calico Network Policy to block the egress traffic to a specific IP"
	Source        string = "syscalls"
	Continue      bool   = true
	UseContext    bool   = false
	AllowOutput   bool   = false
	RequireOutput bool   = false
	Permissions   string = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: falco-talon
rules:
- apiGroups:
  - ""
  resources:
  - pods
  verbs:
  - get
  - list
- apiGroups:
  - projectcalico.org
  resources:
  - caliconetworkpolicies
  verbs:
  - get
  - update
  - patch
  - create
- apiGroups:
  - apps
  resources:
  - daemonsets
  verbs:
  - get
- apiGroups:
  - apps
  resources:
  - deployments
  verbs:
  - get
- apiGroups:
  - apps
  resources:
  - replicasets
  verbs:
  - get
- apiGroups:
  - apps
  resources:
  - statefulsets
  verbs:
  - get
`
	Example string = `- action: Create Calico netpol
  actionner: calico:networkpolicy
  parameters:
    order: 20
    allow_cidr:
      - "192.168.1.0/24"
      - "172.17.0.0/16"
    allow_namespaces:
      - "green-ns"
      - "blue-ns"
`
)

var (
	RequiredOutputFields = []string{"fd.sip / fd.rip"}
)

type Parameters struct {
	AllowCIDR       []string `mapstructure:"allow_cidr" validate:"omitempty"`
	AllowNamespaces []string `mapstructure:"allow_namespaces" validate:"omitempty"`
	Order           int      `mapstructure:"order" validate:"omitempty"`
}

const managedByStr string = "app.k8s.io/managed-by"
const anyCIDR string = "0.0.0.0/0"
const actionAllow networkingv3.Action = "Allow"
const actionDeny networkingv3.Action = "Deny"

type Actionner struct{}

func Register() *Actionner {
	return new(Actionner)
}

func (a Actionner) Init() error {
	return calico.Init()
}

func (a Actionner) Information() models.Information {
	return models.Information{
		Name:                 Name,
		FullName:             Category + ":" + Name,
		Category:             Category,
		Description:          Description,
		Source:               Source,
		RequiredOutputFields: RequiredOutputFields,
		Permissions:          Permissions,
		Example:              Example,
		Continue:             Continue,
		AllowOutput:          AllowOutput,
		RequireOutput:        RequireOutput,
	}
}
func (a Actionner) Parameters() models.Parameters {
	return Parameters{
		AllowCIDR:       []string{anyCIDR},
		AllowNamespaces: []string{},
		Order:           0,
	}
}

func (a Actionner) Checks(event *events.Event, _ *rules.Action) error {
	if err := k8sChecks.CheckPodExist(event); err != nil {
		return err
	}
	if err := k8sChecks.CheckRemoteIP(event); err != nil {
		return err
	}

	return nil
}

func (a Actionner) Run(event *events.Event, action *rules.Action) (utils.LogLine, *models.Data, error) {
	podName := event.GetPodName()
	namespace := event.GetNamespaceName()

	var parameters Parameters
	err := utils.DecodeParams(action.GetParameters(), &parameters)
	if err != nil {
		return utils.LogLine{
			Objects: nil,
			Error:   err.Error(),
			Status:  utils.FailureStr,
		}, nil, err
	}

	objects := map[string]string{
		"pod":       podName,
		"namespace": namespace,
	}
	k8sClient := k8s.GetClient()
	calicoClient := calico.GetClient()

	pod, err := k8sClient.GetPod(podName, namespace)
	if err != nil {
		return utils.LogLine{
			Objects: objects,
			Error:   err.Error(),
			Status:  utils.FailureStr,
		}, nil, err
	}

	var owner string
	labels := make(map[string]string)

	if len(pod.OwnerReferences) != 0 {
		switch pod.OwnerReferences[0].Kind {
		case "DaemonSet":
			u, err2 := k8sClient.GetDaemonsetFromPod(pod)
			if err2 != nil {
				return utils.LogLine{
					Objects: objects,
					Error:   err2.Error(),
					Status:  utils.FailureStr,
				}, nil, err2
			}
			owner = u.Name
			labels = u.Spec.Selector.MatchLabels
		case "StatefulSet":
			u, err2 := k8sClient.GetStatefulsetFromPod(pod)
			if err2 != nil {
				return utils.LogLine{
					Objects: objects,
					Error:   err2.Error(),
					Status:  utils.FailureStr,
				}, nil, err2
			}
			owner = u.Name
			labels = u.Spec.Selector.MatchLabels
		case "ReplicaSet":
			u, err2 := k8sClient.GetReplicasetFromPod(pod)
			if err2 != nil {
				return utils.LogLine{
					Objects: objects,
					Error:   err2.Error(),
					Status:  utils.FailureStr,
				}, nil, err2
			}
			owner = u.Name
			labels = u.Spec.Selector.MatchLabels
		}
	} else {
		owner = pod.Name
		labels = pod.Labels
	}

	if owner == "" || len(labels) == 0 {
		err3 := fmt.Errorf("can't find the owner and/or labels for the pod '%v' in the namespace '%v'", podName, namespace)
		return utils.LogLine{
			Objects: objects,
			Error:   err3.Error(),
			Status:  utils.FailureStr,
		}, nil, err3
	}

	delete(labels, "pod-template-hash")
	delete(labels, "pod-template-generation")
	delete(labels, "controller-revision-hash")
	labels[managedByStr] = utils.FalcoTalonStr

	payload := networkingv3.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      owner,
			Namespace: namespace,
			Labels:    labels,
		},
		Spec: networkingv3.NetworkPolicySpec{
			Types: []networkingv3.PolicyType{networkingv3.PolicyTypeEgress},
		},
	}

	order := float64(parameters.Order)
	payload.Spec.Order = &order

	var selector string
	for i, j := range labels {
		if i != managedByStr {
			selector += fmt.Sprintf(`%v == "%v" && `, i, j)
		}
	}

	payload.Spec.Selector = strings.TrimSuffix(selector, " && ")

	var allowCIDRRules []networkingv3.Rule
	var allowNamespacesRule *networkingv3.Rule

	if parameters.AllowCIDR == nil && parameters.AllowNamespaces == nil {
		allowCIDRRules = createCIDREgressRules(actionAllow, []string{anyCIDR})
		allowNamespacesRule = nil
	} else {
		allowCIDRRules = createCIDREgressRules(actionAllow, parameters.AllowCIDR)
		allowNamespacesRule = createAllowNamespaceEgressRule(&parameters)
	}

	remoteCIDR, err := utils.HostCIDR(event.GetRemoteIP())
	if err != nil {
		return utils.LogLine{
			Objects: objects,
			Error:   err.Error(),
			Status:  utils.FailureStr,
		}, nil, err
	}

	var output string
	var netpol *networkingv3.NetworkPolicy
	netpol, err = calicoClient.ProjectcalicoV3().NetworkPolicies(namespace).Get(context.Background(), owner, metav1.GetOptions{})
	if errorsv1.IsNotFound(err) {
		payload.Spec.Egress = createCIDREgressRules(actionDeny, []string{remoteCIDR})
		payload.Spec.Egress = append(payload.Spec.Egress, allowCIDRRules...)
		if allowNamespacesRule != nil {
			payload.Spec.Egress = append(payload.Spec.Egress, *allowNamespacesRule)
		}
		_, err2 := calicoClient.ProjectcalicoV3().NetworkPolicies(namespace).Create(context.Background(), &payload, metav1.CreateOptions{})
		if err2 != nil {
			if !errorsv1.IsAlreadyExists(err2) {
				return utils.LogLine{
					Objects: objects,
					Error:   err2.Error(),
					Status:  utils.FailureStr,
				}, nil, err2
			}
			netpol, err = calicoClient.ProjectcalicoV3().NetworkPolicies(namespace).Get(context.Background(), owner, metav1.GetOptions{})
		} else {
			output = fmt.Sprintf("the caliconetworkpolicy '%v' in the namespace '%v' has been created", owner, namespace)
			return utils.LogLine{
				Objects: objects,
				Output:  output,
				Status:  utils.SuccessStr,
			}, nil, nil
		}
	}
	if err != nil {
		return utils.LogLine{
			Objects: objects,
			Error:   err.Error(),
			Status:  utils.FailureStr,
		}, nil, err
	}
	payload.ResourceVersion = netpol.ResourceVersion
	var denyCIDR []string
	for _, i := range netpol.Spec.Egress {
		if i.Action == actionDeny {
			denyCIDR = append(denyCIDR, i.Destination.Nets...)
		}
	}
	denyCIDR = append(denyCIDR, remoteCIDR)
	denyCIDR = utils.Deduplicate(denyCIDR)
	payload.Spec.Egress = createCIDREgressRules(actionDeny, denyCIDR)
	payload.Spec.Egress = append(payload.Spec.Egress, allowCIDRRules...)
	if allowNamespacesRule != nil {
		payload.Spec.Egress = append(payload.Spec.Egress, *allowNamespacesRule)
	}
	_, err = calicoClient.ProjectcalicoV3().NetworkPolicies(namespace).Update(context.Background(), &payload, metav1.UpdateOptions{})
	if err != nil {
		return utils.LogLine{
			Objects: objects,
			Error:   err.Error(),
			Status:  utils.FailureStr,
		}, nil, err
	}
	objects["caliconetworpolicy"] = owner
	output = fmt.Sprintf("the caliconetworkpolicy '%v' in the namespace '%v' has been updated", owner, namespace)

	return utils.LogLine{
		Objects: objects,
		Output:  output,
		Status:  utils.SuccessStr,
	}, nil, nil
}

// createCIDREgressRules returns one rule per IP family, Calico rejects the rules with both IPv4 and IPv6 CIDRs
func createCIDREgressRules(action networkingv3.Action, cidrs []string) []networkingv3.Rule {
	var ipv4, ipv6 []string
	for _, i := range cidrs {
		if ip, _, err := net.ParseCIDR(i); err == nil && ip.To4() == nil {
			ipv6 = append(ipv6, i)
		} else {
			ipv4 = append(ipv4, i)
		}
	}

	var egressRules []networkingv3.Rule
	for _, nets := range [][]string{ipv4, ipv6} {
		if len(nets) != 0 {
			egressRules = append(egressRules, networkingv3.Rule{
				Action:      action,
				Destination: networkingv3.EntityRule{Nets: nets},
			})
		}
	}

	return egressRules
}

func createAllowNamespaceEgressRule(parameters *Parameters) *networkingv3.Rule {
	if len(parameters.AllowNamespaces) == 0 {
		return nil
	}

	rule := networkingv3.Rule{
		Action:      actionAllow,
		Destination: networkingv3.EntityRule{},
	}

	allowedNamespacesStr := []string{}
	allowedNamespacesStr = append(allowedNamespacesStr, parameters.AllowNamespaces...)

	selector := corev1.LabelMetadataName + " in { '"
	selector += strings.Join(allowedNamespacesStr, "', '")
	selector += "' }"

	rule.Destination.NamespaceSelector = selector

	return &rule
}

func (a Actionner) CheckParameters(action *rules.Action) error {
	var parameters Parameters

	err := utils.DecodeParams(action.GetParameters(), &parameters)
	if err != nil {
		return err
	}

	for _, i := range parameters.AllowCIDR {
		if _, _, err2 := net.ParseCIDR(i); err2 != nil {
			return fmt.Errorf("wrong CIDR '%v'", i)
		}
	}

	err = utils.ValidateStruct(parameters)
	if err != nil {
		return err
	}

	return nil
}
