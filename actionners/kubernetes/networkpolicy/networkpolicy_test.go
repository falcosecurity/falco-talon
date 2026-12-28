package networkpolicy

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

func TestCreateEgressRuleSelectsAllowedNamespaces(t *testing.T) {
	rule, err := createEgressRule(&Parameters{AllowNamespaces: []string{"blue-ns", "green-ns"}})
	if err != nil {
		t.Fatalf("create egress rule: %v", err)
	}
	if rule == nil || len(rule.To) != 2 {
		t.Fatalf("expected one peer per allowed namespace, got %+v", rule)
	}

	for i, name := range []string{"blue-ns", "green-ns"} {
		selector, err := metav1.LabelSelectorAsSelector(rule.To[i].NamespaceSelector)
		if err != nil {
			t.Fatalf("parse namespace selector: %v", err)
		}
		// Kubernetes sets this label on every namespace
		if !selector.Matches(labels.Set{"kubernetes.io/metadata.name": name}) {
			t.Errorf("selector %q does not match the namespace %q", selector, name)
		}
		if selector.Matches(labels.Set{"kubernetes.io/metadata.name": "other-ns"}) {
			t.Errorf("selector %q matches a namespace that is not allowed", selector)
		}
	}
}
