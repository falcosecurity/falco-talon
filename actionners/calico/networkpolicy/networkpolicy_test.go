package networkpolicy

import "testing"

func TestCreateAllowNamespaceEgressRuleSelectsAllowedNamespaces(t *testing.T) {
	rule := createAllowNamespaceEgressRule(&Parameters{AllowNamespaces: []string{"blue-ns", "green-ns"}})
	if rule == nil {
		t.Fatal("expected a namespace egress rule when allow_namespaces is configured")
	}

	// Kubernetes sets this label on every namespace
	want := "kubernetes.io/metadata.name in { 'blue-ns', 'green-ns' }"
	if got := rule.Destination.NamespaceSelector; got != want {
		t.Fatalf("expected namespace selector %q, got %q", want, got)
	}
}
