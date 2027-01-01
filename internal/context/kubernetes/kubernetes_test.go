package kubernetes

import (
	"testing"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
)

func TestGetNodeContextWithoutClient(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	configuration.CreateConfiguration("")
	configuration.GetConfiguration().KubeConfig = ""

	event := &events.Event{OutputFields: map[string]any{
		"k8s.pod.name": "demo",
		"k8s.ns.name":  "default",
	}}

	// The first call gets no client at all, the next ones get a client without a clientset.
	for range 2 {
		elements, err := GetNodeContext(event)
		if err == nil {
			t.Fatalf("expected an error when the kubernetes client is not initialized, got elements %v", elements)
		}
	}
}
