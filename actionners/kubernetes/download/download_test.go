// SPDX-License-Identifier: Apache-2.0

package copy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	k8sClient "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

func newDisappearingPodServer(t *testing.T) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	pod := corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "default"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/default/pods/demo" {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(pod)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	return server
}

func setClient(t *testing.T, url string) {
	t.Helper()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	content := `{"apiVersion":"v1","kind":"Config","current-context":"c",
"clusters":[{"name":"c","cluster":{"server":"` + url + `"}}],
"contexts":[{"name":"c","context":{"cluster":"c"}}]}`
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	configuration.GetConfiguration().KubeConfig = kubeconfig
	client := k8sClient.GetClient()
	if client == nil {
		t.Fatal("no kubernetes client")
	}
	clientset, err := k8s.NewForConfig(&rest.Config{Host: url})
	if err != nil {
		t.Fatalf("create clientset: %v", err)
	}
	client.Clientset = clientset
}

func TestRunReturnsFailureWhenPodDisappearsAfterChecks(t *testing.T) {
	server := newDisappearingPodServer(t)
	setClient(t, server.URL)

	event := &events.Event{
		OutputFields: map[string]any{
			"k8s.pod.name": "demo",
			"k8s.ns.name":  "default",
		},
	}
	action := &rules.Action{Parameters: map[string]any{"file": "/etc/hostname"}}
	actionner := Actionner{}

	if err := actionner.Checks(event, action); err != nil {
		t.Fatalf("expected Checks to succeed on first GET, got: %v", err)
	}

	logLine, _, err := actionner.Run(event, action)
	if err == nil {
		t.Fatal("expected error when pod disappears before Run")
	}
	if logLine.Status != utils.FailureStr {
		t.Fatalf("expected status %q, got %q", utils.FailureStr, logLine.Status)
	}
	if !strings.Contains(err.Error(), "doesn't exist") {
		t.Fatalf("expected pod not found error, got: %v", err)
	}
}

func TestInformationUseContext(t *testing.T) {
	if !(Actionner{}).Information().UseContext {
		t.Fatal("Information().UseContext = false, want true: the file parameter expands context variables such as $NODE_HOSTNAME")
	}
}
