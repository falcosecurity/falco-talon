// SPDX-License-Identifier: Apache-2.0

package terminate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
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

// newAPIServer serves one pod of a ReplicaSet and counts the pods that are removed
func newAPIServer(t *testing.T, desired *int32, ready int32, removed *atomic.Int32) *httptest.Server {
	t.Helper()
	pod := corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "web-abc-1", Namespace: "shop",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-abc"}},
		},
		Spec: corev1.PodSpec{NodeName: "node-1"},
	}
	replicaSet := appsv1.ReplicaSet{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"},
		ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: "shop"},
		Spec:       appsv1.ReplicaSetSpec{Replicas: desired},
		Status:     appsv1.ReplicaSetStatus{ReadyReplicas: ready},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var answer any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/namespaces/shop/pods/web-abc-1":
			answer = pod
		case "GET /apis/apps/v1/namespaces/shop/replicasets/web-abc":
			answer = replicaSet
		case "DELETE /api/v1/namespaces/shop/pods/web-abc-1":
			removed.Add(1)
			answer = pod
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(server.Close)
	return server
}

// setClient points the shared Kubernetes client to the server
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

func TestRunRespectsMinHealthyReplicas(t *testing.T) {
	replicas := func(n int32) *int32 { return &n }
	tests := []struct {
		desired *int32
		name    string
		minimum string
		ready   int32
		removed int32
	}{
		{name: "all ready", minimum: "33%", desired: replicas(3), ready: 3, removed: 1},
		{name: "exactly the minimum", minimum: "50%", desired: replicas(4), ready: 2, removed: 1},
		{name: "below the minimum", minimum: "50%", desired: replicas(4), ready: 1, removed: 0},
		{name: "all required, one missing", minimum: "100%", desired: replicas(200), ready: 199, removed: 0},
		{name: "desired replicas not set", minimum: "50%", ready: 1, removed: 1},
		{name: "scaled to zero", minimum: "50%", desired: replicas(0), ready: 0, removed: 1},
		{name: "absolute minimum", minimum: "2", desired: replicas(3), ready: 1, removed: 0},
	}
	event := &events.Event{OutputFields: map[string]any{"k8s.pod.name": "web-abc-1", "k8s.ns.name": "shop"}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var removed atomic.Int32
			setClient(t, newAPIServer(t, tt.desired, tt.ready, &removed).URL)

			action := &rules.Action{Parameters: map[string]any{"min_healthy_replicas": tt.minimum}}
			if _, _, err := Register().Run(event, action); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := removed.Load(); got != tt.removed {
				t.Fatalf("expected %d deleted pods, got %d", tt.removed, got)
			}
		})
	}
}

func TestRunReturnsErrorOnReplicaSetCheckFailure(t *testing.T) {
	event := &events.Event{OutputFields: map[string]any{"k8s.pod.name": "web-abc-1", "k8s.ns.name": "shop"}}

	t.Run("replicaset lookup error", func(t *testing.T) {
		pod := corev1.Pod{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
			ObjectMeta: metav1.ObjectMeta{
				Name: "web-abc-1", Namespace: "shop",
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-abc"}},
			},
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/shop/pods/web-abc-1" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(pod)
				return
			}
			http.Error(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"replicasets.apps \"web-abc\" not found","reason":"NotFound","code":404}`, http.StatusNotFound)
		}))
		t.Cleanup(server.Close)
		setClient(t, server.URL)

		action := &rules.Action{Parameters: map[string]any{"min_healthy_replicas": "50%"}}
		logLine, _, err := Register().Run(event, action)
		if err == nil {
			t.Fatalf("expected non-nil error when ReplicaSet lookup fails, got nil (logLine.Status=%q, logLine.Error=%q)", logLine.Status, logLine.Error)
		}
		if logLine.Status != utils.FailureStr {
			t.Fatalf("expected status %q, got %q", utils.FailureStr, logLine.Status)
		}
	})

	t.Run("invalid min_healthy_replicas", func(t *testing.T) {
		var removed atomic.Int32
		desired := int32(3)
		setClient(t, newAPIServer(t, &desired, 3, &removed).URL)

		action := &rules.Action{Parameters: map[string]any{"min_healthy_replicas": "invalid"}}
		logLine, _, err := Register().Run(event, action)
		if err == nil {
			t.Fatalf("expected non-nil error for invalid min_healthy_replicas, got nil (logLine.Status=%q, logLine.Error=%q)", logLine.Status, logLine.Error)
		}
		if logLine.Status != utils.FailureStr {
			t.Fatalf("expected status %q, got %q", utils.FailureStr, logLine.Status)
		}
		if got := removed.Load(); got != 0 {
			t.Fatalf("expected 0 deleted pods, got %d", got)
		}
	})
}
