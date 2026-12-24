// SPDX-License-Identifier: Apache-2.0

package drain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8sClient "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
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
		case "GET /api/v1/nodes/node-1":
			answer = corev1.Node{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"}, ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}
		case "GET /api/v1/pods":
			answer = corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}, Items: []corev1.Pod{pod}}
		case "POST /api/v1/namespaces/shop/pods/web-abc-1/eviction":
			removed.Add(1)
			answer = metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: metav1.StatusSuccess}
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
			clientset, err := k8s.NewForConfig(&rest.Config{Host: newAPIServer(t, tt.desired, tt.ready, &removed).URL})
			if err != nil {
				t.Fatalf("create clientset: %v", err)
			}

			action := &rules.Action{Parameters: map[string]any{"min_healthy_replicas": tt.minimum}}
			if _, _, err := Register().RunWithClient(k8sClient.Client{Clientset: clientset}, event, action); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := removed.Load(); got != tt.removed {
				t.Fatalf("expected %d evicted pods, got %d", tt.removed, got)
			}
		})
	}
}
