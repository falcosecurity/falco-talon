// SPDX-License-Identifier: Apache-2.0

package drain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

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

// fakeCluster serves the pods of a single node and applies the evictions it
// receives, so the wait loop observes a cluster that actually changes.
type fakeCluster struct {
	evicted     map[string]int
	refuse      map[string]bool
	keep        map[string]bool
	replaceWith map[string]types.UID
	pods        []corev1.Pod
	mu          sync.Mutex
}

func newCluster(pods ...corev1.Pod) *fakeCluster {
	return &fakeCluster{
		pods:        pods,
		evicted:     map[string]int{},
		refuse:      map[string]bool{},
		keep:        map[string]bool{},
		replaceWith: map[string]types.UID{},
	}
}

// newPod builds a pod of the node, owned by ownerKind, or standalone when empty
func newPod(name string, uid types.UID, ownerKind string) corev1.Pod {
	pod := corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop", UID: uid},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
	}
	if ownerKind != "" {
		pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: ownerKind, Name: name + "-owner"}}
	}
	return pod
}

func (c *fakeCluster) list() []corev1.Pod {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]corev1.Pod(nil), c.pods...)
}

func (c *fakeCluster) get(namespace, name string) (corev1.Pod, bool) {
	for _, p := range c.list() {
		if p.Namespace == namespace && p.Name == name {
			return p, true
		}
	}
	return corev1.Pod{}, false
}

func (c *fakeCluster) evictions(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evicted[name]
}

// evict removes the pod from the node, unless it is kept around to simulate a
// pod that never terminates, or replaced by a same-named one with a new UID
func (c *fakeCluster) evict(namespace, name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refuse[name] {
		return false
	}
	c.evicted[name]++
	if c.keep[name] {
		return true
	}
	remaining := make([]corev1.Pod, 0, len(c.pods))
	for _, p := range c.pods {
		switch {
		case p.Namespace != namespace || p.Name != name:
			remaining = append(remaining, p)
		case c.replaceWith[name] != "":
			replacement := *p.DeepCopy()
			replacement.UID = c.replaceWith[name]
			remaining = append(remaining, replacement)
		}
	}
	c.pods = remaining
	return true
}

func (c *fakeCluster) start(t *testing.T) k8sClient.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		var answer any
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes/node-1":
			answer = corev1.Node{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"}, ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			answer = corev1.PodList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}, Items: c.list()}
		case r.Method == http.MethodPost && len(parts) == 7 && parts[4] == "pods" && parts[6] == "eviction":
			if !c.evict(parts[3], parts[5]) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(metav1.Status{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
					Status:   metav1.StatusFailure,
					Reason:   metav1.StatusReasonTooManyRequests,
					Code:     http.StatusTooManyRequests,
				})
				return
			}
			answer = metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: metav1.StatusSuccess}
		case r.Method == http.MethodGet && len(parts) == 6 && parts[4] == "pods":
			pod, found := c.get(parts[3], parts[5])
			if !found {
				http.NotFound(w, r)
				return
			}
			answer = pod
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(server.Close)

	clientset, err := k8s.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatalf("create clientset: %v", err)
	}
	return k8sClient.Client{Clientset: clientset}
}

func eventFor(podName string) *events.Event {
	return &events.Event{OutputFields: map[string]any{"k8s.pod.name": podName, "k8s.ns.name": "shop"}}
}

// shortenWatchInterval keeps the tests that wait for a termination quick
func shortenWatchInterval(t *testing.T) {
	t.Helper()
	previous := watchInterval
	watchInterval = 20 * time.Millisecond
	t.Cleanup(func() { watchInterval = previous })
}

func TestRunEvictsEveryPodOfTheNode(t *testing.T) {
	cluster := newCluster(
		newPod("web-1", "uid-1", "ReplicaSet"),
		newPod("web-2", "uid-2", "ReplicaSet"),
		newPod("cache-0", "uid-3", ""),
	)
	client := cluster.start(t)

	result, _, err := Register().RunWithClient(client, eventFor("web-1"), &rules.Action{Parameters: map[string]any{}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.Status != utils.SuccessStr {
		t.Fatalf("expected a success, got %v: %v", result.Status, result.Error)
	}
	for _, name := range []string{"web-1", "web-2", "cache-0"} {
		if got := cluster.evictions(name); got != 1 {
			t.Fatalf("expected pod '%v' to be evicted once, got %d", name, got)
		}
	}
}

func TestRunIgnoresPodsByOwnerKind(t *testing.T) {
	tests := []struct {
		parameters map[string]any
		name       string
		ownerKind  string
		evictions  int
	}{
		{name: "daemonset ignored", ownerKind: "DaemonSet", parameters: map[string]any{"ignore_daemonsets": true}, evictions: 0},
		{name: "daemonset evicted", ownerKind: "DaemonSet", parameters: map[string]any{}, evictions: 1},
		{name: "statefulset ignored", ownerKind: "StatefulSet", parameters: map[string]any{"ignore_statefulsets": true}, evictions: 0},
		{name: "statefulset evicted", ownerKind: "StatefulSet", parameters: map[string]any{}, evictions: 1},
		{name: "standalone pod always evicted", ownerKind: "", parameters: map[string]any{"ignore_daemonsets": true, "ignore_statefulsets": true}, evictions: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := newCluster(newPod("web-1", "uid-1", tt.ownerKind))
			client := cluster.start(t)

			if _, _, err := Register().RunWithClient(client, eventFor("web-1"), &rules.Action{Parameters: tt.parameters}); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := cluster.evictions("web-1"); got != tt.evictions {
				t.Fatalf("expected %d evictions, got %d", tt.evictions, got)
			}
		})
	}
}

func TestRunReportsRefusedEvictions(t *testing.T) {
	tests := []struct {
		name         string
		parameters   map[string]any
		expectedCode string
		expectedErr  bool
	}{
		{name: "refusal is a failure", parameters: map[string]any{}, expectedCode: utils.FailureStr, expectedErr: true},
		{name: "refusal ignored on demand", parameters: map[string]any{"ignore_errors": true}, expectedCode: utils.SuccessStr},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := newCluster(newPod("web-1", "uid-1", "ReplicaSet"))
			cluster.refuse["web-1"] = true
			client := cluster.start(t)

			result, _, err := Register().RunWithClient(client, eventFor("web-1"), &rules.Action{Parameters: tt.parameters})
			if tt.expectedErr != (err != nil) {
				t.Fatalf("expected an error: %v, got %v", tt.expectedErr, err)
			}
			if result.Status != tt.expectedCode {
				t.Fatalf("expected status %v, got %v", tt.expectedCode, result.Status)
			}
		})
	}
}

// TestRunWaitPeriodFollowsThePodUID covers a pod that is evicted and replaced
// by a same-named one, which a check on the name alone reports as a timeout
func TestRunWaitPeriodFollowsThePodUID(t *testing.T) {
	shortenWatchInterval(t)
	cluster := newCluster(newPod("web-0", "uid-1", "StatefulSet"))
	cluster.replaceWith["web-0"] = "uid-2"
	client := cluster.start(t)

	action := &rules.Action{Parameters: map[string]any{"max_wait_period": 2}}
	result, _, err := Register().RunWithClient(client, eventFor("web-0"), action)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if result.Status != utils.SuccessStr {
		t.Fatalf("expected a success, got %v: %v", result.Status, result.Error)
	}
}

func TestRunReportsPodsThatDoNotTerminate(t *testing.T) {
	shortenWatchInterval(t)
	cluster := newCluster(newPod("web-1", "uid-1", "ReplicaSet"))
	cluster.keep["web-1"] = true
	client := cluster.start(t)

	action := &rules.Action{Parameters: map[string]any{"max_wait_period": 1}}
	result, _, err := Register().RunWithClient(client, eventFor("web-1"), action)
	if err == nil {
		t.Fatal("expected an error")
	}
	if result.Status != utils.FailureStr {
		t.Fatalf("expected a failure, got %v", result.Status)
	}
	if !strings.Contains(result.Error, "1 were not evicted during max_wait_period") {
		t.Fatalf("expected the wait period to be reported, got %v", result.Error)
	}
}

func TestRunWaitsForEveryEvictedPod(t *testing.T) {
	shortenWatchInterval(t)
	cluster := newCluster(
		newPod("web-1", "uid-1", "ReplicaSet"),
		newPod("web-2", "uid-2", "ReplicaSet"),
	)
	cluster.keep["web-2"] = true
	client := cluster.start(t)

	action := &rules.Action{Parameters: map[string]any{"max_wait_period": 1}}
	result, _, err := Register().RunWithClient(client, eventFor("web-1"), action)
	if err == nil {
		t.Fatal("expected an error, the pod that never terminates must be reported")
	}
	if !strings.Contains(result.Error, "1 were not evicted during max_wait_period") {
		t.Fatalf("expected a single pod to be reported, got %v", result.Error)
	}
}

// TestRunSkipsTheWaitPeriodOfExcludedNamespaces covers a pod that is evicted
// but never terminates, which is only reported when its namespace is waited for
func TestRunSkipsTheWaitPeriodOfExcludedNamespaces(t *testing.T) {
	shortenWatchInterval(t)
	tests := []struct {
		name      string
		excluded  []string
		expectErr bool
	}{
		{name: "namespace excluded", excluded: []string{"shop"}},
		{name: "namespace excluded among others", excluded: []string{"kube-system", "shop"}},
		{name: "another namespace excluded", excluded: []string{"kube-system"}, expectErr: true},
		{name: "no namespace excluded", excluded: []string{}, expectErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := newCluster(newPod("web-1", "uid-1", "ReplicaSet"))
			cluster.keep["web-1"] = true
			client := cluster.start(t)

			action := &rules.Action{Parameters: map[string]any{
				"max_wait_period":                 1,
				"wait_period_excluded_namespaces": tt.excluded,
			}}
			result, _, err := Register().RunWithClient(client, eventFor("web-1"), action)
			if tt.expectErr != (err != nil) {
				t.Fatalf("expected an error: %v, got %v", tt.expectErr, err)
			}
			if !tt.expectErr && result.Status != utils.SuccessStr {
				t.Fatalf("expected a success, got %v: %v", result.Status, result.Error)
			}
			if got := cluster.evictions("web-1"); got != 1 {
				t.Fatalf("the pod must be evicted whether its namespace is excluded or not, got %d evictions", got)
			}
		})
	}
}

func TestRunFailsWhenThePodIsGone(t *testing.T) {
	client := newCluster().start(t)

	result, _, err := Register().RunWithClient(client, eventFor("web-1"), &rules.Action{Parameters: map[string]any{}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if result.Status != utils.FailureStr {
		t.Fatalf("expected a failure, got %v", result.Status)
	}
}

func TestCheckParameters(t *testing.T) {
	tests := []struct {
		parameters map[string]any
		name       string
		expectErr  bool
	}{
		{name: "no parameter", parameters: map[string]any{}},
		{name: "percent minimum", parameters: map[string]any{"min_healthy_replicas": "50%"}},
		{name: "absolute minimum", parameters: map[string]any{"min_healthy_replicas": "2"}},
		{name: "invalid minimum", parameters: map[string]any{"min_healthy_replicas": "half"}, expectErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Register().CheckParameters(&rules.Action{Parameters: tt.parameters})
			if tt.expectErr != (err != nil) {
				t.Fatalf("expected an error: %v, got %v", tt.expectErr, err)
			}
		})
	}
}

func TestInformationDeclaresTheEvictionPermission(t *testing.T) {
	information := Register().Information()
	if information.FullName != "kubernetes:drain" {
		t.Fatalf("unexpected full name: %v", information.FullName)
	}
	if !strings.Contains(information.Permissions, "pods/eviction") {
		t.Fatal("the drain actionner evicts pods, its permissions must declare pods/eviction")
	}
}
