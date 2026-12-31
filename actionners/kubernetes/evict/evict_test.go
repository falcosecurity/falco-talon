// SPDX-License-Identifier: Apache-2.0

package evict

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/rest/fake"
	"k8s.io/client-go/util/flowcontrol"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
)

func TestEvict(t *testing.T) {
	const podPath = "/api/v1/namespaces/shop/pods/web-0"
	const pdbPath = "/apis/policy/v1/namespaces/shop/poddisruptionbudgets"
	matching := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"web"}},
	}}
	other := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}
	waitForPod := map[string]any{"max_wait_period": 1}

	for _, tt := range []struct {
		params       map[string]any
		name         string
		owner        string
		after        string
		status       string
		message      string
		selectors    []*metav1.LabelSelector
		listCode     int
		evictionCode int // Zero means no eviction request is expected.
		terminating  bool
	}{
		{name: "no PDB", status: "ignored", message: "no matching"},
		{name: "nil and unrelated selectors", selectors: []*metav1.LabelSelector{nil, other}, status: "ignored", message: "no matching"},
		{name: "cannot check coverage", listCode: 403, status: "failure", message: "list PodDisruptionBudgets"},
		{name: "already terminating", terminating: true, selectors: []*metav1.LabelSelector{matching}, status: "ignored", message: "already terminating"},
		{name: "daemonset", owner: "DaemonSet", params: map[string]any{"ignore_daemonsets": true}, status: "ignored", message: "DaemonSet"},
		{name: "statefulset", owner: "StatefulSet", params: map[string]any{"ignore_statefulsets": true}, status: "ignored", message: "StatefulSet"},
		{name: "standalone by default", owner: "none", status: "ignored", message: "StandalonePod"},
		{name: "explicit opt out", owner: "none", params: map[string]any{"ignore_standalone_pods": false, "ignore_pods_without_pdb": false}, evictionCode: 201, status: "success", message: "eviction accepted"},
		{name: "empty v1 selector covers all", selectors: []*metav1.LabelSelector{{}}, evictionCode: 201, status: "success", message: "eviction accepted"},
		{name: "explicit zero grace", selectors: []*metav1.LabelSelector{matching}, params: map[string]any{"grace_period_seconds": 0}, evictionCode: 201, status: "success", message: "eviction accepted"},
		{name: "refused", selectors: []*metav1.LabelSelector{other, matching}, evictionCode: 429, params: waitForPod, status: "failure", message: "refused"},
		{name: "forbidden", selectors: []*metav1.LabelSelector{matching}, evictionCode: 403, status: "failure", message: "request failed"},
		{name: "removed", selectors: []*metav1.LabelSelector{matching}, evictionCode: 201, params: waitForPod, after: "gone", status: "success", message: "original pod removed"},
		{name: "same name new UID", owner: "StatefulSet", selectors: []*metav1.LabelSelector{matching}, evictionCode: 201, params: map[string]any{"grace_period_seconds": 5, "max_wait_period": 1}, after: "replaced", status: "success", message: "original pod removed"},
		{name: "accepted but still present", selectors: []*metav1.LabelSelector{matching}, evictionCode: 201, params: waitForPod, after: "present", status: "failure", message: "not observed"},
		{name: "observation failed", selectors: []*metav1.LabelSelector{matching}, evictionCode: 201, params: waitForPod, after: "forbidden", status: "failure", message: "checking pod removal failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pod := corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{UID: "original", Namespace: "shop", Name: "web-0", Labels: map[string]string{"app": "web"}},
			}
			if tt.terminating {
				now := metav1.Now()
				pod.DeletionTimestamp = &now
			}
			if tt.owner != "none" {
				owner := tt.owner
				if owner == "" {
					owner = "ReplicaSet"
				}
				pod.OwnerReferences = []metav1.OwnerReference{{Kind: owner, Name: "web"}}
			}
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				reply := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "GET " + podPath:
					current := pod
					if posts.Load() > 0 {
						switch tt.after {
						case "gone":
							w.WriteHeader(http.StatusNotFound)
							return
						case "replaced":
							current.UID = "replacement"
						case "forbidden":
							w.WriteHeader(http.StatusForbidden)
							return
						case "present":
						default:
							t.Error("unexpected wait after eviction")
						}
					}
					_ = reply.Encode(current)
				case "GET " + pdbPath:
					if tt.params["ignore_pods_without_pdb"] == false {
						t.Error("unexpected PDB list")
					}
					if tt.listCode != 0 {
						w.WriteHeader(tt.listCode)
						return
					}
					list := policyv1.PodDisruptionBudgetList{TypeMeta: metav1.TypeMeta{APIVersion: "policy/v1", Kind: "PodDisruptionBudgetList"}}
					for _, s := range tt.selectors {
						list.Items = append(list.Items, policyv1.PodDisruptionBudget{Spec: policyv1.PodDisruptionBudgetSpec{Selector: s}})
					}
					_ = reply.Encode(list)
				case "POST " + podPath + "/eviction":
					posts.Add(1)
					if tt.evictionCode == 0 {
						t.Error("unexpected eviction")
						w.WriteHeader(400)
						return
					}
					var e policyv1.Eviction
					if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
						t.Error(err)
					}
					if e.Name != pod.Name || e.Namespace != pod.Namespace || e.APIVersion != "policy/v1" {
						t.Errorf("wrong eviction: %+v", e)
					}
					if grace, ok := tt.params["grace_period_seconds"].(int); ok {
						if e.DeleteOptions == nil || e.DeleteOptions.GracePeriodSeconds == nil || *e.DeleteOptions.GracePeriodSeconds != int64(grace) {
							t.Error("wrong grace period")
						}
					} else if e.DeleteOptions != nil {
						t.Error("expected pod default grace")
					}
					w.WriteHeader(tt.evictionCode)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			event := &events.Event{OutputFields: map[string]any{"k8s.ns.name": pod.Namespace, "k8s.pod.name": pod.Name}}
			result, _, err := Register().RunWithClient(k8s.Client{Clientset: client}, event, &rules.Action{Parameters: tt.params})
			if result.Status != tt.status || (err != nil) != (tt.status == "failure") || !strings.Contains(result.Output+result.Error, tt.message) {
				t.Fatalf("want %s with %q, got %+v and %v", tt.status, tt.message, result, err)
			}
			if got := posts.Load(); got > 1 || (got == 1) != (tt.evictionCode != 0) {
				t.Fatalf("unexpected eviction count: %d", got)
			}
		})
	}
}

func TestWaitForRemovalThrottled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The next token is a second away, beyond the entire observation window.
		limiter := flowcontrol.NewTokenBucketRateLimiter(1, 1)
		if !limiter.TryAccept() {
			t.Fatal("expected a full bucket")
		}
		httpClient := fake.CreateHTTPClient(func(*http.Request) (*http.Response, error) {
			t.Error("a throttled GET reached the transport")
			return nil, errors.New("unexpected request")
		})
		client, err := kubernetes.NewForConfigAndClient(&rest.Config{RateLimiter: limiter}, httpClient)
		if err != nil {
			t.Fatal(err)
		}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "shop"}}
		const timeout = 100 * time.Millisecond
		start := time.Now()
		err = waitForRemoval(k8s.Client{Clientset: client}, pod, timeout)
		if err == nil || !strings.Contains(err.Error(), "not observed") || time.Since(start) != timeout {
			t.Fatalf("want removal timeout after %s, got %v after %s", timeout, err, time.Since(start))
		}
	})
}

func TestWaitForRemovalReadDeadline(t *testing.T) {
	httpClient := fake.CreateHTTPClient(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})
	client, err := kubernetes.NewForConfigAndClient(&rest.Config{}, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "shop"}}
	err = waitForRemoval(k8s.Client{Clientset: client}, pod, time.Minute)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "checking pod removal failed") {
		t.Fatalf("want early read failure, got %v", err)
	}
}

func TestCheckParameters(t *testing.T) {
	for _, key := range []string{"grace_period_seconds", "max_wait_period"} {
		if err := Register().CheckParameters(&rules.Action{Parameters: map[string]any{key: -1}}); err == nil {
			t.Errorf("accepted negative %s", key)
		}
	}
}
