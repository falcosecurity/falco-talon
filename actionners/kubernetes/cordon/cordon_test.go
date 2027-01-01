// SPDX-License-Identifier: Apache-2.0

package cordon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/utils"
)

func applyMergePatchMap(target, patch map[string]any) map[string]any {
	if target == nil {
		target = make(map[string]any)
	}
	for k, v := range patch {
		if v == nil {
			delete(target, k)
			continue
		}
		if patchMap, ok := v.(map[string]any); ok {
			if targetMap, isMap := target[k].(map[string]any); isMap {
				target[k] = applyMergePatchMap(targetMap, patchMap)
				continue
			}
			target[k] = applyMergePatchMap(nil, patchMap)
			continue
		}
		target[k] = v
	}
	return target
}

func TestCordonRun(t *testing.T) {
	const (
		podPath  = "/api/v1/namespaces/default/pods/web-0"
		nodePath = "/api/v1/nodes/node-1"
	)

	tests := []struct {
		name            string
		node            corev1.Node
		failPatchStatus int
		wantErr         bool
	}{
		{
			name: "schedulable node with existing spec fields",
			node: corev1.Node{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{
					Name:   "node-1",
					Labels: map[string]string{"role": "worker"},
				},
				Spec: corev1.NodeSpec{
					PodCIDR:       "10.244.0.0/24",
					ProviderID:    "aws:///us-east-1a/i-12345",
					Unschedulable: false,
				},
			},
		},
		{
			name: "schedulable node with empty spec",
			node: corev1.Node{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
			},
		},
		{
			name: "already cordoned node is idempotent",
			node: corev1.Node{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
				Spec: corev1.NodeSpec{
					PodCIDR:       "10.244.1.0/24",
					Unschedulable: true,
				},
			},
		},
		{
			name: "patch error is propagated",
			node: corev1.Node{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
			},
			failPatchStatus: http.StatusInternalServerError,
			wantErr:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			pod := corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "default"},
				Spec:       corev1.PodSpec{NodeName: "node-1"},
			}
			node := *tt.node.DeepCopy()
			wantPodCIDR := node.Spec.PodCIDR
			wantProviderID := node.Spec.ProviderID
			wantLabels := node.Labels

			writeError := func(w http.ResponseWriter, enc *json.Encoder, code int, msg string) {
				w.WriteHeader(code)
				_ = enc.Encode(metav1.Status{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
					Status:   metav1.StatusFailure,
					Message:  msg,
					Code:     int32(code), //nolint:gosec // test HTTP status code fits in int32
				})
			}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)

				switch r.Method + " " + r.URL.Path {
				case "GET " + podPath:
					_ = enc.Encode(pod)
				case "GET " + nodePath:
					_ = enc.Encode(node)
				case "PATCH " + nodePath:
					if tt.failPatchStatus != 0 {
						writeError(w, enc, tt.failPatchStatus, "internal server error")
						return
					}

					docBytes, err := json.Marshal(node)
					if err != nil {
						t.Errorf("marshal node: %v", err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					var doc map[string]any
					if err = json.Unmarshal(docBytes, &doc); err != nil {
						t.Errorf("unmarshal node map: %v", err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}

					switch r.Header.Get("Content-Type") {
					case string(types.JSONPatchType):
						var ops []struct {
							Value any    `json:"value"`
							Op    string `json:"op"`
							Path  string `json:"path"`
						}
						if err = json.NewDecoder(r.Body).Decode(&ops); err != nil {
							t.Errorf("decode json patch: %v", err)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						for _, op := range ops {
							if op.Op == "replace" && op.Path == "/spec/unschedulable" {
								specMap, _ := doc["spec"].(map[string]any)
								if _, exists := specMap["unschedulable"]; !exists {
									writeError(w, enc, http.StatusUnprocessableEntity, `replace operation does not apply: doc is missing path: "/spec/unschedulable"`)
									return
								}
								specMap["unschedulable"] = op.Value
							}
						}
					case string(types.MergePatchType), string(types.StrategicMergePatchType):
						var patchObj map[string]any
						if err = json.NewDecoder(r.Body).Decode(&patchObj); err != nil {
							t.Errorf("decode merge patch: %v", err)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						doc = applyMergePatchMap(doc, patchObj)
					default:
						writeError(w, enc, http.StatusUnsupportedMediaType, "unsupported content type")
						return
					}

					patchedBytes, err := json.Marshal(doc)
					if err != nil {
						t.Errorf("marshal patched node: %v", err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					var updated corev1.Node
					if err = json.Unmarshal(patchedBytes, &updated); err != nil {
						t.Errorf("unmarshal patched node: %v", err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					node = updated
					_ = enc.Encode(node)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			cs, err := kubernetes.NewForConfig(&rest.Config{
				Host:          server.URL,
				ContentConfig: rest.ContentConfig{ContentType: "application/json"},
			})
			if err != nil {
				t.Fatal(err)
			}

			a := Actionner{client: &k8s.Client{Clientset: cs}}
			event := &events.Event{
				OutputFields: map[string]any{
					"k8s.ns.name":  "default",
					"k8s.pod.name": "web-0",
				},
			}

			logLine, data, runErr := a.Run(event, nil)
			if data != nil {
				t.Fatalf("expected nil data, got %#v", data)
			}
			if tt.wantErr {
				if runErr == nil {
					t.Fatalf("expected error, got nil")
				}
				if logLine.Status != utils.FailureStr {
					t.Fatalf("expected status %q, got %q", utils.FailureStr, logLine.Status)
				}
				if logLine.Objects["node"] != "node-1" {
					t.Fatalf("expected objects[node]=node-1, got %#v", logLine.Objects)
				}
				return
			}

			if runErr != nil {
				t.Fatalf("unexpected error: %v", runErr)
			}
			if logLine.Status != utils.SuccessStr {
				t.Fatalf("expected status %q, got %q (err=%q)", utils.SuccessStr, logLine.Status, logLine.Error)
			}
			if logLine.Objects["node"] != "node-1" {
				t.Fatalf("expected objects[node]=node-1, got %#v", logLine.Objects)
			}

			mu.Lock()
			defer mu.Unlock()
			if !node.Spec.Unschedulable {
				t.Fatalf("expected node.Spec.Unschedulable=true, got false")
			}
			if node.Spec.PodCIDR != wantPodCIDR {
				t.Fatalf("PodCIDR changed: got %q, want %q", node.Spec.PodCIDR, wantPodCIDR)
			}
			if node.Spec.ProviderID != wantProviderID {
				t.Fatalf("ProviderID changed: got %q, want %q", node.Spec.ProviderID, wantProviderID)
			}
			if !reflect.DeepEqual(node.Labels, wantLabels) {
				t.Fatalf("Labels changed: got %#v, want %#v", node.Labels, wantLabels)
			}
		})
	}
}
