// SPDX-License-Identifier: Apache-2.0

package annotation

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

func applyAnnotationPatch(annotations map[string]string, ops []patch) (map[string]string, bool) {
	updated := make(map[string]string, len(annotations))
	for k, v := range annotations {
		updated[k] = v
	}
	for _, op := range ops {
		key := strings.ReplaceAll(strings.TrimPrefix(op.Path, metadataAnnotations), "~1", "/")
		switch op.Op {
		case "replace":
			updated[key] = op.Value
		case "remove":
			if _, ok := updated[key]; !ok {
				return annotations, false
			}
			delete(updated, key)
		}
	}
	return updated, true
}

func applyAnnotationMergePatch(annotations map[string]string, patchAnnotations map[string]*string) map[string]string {
	updated := make(map[string]string, len(annotations))
	for k, v := range annotations {
		updated[k] = v
	}
	for k, v := range patchAnnotations {
		if v == nil {
			delete(updated, k)
		} else {
			updated[k] = *v
		}
	}
	return updated
}

func TestRemoveAnnotations(t *testing.T) {
	const (
		podPath  = "/api/v1/namespaces/default/pods/web-0"
		nodePath = "/api/v1/nodes/node-1"
	)

	tests := []struct {
		initialAnnotations  map[string]string
		paramAnnotations    map[string]string
		wantAnnotations     map[string]string
		name                string
		level               string
		concurrentDeleteKey string
		failMergePatch422   bool
	}{
		{
			name:               "pod remove present and absent keys",
			level:              "pod",
			initialAnnotations: map[string]string{"present": "yes", "keep": "1"},
			paramAnnotations:   map[string]string{"present": "", "absent": ""},
			wantAnnotations:    map[string]string{"keep": "1"},
		},
		{
			name:               "node remove present and absent keys",
			level:              "node",
			initialAnnotations: map[string]string{"present": "yes", "keep": "1"},
			paramAnnotations:   map[string]string{"present": "", "absent": ""},
			wantAnnotations:    map[string]string{"keep": "1"},
		},
		{
			name:               "pod remove only absent keys",
			level:              "pod",
			initialAnnotations: map[string]string{"keep": "1"},
			paramAnnotations:   map[string]string{"absent": ""},
			wantAnnotations:    map[string]string{"keep": "1"},
		},
		{
			name:               "pod replace and remove mixed",
			level:              "pod",
			initialAnnotations: map[string]string{"old": "1", "keep": "2"},
			paramAnnotations:   map[string]string{"new": "val", "old": "", "missing": ""},
			wantAnnotations:    map[string]string{"new": "val", "keep": "2"},
		},
		{
			name:               "pod nil annotations with replace and absent remove",
			level:              "pod",
			initialAnnotations: nil,
			paramAnnotations:   map[string]string{"new": "val", "missing": ""},
			wantAnnotations:    map[string]string{"new": "val"},
		},
		{
			name:                "pod concurrent key deletion between GET and PATCH",
			level:               "pod",
			initialAnnotations:  map[string]string{"raced": "yes", "present": "yes", "keep": "1"},
			paramAnnotations:    map[string]string{"raced": "", "present": ""},
			wantAnnotations:     map[string]string{"keep": "1"},
			concurrentDeleteKey: "raced",
		},
		{
			name:               "pod patch 422 error is propagated",
			level:              "pod",
			initialAnnotations: map[string]string{"present": "yes"},
			paramAnnotations:   map[string]string{"present": ""},
			failMergePatch422:  true,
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
			node := corev1.Node{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
				ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
			}
			if tt.initialAnnotations != nil {
				copied := make(map[string]string, len(tt.initialAnnotations))
				for k, v := range tt.initialAnnotations {
					copied[k] = v
				}
				if tt.level == "node" {
					node.Annotations = copied
				} else {
					pod.Annotations = copied
				}
			}

			write422 := func(w http.ResponseWriter, enc *json.Encoder) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = enc.Encode(metav1.Status{
					TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
					Status:   metav1.StatusFailure,
					Message:  "the server rejected our request due to an error in our request",
					Reason:   metav1.StatusReasonInvalid,
					Code:     http.StatusUnprocessableEntity,
				})
			}

			handlePatch := func(w http.ResponseWriter, r *http.Request, enc *json.Encoder, annotations *map[string]string) bool {
				ct := r.Header.Get("Content-Type")
				if ct == string(types.MergePatchType) {
					if tt.failMergePatch422 {
						write422(w, enc)
						return false
					}
					var body struct {
						Metadata struct {
							Annotations map[string]*string `json:"annotations"`
						} `json:"metadata"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode merge patch: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return false
					}
					*annotations = applyAnnotationMergePatch(*annotations, body.Metadata.Annotations)
					return true
				}
				var ops []patch
				if err := json.NewDecoder(r.Body).Decode(&ops); err != nil {
					t.Errorf("decode json patch: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return false
				}
				next, ok := applyAnnotationPatch(*annotations, ops)
				if !ok {
					write422(w, enc)
					return false
				}
				*annotations = next
				return true
			}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "GET " + podPath:
					_ = enc.Encode(pod)
					if tt.concurrentDeleteKey != "" {
						delete(pod.Annotations, tt.concurrentDeleteKey)
					}
				case "PUT " + podPath:
					var updated corev1.Pod
					if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
						t.Errorf("decode pod update: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					pod = updated
					_ = enc.Encode(pod)
				case "PATCH " + podPath:
					if handlePatch(w, r, enc, &pod.Annotations) {
						_ = enc.Encode(pod)
					}
				case "GET " + nodePath:
					_ = enc.Encode(node)
					if tt.concurrentDeleteKey != "" {
						delete(node.Annotations, tt.concurrentDeleteKey)
					}
				case "PUT " + nodePath:
					var updated corev1.Node
					if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
						t.Errorf("decode node update: %v", err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					node = updated
					_ = enc.Encode(node)
				case "PATCH " + nodePath:
					if handlePatch(w, r, enc, &node.Annotations) {
						_ = enc.Encode(node)
					}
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
			action := &rules.Action{
				Parameters: map[string]any{
					"level":       tt.level,
					"annotations": tt.paramAnnotations,
				},
			}

			res, _, err := a.Run(event, action)
			if tt.failMergePatch422 {
				if err == nil {
					t.Fatalf("expected error on 422 patch failure, got nil")
				}
				if res.Status != utils.FailureStr {
					t.Fatalf("want status %q, got %q", utils.FailureStr, res.Status)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Status != utils.SuccessStr {
				t.Fatalf("want status %q, got %q", utils.SuccessStr, res.Status)
			}

			mu.Lock()
			got := pod.Annotations
			if tt.level == "node" {
				got = node.Annotations
			}
			mu.Unlock()

			if len(got) != len(tt.wantAnnotations) {
				t.Fatalf("want annotations %v, got %v", tt.wantAnnotations, got)
			}
			for k, wantV := range tt.wantAnnotations {
				if gotV, ok := got[k]; !ok || gotV != wantV {
					t.Fatalf("want annotations %v, got %v", tt.wantAnnotations, got)
				}
			}
		})
	}
}
