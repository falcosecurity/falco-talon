// SPDX-License-Identifier: Apache-2.0

package cordon

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

// TestCordonRun checks the patch request sent by the actionner and how it reports the answer.
// It does not emulate how the API server applies a patch.
func TestCordonRun(t *testing.T) {
	tests := []struct {
		name       string
		wantStatus string
		patchCode  int
	}{
		{name: "patch accepted", wantStatus: utils.SuccessStr, patchCode: http.StatusOK},
		{name: "patch error is propagated", wantStatus: utils.FailureStr, patchCode: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var contentType, body string
			patches := 0

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				code := http.StatusOK
				var resp any = corev1.Node{
					TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
					ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
				}

				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/namespaces/default/pods/web-0":
					resp = corev1.Pod{
						TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
						ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "default"},
						Spec:       corev1.PodSpec{NodeName: "node-1"},
					}
				case "GET /api/v1/nodes/node-1":
				case "PATCH /api/v1/nodes/node-1":
					b, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("read patch body: %v", err)
					}
					patches++
					contentType, body = r.Header.Get("Content-Type"), string(b)
					code = tt.patchCode
					if code != http.StatusOK {
						resp = metav1.Status{
							TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
							Status:   metav1.StatusFailure,
							Message:  "patch refused",
						}
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					code = http.StatusNotFound
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(resp)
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
			logLine, _, runErr := a.Run(&events.Event{
				OutputFields: map[string]any{
					"k8s.ns.name":  "default",
					"k8s.pod.name": "web-0",
				},
			}, nil)

			if patches != 1 {
				t.Fatalf("expected 1 patch request, got %d", patches)
			}
			if contentType != string(types.MergePatchType) {
				t.Errorf("expected content type %q, got %q", types.MergePatchType, contentType)
			}
			if want := `{"spec":{"unschedulable":true}}`; body != want {
				t.Errorf("expected patch %s, got %s", want, body)
			}
			if wantErr := tt.wantStatus == utils.FailureStr; (runErr != nil) != wantErr {
				t.Errorf("expected error: %t, got %v", wantErr, runErr)
			}
			if logLine.Status != tt.wantStatus {
				t.Errorf("expected status %q, got %q", tt.wantStatus, logLine.Status)
			}
			if logLine.Objects["node"] != "node-1" {
				t.Errorf("expected objects[node]=node-1, got %v", logLine.Objects)
			}
		})
	}
}
