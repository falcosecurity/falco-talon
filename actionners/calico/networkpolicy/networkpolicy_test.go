package networkpolicy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	networkingv3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sclient "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
)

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

// TestRunDeniesOnlyTheRemoteIPs runs the action once per IP, the first run creates the policy and the next ones update it
func TestRunDeniesOnlyTheRemoteIPs(t *testing.T) {
	const policiesPath = "/apis/projectcalico.org/v3/namespaces/shop/networkpolicies"
	var stored *networkingv3.NetworkPolicy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/namespaces/shop/pods/web":
			_ = json.NewEncoder(w).Encode(corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Labels: map[string]string{"app": "web"}},
			})
			return
		case "POST " + policiesPath, "PUT " + policiesPath + "/web":
			stored = new(networkingv3.NetworkPolicy)
			if err := json.NewDecoder(r.Body).Decode(stored); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if stored == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(metav1.Status{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
				Status:   metav1.StatusFailure,
				Reason:   metav1.StatusReasonNotFound,
				Code:     http.StatusNotFound,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(stored)
	}))
	defer server.Close()

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	content := `{"apiVersion":"v1","kind":"Config","current-context":"c",
"clusters":[{"name":"c","cluster":{"server":"` + server.URL + `"}}],
"contexts":[{"name":"c","context":{"cluster":"c"}}]}`
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	configuration.GetConfiguration().KubeConfig = kubeconfig
	if err := Register().Init(); err != nil {
		t.Fatalf("init: %v", err)
	}
	restCfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		t.Fatalf("build rest config: %v", err)
	}
	k8s.GetClient().Clientset, err = k8sclient.NewForConfig(restCfg)
	if err != nil {
		t.Fatalf("new k8s clientset: %v", err)
	}

	action := &rules.Action{Parameters: map[string]any{"allow_cidr": []string{"0.0.0.0/0", "::/0"}}}
	// Calico rejects the rules with both IPv4 and IPv6 CIDRs, so each family must have its own rule
	wantAllow := [][]string{{"0.0.0.0/0"}, {"::/0"}}
	for _, step := range []struct {
		ip       string
		wantDeny [][]string
	}{
		{"2001:db8::1", [][]string{{"2001:db8::1/128"}}},
		{"2001:db8::2", [][]string{{"2001:db8::1/128", "2001:db8::2/128"}}},
		{"203.0.113.7", [][]string{{"203.0.113.7/32"}, {"2001:db8::1/128", "2001:db8::2/128"}}},
		{"2001:db8::3", [][]string{{"203.0.113.7/32"}, {"2001:db8::1/128", "2001:db8::2/128", "2001:db8::3/128"}}},
	} {
		event := &events.Event{OutputFields: map[string]any{
			"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": step.ip,
		}}
		if _, _, err := Register().Run(event, action); err != nil {
			t.Fatalf("run (%v): %v", step.ip, err)
		}

		var gotDeny, gotAllow [][]string
		for _, rule := range stored.Spec.Egress {
			if rule.Action == actionDeny {
				gotDeny = append(gotDeny, rule.Destination.Nets)
			} else {
				gotAllow = append(gotAllow, rule.Destination.Nets)
			}
		}
		if !reflect.DeepEqual(gotDeny, step.wantDeny) {
			t.Errorf("CIDRs of the deny rules after the event for %v: got %v, want %v", step.ip, gotDeny, step.wantDeny)
		}
		if !reflect.DeepEqual(gotAllow, wantAllow) {
			t.Errorf("CIDRs of the allow rules after the event for %v: got %v, want %v", step.ip, gotAllow, wantAllow)
		}
	}
}
