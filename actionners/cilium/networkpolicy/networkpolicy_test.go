package networkpolicy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	ciliumLabels "github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sclient "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/falcosecurity/falco-talon/configuration"
	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
)

func TestCreateAllowNamespaceEgressRuleUsesAllowNamespaces(t *testing.T) {
	rule := createAllowNamespaceEgressRule(Parameters{
		AllowNamespaces: []string{"blue-ns", "green-ns"},
	})

	if rule == nil {
		t.Fatal("expected a namespace egress rule when allow_namespaces is configured")
	}

	if len(rule.ToEndpoints) != 1 {
		t.Fatalf("expected one endpoint selector, got %d", len(rule.ToEndpoints))
	}

	selector := rule.ToEndpoints[0].LabelSelector
	if selector == nil {
		t.Fatal("expected namespace rule to define a label selector")
	}

	if len(selector.MatchExpressions) != 1 {
		t.Fatalf("expected one match expression, got %d", len(selector.MatchExpressions))
	}

	expr := selector.MatchExpressions[0]
	if expr.Key != namespaceKey {
		t.Fatalf("expected selector key %q, got %q", namespaceKey, expr.Key)
	}

	if len(expr.Values) != 2 || expr.Values[0] != "blue-ns" || expr.Values[1] != "green-ns" {
		t.Fatalf("expected selector values to preserve configured namespaces, got %#v", expr.Values)
	}
}

// endpoint returns the labels that Cilium gives to a pod
func endpoint(namespace string, podLabels map[string]string) ciliumLabels.LabelArray {
	all := map[string]string{
		"io.kubernetes.pod.namespace":                                namespace,
		"io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name": namespace,
	}
	for key, value := range podLabels {
		all[key] = value
	}
	return ciliumLabels.Map2Labels(all, ciliumLabels.LabelSourceK8s).LabelArray()
}

// TestRunCreatesPolicyWithMatchingSelectors reads the created policy as the Cilium agent does
func TestRunCreatesPolicyWithMatchingSelectors(t *testing.T) {
	podLabels := map[string]string{"app": "web", "app.kubernetes.io/name": "web"}
	var created v2.CiliumNetworkPolicy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var answer any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/namespaces/shop/pods/web":
			answer = corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Labels: podLabels},
			}
		case "POST /apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies":
			if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			answer = created
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(metav1.Status{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
				Status:   metav1.StatusFailure,
				Reason:   metav1.StatusReasonNotFound,
				Code:     http.StatusNotFound,
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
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

	event := &events.Event{OutputFields: map[string]any{
		"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": "203.0.113.7",
	}}
	action := &rules.Action{Parameters: map[string]any{"allow_namespaces": []string{"blue-ns", "green-ns"}}}
	if _, _, err = Register().Run(event, action); err != nil {
		t.Fatalf("run: %v", err)
	}

	parsed, err := created.Parse()
	if err != nil {
		t.Fatalf("parse the created policy: %v", err)
	}
	if len(parsed) != 1 || len(parsed[0].Egress) != 1 || len(parsed[0].Egress[0].ToEndpoints) != 1 {
		t.Fatalf("expected one rule with one egress endpoint selector, got %+v", parsed)
	}

	if selector := parsed[0].EndpointSelector; !selector.Matches(endpoint("shop", podLabels)) {
		t.Errorf("the policy does not select the pod: %s", selector.String())
	}
	allowed := parsed[0].Egress[0].ToEndpoints[0]
	for _, namespace := range []string{"blue-ns", "green-ns"} {
		if !allowed.Matches(endpoint(namespace, nil)) {
			t.Errorf("the policy does not allow the namespace %q: %s", namespace, allowed.String())
		}
	}
	for _, namespace := range []string{"shop", "other-ns"} {
		if allowed.Matches(endpoint(namespace, nil)) {
			t.Errorf("the policy allows the namespace %q: %s", namespace, allowed.String())
		}
	}
}

func TestRunUpdatesPolicyWithoutDuplicatingRules(t *testing.T) {
	podLabels := map[string]string{"app": "web"}
	params := Parameters{
		AllowCIDR:       []string{"192.168.1.0/24"},
		AllowNamespaces: []string{"blue-ns"},
	}
	existing := v2.CiliumNetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "web",
			Namespace:       "shop",
			ResourceVersion: "1",
		},
		Spec: &api.Rule{
			EndpointSelector: api.NewESFromK8sLabelSelector(
				ciliumLabels.LabelSourceK8sKeyPrefix,
				&v1.LabelSelector{MatchLabels: podLabels},
			),
			EgressDeny: []api.EgressDenyRule{
				*createDenyEgressRule([]string{"203.0.113.1/32"}),
				*createDenyEgressRule([]string{"203.0.113.2/32"}),
			},
			Egress: []api.EgressRule{
				*createAllowCIDREgressRule(params),
				*createAllowNamespaceEgressRule(params),
			},
		},
	}

	var updated v2.CiliumNetworkPolicy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var answer any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/namespaces/shop/pods/web":
			answer = corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Labels: podLabels},
			}
		case "GET /apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies/web":
			answer = &existing
		case "PUT /apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies/web":
			if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			existing = updated
			answer = &updated
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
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

	action := &rules.Action{Parameters: map[string]any{
		"allow_cidr":       []string{"192.168.1.0/24"},
		"allow_namespaces": []string{"blue-ns"},
	}}

	// 1) New remote IP should be appended once, without duplicating existing Egress rules.
	eventNew := &events.Event{OutputFields: map[string]any{
		"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": "203.0.113.3",
	}}
	if _, _, err := Register().Run(eventNew, action); err != nil {
		t.Fatalf("run (new IP): %v", err)
	}
	if len(updated.Spec.EgressDeny) != 3 {
		t.Errorf("expected 3 EgressDeny rules after adding new IP, got %d", len(updated.Spec.EgressDeny))
	}
	if len(updated.Spec.Egress) != 2 {
		t.Errorf("expected 2 Egress rules without duplicates, got %d", len(updated.Spec.Egress))
	}

	// 2) Already-present remote IP should not be appended again.
	eventDup := &events.Event{OutputFields: map[string]any{
		"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": "203.0.113.1",
	}}
	if _, _, err := Register().Run(eventDup, action); err != nil {
		t.Fatalf("run (existing IP): %v", err)
	}
	if len(updated.Spec.EgressDeny) != 3 {
		t.Errorf("expected 3 EgressDeny rules after repeating existing IP, got %d", len(updated.Spec.EgressDeny))
	}
	if len(updated.Spec.Egress) != 2 {
		t.Errorf("expected 2 Egress rules after repeating existing IP, got %d", len(updated.Spec.Egress))
	}
}

func TestRunUpdatesPolicyWithEmptyRules(t *testing.T) {
	podLabels := map[string]string{"app": "web"}
	existing := v2.CiliumNetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "web",
			Namespace:       "shop",
			ResourceVersion: "1",
		},
		Spec: &api.Rule{
			EndpointSelector: api.NewESFromK8sLabelSelector(
				ciliumLabels.LabelSourceK8sKeyPrefix,
				&v1.LabelSelector{MatchLabels: podLabels},
			),
		},
	}

	var updated v2.CiliumNetworkPolicy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var answer any
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/namespaces/shop/pods/web":
			answer = corev1.Pod{
				TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
				ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Labels: podLabels},
			}
		case "GET /apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies/web":
			answer = &existing
		case "PUT /apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies/web":
			if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			answer = &updated
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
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

	event := &events.Event{OutputFields: map[string]any{
		"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": "203.0.113.9",
	}}
	action := &rules.Action{Parameters: map[string]any{
		"allow_cidr":       []string{"192.168.1.0/24"},
		"allow_namespaces": []string{"blue-ns"},
	}}
	if _, _, err := Register().Run(event, action); err != nil {
		t.Fatalf("run: %v", err)
	}

	if len(updated.Spec.EgressDeny) != 1 {
		t.Errorf("expected 1 EgressDeny rule when existing slice is empty, got %d", len(updated.Spec.EgressDeny))
	}
	if len(updated.Spec.Egress) != 2 {
		t.Errorf("expected 2 Egress rules when existing slice is empty, got %d", len(updated.Spec.Egress))
	}
}

// TestRunDeniesOnlyTheRemoteIPs runs the action once per IP, the first run creates the policy and the next ones update it
func TestRunDeniesOnlyTheRemoteIPs(t *testing.T) {
	const policiesPath = "/apis/cilium.io/v2/namespaces/shop/ciliumnetworkpolicies"
	var stored *v2.CiliumNetworkPolicy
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
			stored = new(v2.CiliumNetworkPolicy)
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
	var want []string
	for _, remote := range []struct{ ip, cidr string }{
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::2", "2001:db8::2/128"},
		{"203.0.113.7", "203.0.113.7/32"},
	} {
		event := &events.Event{OutputFields: map[string]any{
			"k8s.pod.name": "web", "k8s.ns.name": "shop", "fd.rip": remote.ip,
		}}
		if _, _, err := Register().Run(event, action); err != nil {
			t.Fatalf("run (%v): %v", remote.ip, err)
		}

		parsed, err := stored.Parse()
		if err != nil {
			t.Fatalf("parse the policy: %v", err)
		}
		var got []string
		for _, rule := range parsed[0].EgressDeny {
			got = append(got, rule.ToCIDR.StringSlice()...)
		}
		want = append(want, remote.cidr)
		if !slices.Equal(got, want) {
			t.Errorf("denied CIDRs after the event for %v: got %v, want %v", remote.ip, got, want)
		}
	}
}
