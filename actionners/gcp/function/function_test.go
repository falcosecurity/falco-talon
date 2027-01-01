package functions

import (
	"net/http"
	"testing"
	"time"

	"github.com/falcosecurity/falco-talon/internal/gcp/client"
)

func TestFunctionHTTPClient(t *testing.T) {
	c := &client.GCPClient{}
	transport := &http.Transport{}
	defaultClient := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}
	c.SetHTTPClient(defaultClient)

	configured := Parameters{GCPFunctionTimeout: 10}
	got := configured.httpClient(c)
	gotClient, ok := got.(*http.Client)
	if !ok {
		t.Fatalf("httpClient() returned %T, want *http.Client", got)
	}
	if gotClient == defaultClient {
		t.Fatal("httpClient() returned the shared default client instead of a clone")
	}
	if gotClient.Timeout != 10*time.Second {
		t.Errorf("timeout = %v, want 10s", gotClient.Timeout)
	}
	if gotClient.Transport != transport {
		t.Errorf("transport = %v, want %v", gotClient.Transport, transport)
	}
	if defaultClient.Timeout != 30*time.Second {
		t.Errorf("defaultClient.Timeout mutated to %v, want 30s", defaultClient.Timeout)
	}

	for _, timeout := range []int{0, -1} {
		params := Parameters{GCPFunctionTimeout: timeout}
		if params.httpClient(c) != defaultClient {
			t.Errorf("timeout %d did not use the original client", timeout)
		}
	}

	nilClient := &client.GCPClient{}
	fallback := configured.httpClient(nilClient)
	fallbackClient, ok := fallback.(*http.Client)
	if !ok || fallbackClient == nil {
		t.Fatalf("httpClient() with nil base returned %T (%v), want non-nil *http.Client", fallback, fallbackClient)
	}
	if fallbackClient.Timeout != 10*time.Second {
		t.Errorf("fallback timeout = %v, want 10s", fallbackClient.Timeout)
	}
}

func TestInformationUseContext(t *testing.T) {
	if !(Actionner{}).Information().UseContext {
		t.Fatal("Information().UseContext = false, want true: the event is forwarded with its context")
	}
}
