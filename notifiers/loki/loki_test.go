package loki

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/falcosecurity/falco-talon/utils"
)

func TestExampleUsesURLSetting(t *testing.T) {
	if !strings.Contains(Example, "url:") {
		t.Fatalf("expected loki example to use url setting, got:\n%s", Example)
	}
	if strings.Contains(Example, "host_port:") {
		t.Fatalf("expected loki example to stop using host_port setting, got:\n%s", Example)
	}
}

func TestRunSendsCredentialsAndCustomHeaders(t *testing.T) {
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("talon:secret"))

	for name, tc := range map[string]struct {
		fields map[string]any
		want   string
	}{
		"no authentication": {
			fields: map[string]any{},
			want:   "",
		},
		"user without api_key": {
			fields: map[string]any{"user": "talon"},
			want:   "",
		},
		"user and api_key": {
			fields: map[string]any{"user": "talon", "api_key": "secret"},
			want:   basicAuth,
		},
		"custom headers": {
			fields: map[string]any{"custom_headers": map[string]any{"Authorization": "Bearer secret"}},
			want:   "Bearer secret",
		},
	} {
		t.Run(name, func(t *testing.T) {
			previous := parameters
			t.Cleanup(func() { parameters = previous })

			requests := make(chan http.Header, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.Header
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()

			tc.fields["url"] = server.URL
			tc.fields["tenant"] = "team-a"
			if err := Register().Init(tc.fields); err != nil {
				t.Fatalf("Init: %v", err)
			}
			if err := Register().Run(utils.LogLine{Message: "test"}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(requests) != 1 {
				t.Fatal("Run did not send the log")
			}
			headers := <-requests
			if got := headers.Get("Authorization"); got != tc.want {
				t.Errorf("Authorization = %q, want %q", got, tc.want)
			}
			if got := headers.Get("X-Scope-OrgID"); got != "team-a" {
				t.Errorf("X-Scope-OrgID = %q, want team-a", got)
			}
		})
	}
}
