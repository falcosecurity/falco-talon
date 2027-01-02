package client

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/falcosecurity/falco-talon/configuration"
)

const callerIdentityResponse = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/test</Arn>
    <UserId>AIDATEST</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
</GetCallerIdentityResponse>`

func resetClientState(t *testing.T) {
	t.Helper()

	cfg := configuration.GetConfiguration()
	previous := cfg.AwsConfig
	reset := func() {
		awsClient = nil
		once = sync.Once{}
	}

	reset()
	t.Cleanup(func() {
		cfg.AwsConfig = previous
		reset()
	})
}

// TestInitAppliesEachOption checks which access key and region sign the
// GetCallerIdentity request sent by Init. The environment stands for the
// default provider chain.
func TestInitAppliesEachOption(t *testing.T) {
	tests := []struct {
		name          string
		envRegion     string
		wantAccessKey string
		wantRegion    string
		config        configuration.AwsConfig
	}{
		{
			name:          "region only, no region in the environment",
			config:        configuration.AwsConfig{Region: "eu-west-1"},
			wantAccessKey: "env-key",
			wantRegion:    "eu-west-1",
		},
		{
			name:          "region only, another region in the environment",
			config:        configuration.AwsConfig{Region: "eu-west-1"},
			envRegion:     "us-west-2",
			wantAccessKey: "env-key",
			wantRegion:    "eu-west-1",
		},
		{
			name:          "static credentials only",
			config:        configuration.AwsConfig{AccessKey: "config-key", SecretKey: "config-secret"},
			envRegion:     "us-west-2",
			wantAccessKey: "config-key",
			wantRegion:    "us-west-2",
		},
		{
			name:          "region and static credentials",
			config:        configuration.AwsConfig{Region: "eu-west-1", AccessKey: "config-key", SecretKey: "config-secret"},
			envRegion:     "us-west-2",
			wantAccessKey: "config-key",
			wantRegion:    "eu-west-1",
		},
		{
			name:          "access key without secret key",
			config:        configuration.AwsConfig{AccessKey: "config-key"},
			envRegion:     "us-west-2",
			wantAccessKey: "env-key",
			wantRegion:    "us-west-2",
		},
		{
			name:          "nothing configured",
			envRegion:     "us-west-2",
			wantAccessKey: "env-key",
			wantRegion:    "us-west-2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetClientState(t)

			var authorization string
			sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authorization = r.Header.Get("Authorization")
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write([]byte(callerIdentityResponse))
			}))
			t.Cleanup(sts.Close)

			missing := filepath.Join(t.TempDir(), "missing")
			t.Setenv("AWS_CONFIG_FILE", missing)
			t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
			t.Setenv("AWS_PROFILE", "")
			t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
			t.Setenv("AWS_ENDPOINT_URL_STS", sts.URL)
			t.Setenv("AWS_ACCESS_KEY_ID", "env-key")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
			t.Setenv("AWS_SESSION_TOKEN", "")
			// AWS_REGION would already have replaced aws.region when the
			// configuration was loaded.
			t.Setenv("AWS_REGION", "")
			t.Setenv("AWS_DEFAULT_REGION", tt.envRegion)

			configuration.GetConfiguration().AwsConfig = tt.config

			if err := Init(); err != nil {
				t.Fatalf("Init() failed: %v", err)
			}

			if got := GetAWSClient().GetRegion(); got != tt.wantRegion {
				t.Errorf("GetRegion() = %q, want %q", got, tt.wantRegion)
			}
			if !strings.Contains(authorization, "Credential="+tt.wantAccessKey+"/") {
				t.Errorf("request signed with %q, want access key %q", authorization, tt.wantAccessKey)
			}
			if !strings.Contains(authorization, "/"+tt.wantRegion+"/sts/") {
				t.Errorf("request signed with %q, want region %q", authorization, tt.wantRegion)
			}
		})
	}
}
