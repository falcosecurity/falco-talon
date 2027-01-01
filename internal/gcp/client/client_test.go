package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/falcosecurity/falco-talon/configuration"
)

func writeServiceAccountJSON(t *testing.T, projectID string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal private key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})

	payload := map[string]string{ //nolint:gosec // test fixture with ephemeral RSA key
		"type":           "service_account",
		"project_id":     projectID,
		"private_key_id": "test-key-id",
		"private_key":    string(pemBytes),
		"client_email":   "talon@test-project.iam.gserviceaccount.com",
		"client_id":      "123456789012345678901",
		"auth_uri":       "https://accounts.google.com/o/oauth2/auth",
		"token_uri":      "https://oauth2.googleapis.com/token",
	}

	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("failed to marshal service account JSON: %v", err)
	}

	path := filepath.Join(t.TempDir(), "sa.json")
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("failed to write service account file: %v", err)
	}
	return path
}

func resetClientState(t *testing.T) {
	t.Helper()

	cfg := configuration.GetConfiguration()
	prevPath := cfg.GcpConfig.CredentialsPath
	prevClient := gcpClient

	gcpClient = nil
	once = sync.Once{}

	t.Cleanup(func() {
		cfg.GcpConfig.CredentialsPath = prevPath
		gcpClient = prevClient
		once = sync.Once{}
	})
}

func TestInitWithCredentialsPath(t *testing.T) {
	resetClientState(t)

	saPath := writeServiceAccountJSON(t, "test-project-123")
	configuration.GetConfiguration().GcpConfig.CredentialsPath = saPath

	if err := Init(); err != nil {
		t.Fatalf("Init() with credentials_path failed: %v", err)
	}

	c, err := GetGCPClient()
	if err != nil {
		t.Fatalf("GetGCPClient() failed: %v", err)
	}
	if c == nil {
		t.Fatal("GetGCPClient() returned nil client")
	}
	if got := c.ProjectID(); got != "test-project-123" {
		t.Fatalf("ProjectID() = %q, want %q", got, "test-project-123")
	}
}

func TestInitWithMissingCredentialsPath(t *testing.T) {
	resetClientState(t)

	missing := filepath.Join(t.TempDir(), "missing.json")
	configuration.GetConfiguration().GcpConfig.CredentialsPath = missing

	err := Init()
	if err == nil {
		t.Fatal("expected error when credentials_path does not exist, got nil")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got: %v", err)
	}
}

func TestInitWithInvalidCredentialsFile(t *testing.T) {
	resetClientState(t)

	badPath := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(badPath, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("failed to write invalid file: %v", err)
	}
	configuration.GetConfiguration().GcpConfig.CredentialsPath = badPath

	err := Init()
	if err == nil {
		t.Fatal("expected error for invalid credentials JSON, got nil")
	}
	if !strings.Contains(err.Error(), "unable to load credentials from file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitWithEmptyCredentialsPathUsesDefault(t *testing.T) {
	resetClientState(t)

	saPath := writeServiceAccountJSON(t, "default-project-456")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saPath)
	configuration.GetConfiguration().GcpConfig.CredentialsPath = ""

	if err := Init(); err != nil {
		t.Fatalf("Init() with default credentials failed: %v", err)
	}

	c, err := GetGCPClient()
	if err != nil {
		t.Fatalf("GetGCPClient() failed: %v", err)
	}
	if got := c.ProjectID(); got != "default-project-456" {
		t.Fatalf("ProjectID() = %q, want %q", got, "default-project-456")
	}
}
