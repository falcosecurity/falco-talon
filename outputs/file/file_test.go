// SPDX-License-Identifier: Apache-2.0

package file

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/utils"
)

func TestRunExpandsEnvInDestination(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TALON_FILE_TEST_DIR", tmpDir)

	cases := []struct {
		name        string
		destination string
	}{
		{name: "with trailing slash", destination: "$TALON_FILE_TEST_DIR/"},
		{name: "braced without trailing slash", destination: "${TALON_FILE_TEST_DIR}"},
	}

	out := Register()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output := &rules.Output{
				Parameters: map[string]any{
					"destination": tc.destination,
				},
			}
			if err := out.Checks(output); err != nil {
				t.Fatalf("Checks(%q) unexpected error: %v", tc.destination, err)
			}

			payload := []byte("pod log contents")
			data := &models.Data{
				Name:    "pod.log",
				Objects: map[string]string{"namespace": "default", "pod": "demo"},
				Bytes:   payload,
			}

			logLine, err := out.Run(output, data)
			if err != nil {
				t.Fatalf("Run(%q) unexpected error: %v", tc.destination, err)
			}
			if logLine.Status != utils.SuccessStr {
				t.Fatalf("expected status %q, got %q", utils.SuccessStr, logLine.Status)
			}

			dst := logLine.Objects["destination"]
			if filepath.Dir(dst) != tmpDir {
				t.Fatalf("expected file in %q, got %q", tmpDir, dst)
			}

			got, err := os.ReadFile(dst) // #nosec G304 -- test reads file written to t.TempDir()
			if err != nil {
				t.Fatalf("read written file %q: %v", dst, err)
			}
			if string(got) != string(payload) {
				t.Fatalf("expected payload %q, got %q", payload, got)
			}
		})
	}
}

func TestRunLiteralDestination(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	output := &rules.Output{
		Parameters: map[string]any{
			"destination": tmpDir,
		},
	}
	out := Register()
	if err := out.Checks(output); err != nil {
		t.Fatalf("Checks unexpected error: %v", err)
	}

	payload := []byte("literal destination contents")
	data := &models.Data{
		Name:    "event.log",
		Objects: map[string]string{"hostname": "node-1"},
		Bytes:   payload,
	}

	logLine, err := out.Run(output, data)
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if logLine.Status != utils.SuccessStr {
		t.Fatalf("expected status %q, got %q", utils.SuccessStr, logLine.Status)
	}

	got, err := os.ReadFile(logLine.Objects["destination"])
	if err != nil {
		t.Fatalf("read written file: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("expected payload %q, got %q", payload, got)
	}
}

func TestChecksNonExistentDestination(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	t.Setenv("TALON_MISSING_DIR", missingDir)

	out := Register()
	output := &rules.Output{
		Parameters: map[string]any{
			"destination": "$TALON_MISSING_DIR",
		},
	}
	err := out.Checks(output)
	if err == nil {
		t.Fatal("expected error for non-existent destination, got nil")
	}
	if !strings.Contains(err.Error(), missingDir) {
		t.Fatalf("expected error to mention expanded path %q, got %q", missingDir, err.Error())
	}
}

func TestChecksRegularFileDestination(t *testing.T) {
	t.Parallel()

	regularFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(regularFile, []byte("data"), 0600); err != nil {
		t.Fatalf("create regular file: %v", err)
	}

	out := Register()
	output := &rules.Output{
		Parameters: map[string]any{
			"destination": regularFile,
		},
	}
	err := out.Checks(output)
	if err == nil {
		t.Fatal("expected error for regular file destination, got nil")
	}
	if !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("expected error to mention not a folder, got %q", err.Error())
	}
}
