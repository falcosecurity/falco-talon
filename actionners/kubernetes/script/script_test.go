package script

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopyScriptCommand(t *testing.T) {
	if _, err := exec.LookPath("tee"); err != nil {
		t.Skip("tee binary not available")
	}

	const scriptContent = "#!/bin/sh\necho hello\n"

	t.Run("does not create stray redirect file in working directory", func(t *testing.T) {
		workDir := t.TempDir()
		target := filepath.Join(t.TempDir(), "talon-script.sh")

		argv := copyScriptCommand(target)
		cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // test executes command under test
		cmd.Dir = workDir
		cmd.Stdin = strings.NewReader(scriptContent)

		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("command %v failed: %v (output: %s)", argv, err, string(out))
		}

		got, err := os.ReadFile(target) //nolint:gosec // test reads temp file in t.TempDir()
		if err != nil {
			t.Fatalf("failed to read target script: %v", err)
		}
		if string(got) != scriptContent {
			t.Fatalf("script content = %q, want %q", string(got), scriptContent)
		}

		if _, err := os.Stat(filepath.Join(workDir, ">")); !os.IsNotExist(err) {
			t.Fatalf("unexpected file '>' created in working directory")
		}
	})

	t.Run("succeeds in read-only working directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("skipping read-only directory test as root")
		}

		workDir := t.TempDir()
		if err := os.Chmod(workDir, 0o500); err != nil { //nolint:gosec // read-only temp dir for test
			t.Fatalf("chmod workDir: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(workDir, 0o700) //nolint:gosec // restore temp dir permissions for cleanup
		})

		target := filepath.Join(t.TempDir(), "talon-script.sh")

		argv := copyScriptCommand(target)
		cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // test executes command under test
		cmd.Dir = workDir
		cmd.Stdin = strings.NewReader(scriptContent)

		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("command %v failed in read-only dir: %v (output: %s)", argv, err, string(out))
		}

		got, err := os.ReadFile(target) //nolint:gosec // test reads temp file in t.TempDir()
		if err != nil {
			t.Fatalf("failed to read target script: %v", err)
		}
		if string(got) != scriptContent {
			t.Fatalf("script content = %q, want %q", string(got), scriptContent)
		}
	})
}
