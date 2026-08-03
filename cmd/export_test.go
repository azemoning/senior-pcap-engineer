package cmd

import (
	"os"
	"testing"
	"time"

	"github.com/azemoning/senior-pcap-engineer/internal/session"
)

func TestExportRequiresArg(t *testing.T) {
	rootCmd.SetArgs([]string{"export"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing arg")
	}
}

func TestExportSessionNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	rootCmd.SetArgs([]string{"export", "nonexistent", "--upload", "s3://bucket/key"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing session")
	}
}

func TestExportNotCompleted(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	session.Save(&session.Session{
		ID:        "test-running",
		StartedAt: time.Now(),
		Status:    "running",
	})

	rootCmd.SetArgs([]string{"export", "test-running", "--upload", "s3://bucket/key"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for non-completed session")
	}
}

func TestExportMissingUploadFlag(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	session.Save(&session.Session{
		ID:        "test-completed",
		StartedAt: time.Now(),
		Status:    "completed",
	})

	// Reset the flag to avoid test pollution from previous runs
	exportUploadURL = ""
	exportCmd.Flags().Lookup("upload").Changed = false
	rootCmd.SetArgs([]string{"export", "test-completed"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing --upload flag")
	}
	if got := err.Error(); got != `required flag(s) "upload" not set` {
		t.Fatalf("expected 'required flag' error, got: %s", got)
	}
}
