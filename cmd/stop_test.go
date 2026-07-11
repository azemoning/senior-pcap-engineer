package cmd

import (
	"os"
	"testing"
	"time"

	"github.com/senior-pcap-engineer/spe/internal/session"
)

func TestStopRequiresArg(t *testing.T) {
	rootCmd.SetArgs([]string{"stop"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing arg")
	}
}

func TestStopSessionNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	rootCmd.SetArgs([]string{"stop", "nonexistent"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing session")
	}
}

func TestStopNotRunning(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	session.Save(&session.Session{
		ID:        "test-completed",
		StartedAt: time.Now(),
		Status:    "completed",
	})

	rootCmd.SetArgs([]string{"stop", "test-completed"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error for non-running session")
	}
}

func TestStopPIDStub(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	session.Save(&session.Session{
		ID:        "test-running",
		StartedAt: time.Now(),
		Status:    "running",
	})

	rootCmd.SetArgs([]string{"stop", "test-running"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("expected error from PID stub")
	}
}
