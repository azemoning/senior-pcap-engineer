package cmd

import (
	"os"
	"testing"
	"time"

	"github.com/azemoning/senior-pcap-engineer/internal/session"
)

func TestListEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	rootCmd.SetArgs([]string{"list"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
}

func TestListWithSessions(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	for i := 0; i < 2; i++ {
		session.Save(&session.Session{
			ID:        "test-" + string(rune('a'+i)),
			StartedAt: time.Now().Truncate(time.Second),
			Status:    "completed",
			Targets:   []string{"ns/pod-1"},
		})
	}

	rootCmd.SetArgs([]string{"list"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
}
