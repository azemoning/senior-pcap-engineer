package session

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveAndLoad(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	s := &Session{
		ID:        "spe-20260711-test",
		StartedAt: time.Now().Truncate(time.Second),
		Status:    "running",
		Flags: map[string]string{
			"namespace": "prod",
			"pod":       "api-*",
		},
		Targets:   []string{"api-1", "api-2"},
		OutputDir: "./spe-20260711-143000",
	}

	if err := Save(s); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load("spe-20260711-test")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if loaded.ID != s.ID {
		t.Errorf("expected ID %s, got %s", s.ID, loaded.ID)
	}
	if loaded.Status != s.Status {
		t.Errorf("expected status %s, got %s", s.Status, loaded.Status)
	}
}

func TestList(t *testing.T) {
	tmpDir := t.TempDir()
	os.Setenv("SPE_CONFIG_DIR", tmpDir)
	defer os.Unsetenv("SPE_CONFIG_DIR")

	for i := 0; i < 3; i++ {
		Save(&Session{
			ID:        filepath.Base(tmpDir) + "-" + string(rune('a'+i)),
			StartedAt: time.Now(),
			Status:    "completed",
		})
	}

	sessions, err := List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(sessions) != 3 {
		t.Errorf("expected 3 sessions, got %d", len(sessions))
	}
}
