package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Session struct {
	ID         string            `json:"id"`
	StartedAt  time.Time         `json:"started_at"`
	EndedAt    *time.Time        `json:"ended_at,omitempty"`
	Status     string            `json:"status"`
	Flags      map[string]string `json:"flags"`
	Targets    []string          `json:"targets"`
	OutputDir  string            `json:"output_dir"`
	UploadedTo *string           `json:"uploaded_to,omitempty"`
	Files      []string          `json:"files,omitempty"`
}

func configDir() string {
	if dir := os.Getenv("SPE_CONFIG_DIR"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".spe")
}

func sessionsDir() string {
	return filepath.Join(configDir(), "sessions")
}

func Save(s *Session) error {
	dir := sessionsDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating sessions dir: %w", err)
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling session: %w", err)
	}

	path := filepath.Join(dir, s.ID+".json")
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing session: %w", err)
	}

	return nil
}

func Load(id string) (*Session, error) {
	path := filepath.Join(sessionsDir(), id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading session: %w", err)
	}

	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parsing session: %w", err)
	}

	return &s, nil
}

func List() ([]Session, error) {
	dir := sessionsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading sessions dir: %w", err)
	}

	var sessions []Session
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := entry.Name()[:len(entry.Name())-5]
		s, err := Load(id)
		if err != nil {
			continue
		}
		sessions = append(sessions, *s)
	}

	return sessions, nil
}
