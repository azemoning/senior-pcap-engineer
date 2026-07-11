package output

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPipeline_FanoutMode(t *testing.T) {
	tmpDir := t.TempDir()

	for _, name := range []string{"pod1.pcap", "pod2.pcap"} {
		path := filepath.Join(tmpDir, name)
		os.WriteFile(path, []byte("fake pcap data"), 0644)
	}

	p := NewPipeline()
	err := p.Process([]string{
		filepath.Join(tmpDir, "pod1.pcap"),
		filepath.Join(tmpDir, "pod2.pcap"),
	}, OutputOpts{
		Mode:      "fanout",
		Format:    "pcap",
		OutputDir: tmpDir,
	})
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	for _, name := range []string{"pod1.pcap", "pod2.pcap"} {
		path := filepath.Join(tmpDir, name)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			t.Errorf("expected %s to exist", name)
		}
	}
}

func TestPipeline_EmptyFiles(t *testing.T) {
	p := NewPipeline()
	err := p.Process(nil, OutputOpts{Mode: "fanout"})
	if err == nil {
		t.Fatal("expected error for empty files")
	}
}

func TestPipeline_UnknownMode(t *testing.T) {
	p := NewPipeline()
	err := p.Process([]string{"test.pcap"}, OutputOpts{Mode: "unknown"})
	if err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestEnsureDir(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "a", "b", "c")
	if err := EnsureDir(target); err != nil {
		t.Fatalf("EnsureDir failed: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("directory not created: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("expected directory")
	}
}

func TestPipeline_FanoutValidatesFiles(t *testing.T) {
	p := NewPipeline()
	err := p.Process([]string{"/nonexistent/file.pcap"}, OutputOpts{
		Mode:      "fanout",
		OutputDir: "/tmp",
	})
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}
