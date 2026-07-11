package capture

import (
	"testing"
	"time"
)

func TestCaptureOpts_DurationParsing(t *testing.T) {
	opts := CaptureOpts{Duration: "5m"}
	d, err := opts.GetDuration()
	if err != nil {
		t.Fatalf("GetDuration failed: %v", err)
	}
	if d != 5*time.Minute {
		t.Errorf("expected 5m, got %v", d)
	}
}

func TestCaptureOpts_InvalidDuration(t *testing.T) {
	opts := CaptureOpts{Duration: "invalid"}
	_, err := opts.GetDuration()
	if err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestCaptureOpts_EmptyDuration(t *testing.T) {
	opts := CaptureOpts{}
	d, err := opts.GetDuration()
	if err != nil {
		t.Fatalf("GetDuration failed: %v", err)
	}
	if d != 0 {
		t.Errorf("expected 0 for empty duration, got %v", d)
	}
}

func TestNewEngine(t *testing.T) {
	engine := NewEngine(nil)
	if engine == nil {
		t.Fatal("expected non-nil Engine")
	}
}

func TestEngine_Start_NoTargets(t *testing.T) {
	engine := NewEngine(nil)
	_, err := engine.Start(nil, nil, CaptureOpts{})
	if err == nil {
		t.Error("expected error for no targets")
	}
}

func TestRandomHex(t *testing.T) {
	h := randomHex(4)
	if len(h) != 8 {
		t.Errorf("expected 8 chars, got %d", len(h))
	}
	h2 := randomHex(4)
	if h == h2 {
		t.Error("expected different random hex values")
	}
}
