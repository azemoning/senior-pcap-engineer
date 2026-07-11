package capture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/senior-pcap-engineer/spe/internal/k8s"
	"github.com/senior-pcap-engineer/spe/internal/resolver"
)

type Capturer interface {
	CapturePod(ctx context.Context, target resolver.PodTarget, opts TcpdumpOpts) (<-chan []byte, <-chan error, error)
	Cleanup(ctx context.Context, namespace, podName string) error
}

type CaptureOpts struct {
	Duration   string
	Packets    int
	Filter     string
	Mode       string // "fanout" or "merge"
	OutputDir  string
	DebugImage string
	K8sVersion string
}

func (o CaptureOpts) GetDuration() (time.Duration, error) {
	if o.Duration == "" {
		return 0, nil
	}
	return time.ParseDuration(o.Duration)
}

type CaptureSession struct {
	ID        string
	Targets   []resolver.PodTarget
	Opts      CaptureOpts
	StartTime time.Time
	Status    string
	Files     []string
}

type Engine struct {
	client *k8s.Client
}

func NewEngine(client *k8s.Client) *Engine {
	return &Engine{client: client}
}

func (e *Engine) Start(ctx context.Context, targets []resolver.PodTarget, opts CaptureOpts) (*CaptureSession, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets to capture")
	}

	if opts.OutputDir == "" {
		opts.OutputDir = fmt.Sprintf("./spe-%s", time.Now().Format("20060102-150405"))
	}
	if err := os.MkdirAll(opts.OutputDir, 0755); err != nil {
		return nil, fmt.Errorf("creating output dir: %w", err)
	}

	session := &CaptureSession{
		ID:        fmt.Sprintf("spe-%s-%s", time.Now().Format("20060102"), randomHex(4)),
		Targets:   targets,
		Opts:      opts,
		StartTime: time.Now(),
		Status:    "running",
	}

	var capturer Capturer
	if e.supportsEphemeral(opts.K8sVersion) {
		capturer = NewEphemeralCapture(e.client, opts.DebugImage)
	} else {
		capturer = NewFallbackCapture(e.client)
	}

	captureCtx := ctx
	if opts.Duration != "" {
		duration, err := opts.GetDuration()
		if err != nil {
			return nil, fmt.Errorf("invalid duration: %w", err)
		}
		var cancel context.CancelFunc
		captureCtx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}

	var wg sync.WaitGroup
	filesCh := make(chan string, len(targets))
	errorsCh := make(chan error, len(targets))

	for _, target := range targets {
		wg.Add(1)
		go func(t resolver.PodTarget) {
			defer wg.Done()
			file, err := e.captureOne(captureCtx, capturer, t, opts)
			if err != nil {
				errorsCh <- fmt.Errorf("capturing %s/%s: %w", t.Namespace, t.Name, err)
				return
			}
			filesCh <- file
		}(target)
	}

	go func() {
		wg.Wait()
		close(filesCh)
		close(errorsCh)
	}()

	var files []string
	var errs []error
	for f := range filesCh {
		files = append(files, f)
	}
	for err := range errorsCh {
		errs = append(errs, err)
	}

	if len(files) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("all captures failed: %v", errs[0])
	}

	session.Files = files
	session.Status = "completed"
	return session, nil
}

func (e *Engine) captureOne(ctx context.Context, capturer Capturer, target resolver.PodTarget, opts CaptureOpts) (string, error) {
	tcpdumpOpts := TcpdumpOpts{
		Filter:  opts.Filter,
		Packets: opts.Packets,
	}

	outCh, errCh, err := capturer.CapturePod(ctx, target, tcpdumpOpts)
	if err != nil {
		return "", err
	}

	filename := filepath.Join(opts.OutputDir, target.Namespace, target.Name+".pcap")
	if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
		return "", err
	}

	f, err := os.Create(filename)
	if err != nil {
		return "", err
	}
	defer f.Close()

	// Drain all data from channels until they close or context expires
	for {
		select {
		case chunk, ok := <-outCh:
			if !ok {
				// outCh closed — drain errCh then return
				select {
				case captureErr := <-errCh:
					if captureErr != nil {
						return filename, captureErr
					}
				default:
				}
				return filename, nil
			}
			if _, err := f.Write(chunk); err != nil {
				return "", err
			}
		case captureErr, ok := <-errCh:
			if ok && captureErr != nil {
				// Error from capture — still drain remaining data
				for chunk := range outCh {
					f.Write(chunk)
				}
				return filename, captureErr
			}
		case <-ctx.Done():
			// Timeout — drain remaining buffered data before returning
			for {
				select {
				case chunk, ok := <-outCh:
					if !ok {
						return filename, nil
					}
					f.Write(chunk)
				default:
					return filename, nil
				}
			}
		}
	}
}

func (e *Engine) supportsEphemeral(version string) bool {
	if version == "" {
		return true
	}
	if strings.HasPrefix(version, "1.1") ||
		version == "1.20" ||
		version == "1.21" ||
		version == "1.22" {
		return false
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("random hex: %v", err))
	}
	return hex.EncodeToString(b)
}
