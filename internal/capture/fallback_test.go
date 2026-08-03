package capture

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/client-go/tools/remotecommand"

	"github.com/azemoning/senior-pcap-engineer/internal/resolver"
)

type mockExecClient struct {
	execFn func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error)
}

func (m *mockExecClient) Exec(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
	if m.execFn != nil {
		return m.execFn(ctx, namespace, pod, container, command)
	}
	return nil, errors.New("exec not implemented")
}

type mockExecutor struct {
	streamFn func(ctx context.Context, options remotecommand.StreamOptions) error
}

func (m *mockExecutor) StreamWithContext(ctx context.Context, options remotecommand.StreamOptions) error {
	if m.streamFn != nil {
		return m.streamFn(ctx, options)
	}
	return nil
}

func (m *mockExecutor) Stream(options remotecommand.StreamOptions) error {
	return nil
}

func (m *mockExecutor) Resize(size remotecommand.TerminalSize) error {
	return nil
}

func TestNewFallbackCapture(t *testing.T) {
	client := &mockExecClient{}
	fc := NewFallbackCapture(client)
	if fc == nil {
		t.Fatal("expected non-nil FallbackCapture")
	}
}

func TestFallbackCapture_CapturePod_ExecError(t *testing.T) {
	fc := NewFallbackCapture(&mockExecClient{
		execFn: func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
			return nil, errors.New("exec not supported")
		},
	})

	target := resolver.PodTarget{
		Name:          "test-pod",
		Namespace:     "default",
		ContainerName: "main",
	}

	ctx := context.Background()
	_, _, err := fc.CapturePod(ctx, target, TcpdumpOpts{})
	if err == nil {
		t.Fatal("expected error when exec fails")
	}
}

func TestFallbackCapture_CapturePod_StreamsData(t *testing.T) {
	pcapData := []byte{0xd4, 0xc3, 0xb2, 0xa1}

	fc := NewFallbackCapture(&mockExecClient{
		execFn: func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
			return &mockExecutor{
				streamFn: func(ctx context.Context, options remotecommand.StreamOptions) error {
					_, err := options.Stdout.Write(pcapData)
					return err
				},
			}, nil
		},
	})

	target := resolver.PodTarget{
		Name:          "test-pod",
		Namespace:     "default",
		ContainerName: "main",
	}

	ctx := context.Background()
	outCh, errCh, err := fc.CapturePod(ctx, target, TcpdumpOpts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var received []byte
	timeout := time.After(2 * time.Second)
	for {
		select {
		case chunk, ok := <-outCh:
			if !ok {
				goto done
			}
			received = append(received, chunk...)
		case err, ok := <-errCh:
			if ok && err != nil {
				t.Fatalf("unexpected error on errCh: %v", err)
			}
		case <-timeout:
			t.Fatal("timeout waiting for data")
		}
	}
done:
	if len(received) != len(pcapData) {
		t.Errorf("expected %d bytes, got %d", len(pcapData), len(received))
	}
	for i := range pcapData {
		if received[i] != pcapData[i] {
			t.Errorf("byte %d: expected %02x, got %02x", i, pcapData[i], received[i])
		}
	}
}

func TestFallbackCapture_CapturePod_StreamReaderError(t *testing.T) {
	streamErr := errors.New("stream failed")

	fc := NewFallbackCapture(&mockExecClient{
		execFn: func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
			return &mockExecutor{
				streamFn: func(ctx context.Context, options remotecommand.StreamOptions) error {
					return streamErr
				},
			}, nil
		},
	})

	target := resolver.PodTarget{
		Name:          "test-pod",
		Namespace:     "default",
		ContainerName: "main",
	}

	ctx := context.Background()
	outCh, errCh, err := fc.CapturePod(ctx, target, TcpdumpOpts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	timeout := time.After(2 * time.Second)
	var gotErr error
	for {
		select {
		case _, ok := <-outCh:
			if !ok {
				goto done
			}
		case e, ok := <-errCh:
			if !ok {
				goto done
			}
			gotErr = e
			goto done
		case <-timeout:
			t.Fatal("timeout waiting for error")
		}
	}
done:
	if gotErr == nil {
		t.Fatal("expected error on errCh")
	}
	if !errors.Is(gotErr, streamErr) {
		t.Errorf("expected stream error, got: %v", gotErr)
	}
}

func TestFallbackCapture_CapturePod_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	fc := NewFallbackCapture(&mockExecClient{
		execFn: func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
			return &mockExecutor{
				streamFn: func(ctx context.Context, options remotecommand.StreamOptions) error {
					return ctx.Err()
				},
			}, nil
		},
	})

	target := resolver.PodTarget{
		Name:          "test-pod",
		Namespace:     "default",
		ContainerName: "main",
	}

	outCh, errCh, err := fc.CapturePod(ctx, target, TcpdumpOpts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	timeout := time.After(2 * time.Second)
	var gotErr bool
	for {
		select {
		case _, ok := <-outCh:
			if !ok {
				goto done
			}
		case _, ok := <-errCh:
			if !ok {
				goto done
			}
			gotErr = true
			goto done
		case <-timeout:
			t.Fatal("timeout waiting for channels to close")
		}
	}
done:
	if !gotErr {
		t.Error("expected error on errCh for cancelled context")
	}
}

func TestFallbackCapture_CapturePod_ReturnsChannels(t *testing.T) {
	fc := NewFallbackCapture(&mockExecClient{
		execFn: func(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
			return &mockExecutor{}, nil
		},
	})

	target := resolver.PodTarget{
		Name:          "test-pod",
		Namespace:     "default",
		ContainerName: "main",
	}

	ctx := context.Background()
	outCh, errCh, err := fc.CapturePod(ctx, target, TcpdumpOpts{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if outCh == nil {
		t.Fatal("expected non-nil outCh")
	}
	if errCh == nil {
		t.Fatal("expected non-nil errCh")
	}
}

func TestFallbackCapture_Cleanup(t *testing.T) {
	fc := NewFallbackCapture(&mockExecClient{})
	err := fc.Cleanup(context.Background(), "default", "test-pod")
	if err != nil {
		t.Errorf("Cleanup should return nil, got: %v", err)
	}
}
