package capture

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/senior-pcap-engineer/spe/internal/k8s"
	"github.com/senior-pcap-engineer/spe/internal/resolver"
)

const (
	defaultDebugImage = "nicolaka/netshoot"
	ephemeralPrefix   = "spe-debug"
)

type EphemeralCapture struct {
	client     *k8s.Client
	debugImage string
}

type channelWriter struct {
	ch  chan<- []byte
	ctx context.Context
}

func (w *channelWriter) Write(p []byte) (int, error) {
	chunk := make([]byte, len(p))
	copy(chunk, p)
	select {
	case w.ch <- chunk:
		return len(p), nil
	case <-w.ctx.Done():
		return 0, w.ctx.Err()
	}
}

func NewEphemeralCapture(client *k8s.Client, debugImage string) *EphemeralCapture {
	if debugImage == "" {
		debugImage = defaultDebugImage
	}
	return &EphemeralCapture{
		client:     client,
		debugImage: debugImage,
	}
}

func (ec *EphemeralCapture) CapturePod(ctx context.Context, target resolver.PodTarget, opts TcpdumpOpts) (<-chan []byte, <-chan error, error) {
	ecName := fmt.Sprintf("%s-%d", ephemeralPrefix, time.Now().UnixNano())

	ecContainer := &corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:    ecName,
			Image:   ec.debugImage,
			Command: BuildTcpdumpCommand(opts),
			Stdin:   true,
			TTY:     false,
		},
		TargetContainerName: target.ContainerName,
	}

	err := ec.client.AddEphemeralContainer(ctx, target.Namespace, target.Name, ecContainer)
	if err != nil {
		return nil, nil, fmt.Errorf("adding ephemeral container: %w", err)
	}

	err = ec.waitForContainer(ctx, target.Namespace, target.Name, ecName)
	if err != nil {
		return nil, nil, fmt.Errorf("waiting for ephemeral container: %w", err)
	}

	outCh := make(chan []byte, 100)
	errCh := make(chan error, 1)
	go func() {
		defer close(outCh)
		if err := ec.streamOutput(ctx, target.Namespace, target.Name, ecName, outCh); err != nil {
			errCh <- err
		}
		close(errCh)
	}()

	return outCh, errCh, nil
}

func (ec *EphemeralCapture) waitForContainer(ctx context.Context, namespace, podName, containerName string) error {
	for i := 0; i < 30; i++ {
		pod, err := ec.client.Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
		if err != nil {
			return err
		}

		for _, status := range pod.Status.EphemeralContainerStatuses {
			if status.Name == containerName {
				if status.State.Running != nil {
					return nil
				}
				if status.State.Terminated != nil {
					return fmt.Errorf("ephemeral container terminated unexpectedly")
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("timeout waiting for ephemeral container %s", containerName)
}

func (ec *EphemeralCapture) streamOutput(ctx context.Context, namespace, podName, containerName string, outCh chan<- []byte) error {
	executor, err := ec.client.Attach(ctx, namespace, podName, containerName)
	if err != nil {
		return fmt.Errorf("attaching to container: %w", err)
	}

	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdin:  io.NopCloser(bytes.NewReader(nil)),
		Stdout: &channelWriter{ch: outCh, ctx: ctx},
		Stderr: io.Discard,
		Tty:    false,
	})
	if err != nil {
		return fmt.Errorf("streaming output: %w", err)
	}
	return nil
}

func (ec *EphemeralCapture) Cleanup(ctx context.Context, namespace, podName string) error {
	return nil
}
