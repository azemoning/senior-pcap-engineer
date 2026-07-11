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

func NewEphemeralCapture(client *k8s.Client, debugImage string) *EphemeralCapture {
	if debugImage == "" {
		debugImage = defaultDebugImage
	}
	return &EphemeralCapture{
		client:     client,
		debugImage: debugImage,
	}
}

func (ec *EphemeralCapture) CapturePod(ctx context.Context, target resolver.PodTarget, opts TcpdumpOpts) (<-chan []byte, error) {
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
		return nil, fmt.Errorf("adding ephemeral container: %w", err)
	}

	err = ec.waitForContainer(ctx, target.Namespace, target.Name, ecName)
	if err != nil {
		return nil, fmt.Errorf("waiting for ephemeral container: %w", err)
	}

	outCh := make(chan []byte, 100)
	go func() {
		defer close(outCh)
		ec.streamOutput(ctx, target.Namespace, target.Name, ecName, outCh)
	}()

	return outCh, nil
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

func (ec *EphemeralCapture) streamOutput(ctx context.Context, namespace, podName, containerName string, outCh chan<- []byte) {
	cmd := BuildTcpdumpCommand(TcpdumpOpts{})

	executor, err := ec.client.Exec(ctx, namespace, podName, containerName, cmd)
	if err != nil {
		return
	}

	var stdout bytes.Buffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdin:  io.NopCloser(bytes.NewReader(nil)),
		Stdout: &stdout,
		Stderr: io.Discard,
		Tty:    false,
	})
	if err != nil {
		return
	}

	data := stdout.Bytes()
	chunkSize := 64 * 1024
	for i := 0; i < len(data); i += chunkSize {
		end := i + chunkSize
		if end > len(data) {
			end = len(data)
		}
		select {
		case outCh <- data[i:end]:
		case <-ctx.Done():
			return
		}
	}
}

func (ec *EphemeralCapture) Cleanup(ctx context.Context, namespace, podName string) error {
	return nil
}
