package capture

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/azemoning/senior-pcap-engineer/internal/k8s"
	"github.com/azemoning/senior-pcap-engineer/internal/resolver"
)

const (
	defaultDebugImage = "nicolaka/netshoot"
	ephemeralPrefix   = "spe-debug"
)

type EphemeralCapture struct {
	client     *k8s.Client
	debugImage string
	// started tracks the ephemeral container name created per target pod,
	// keyed by "<namespace>/<podName>", so cleanup can terminate and remove it.
	started sync.Map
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
	ec.started.Store(target.Namespace+"/"+target.Name, ecName)

	// Create ephemeral container with sleep (not tcpdump — we exec tcpdump separately)
	ecContainer := &corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:    ecName,
			Image:   ec.debugImage,
			Command: []string{"sleep", "infinity"},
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

	// Exec tcpdump inside the ephemeral container (like ksniff)
	tcpdumpCmd := BuildTcpdumpCommand(opts)
	executor, err := ec.client.Exec(ctx, target.Namespace, target.Name, ecName, tcpdumpCmd)
	if err != nil {
		return nil, nil, fmt.Errorf("creating exec for tcpdump: %w", err)
	}

	outCh := make(chan []byte, 100)
	errCh := make(chan error, 1)
	go func() {
		defer close(outCh)
		err := executor.StreamWithContext(ctx, remotecommand.StreamOptions{
			Stdout: &channelWriter{ch: outCh, ctx: ctx},
			Stderr: io.Discard,
			Tty:    false,
		})
		if err != nil {
			errCh <- fmt.Errorf("streaming tcpdump output: %w", err)
		}
		close(errCh)
	}()

	return outCh, errCh, nil
}

func (ec *EphemeralCapture) waitForContainer(ctx context.Context, namespace, podName, containerName string) error {
	for i := 0; i < 120; i++ {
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

func (ec *EphemeralCapture) Cleanup(ctx context.Context, namespace, podName string) error {
	key := namespace + "/" + podName
	val, ok := ec.started.Load(key)
	if !ok {
		return nil
	}
	ecName, _ := val.(string)

	// Terminate the sleeping debug process so the container can be removed.
	executor, err := ec.client.Exec(ctx, namespace, podName, ecName, []string{"kill", "1"})
	if err != nil {
		return fmt.Errorf("creating exec to terminate ephemeral container %s: %w", ecName, err)
	}
	if err := executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: io.Discard,
		Stderr: io.Discard,
		Tty:    false,
	}); err != nil {
		return fmt.Errorf("terminating ephemeral container %s: %w", ecName, err)
	}

	if err := ec.waitForContainerTerminated(ctx, namespace, podName, ecName); err != nil {
		return err
	}
	if err := ec.removeEphemeralContainer(ctx, namespace, podName, ecName); err != nil {
		return fmt.Errorf("removing ephemeral container %s: %w", ecName, err)
	}

	ec.started.Delete(key)
	return nil
}

func (ec *EphemeralCapture) waitForContainerTerminated(ctx context.Context, namespace, podName, containerName string) error {
	for range 30 {
		pod, err := ec.client.Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
		if err != nil {
			return err
		}

		for _, status := range pod.Status.EphemeralContainerStatuses {
			if status.Name == containerName && status.State.Terminated != nil {
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("timeout waiting for ephemeral container %s to terminate", containerName)
}

func (ec *EphemeralCapture) removeEphemeralContainer(ctx context.Context, namespace, podName, containerName string) error {
	pod, err := ec.client.Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	filtered := pod.Spec.EphemeralContainers[:0]
	for _, c := range pod.Spec.EphemeralContainers {
		if c.Name != containerName {
			filtered = append(filtered, c)
		}
	}
	pod.Spec.EphemeralContainers = filtered

	_, err = ec.client.Pods(namespace).UpdateEphemeralContainers(ctx, podName, pod, metav1.UpdateOptions{})
	return err
}
