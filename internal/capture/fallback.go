package capture

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"k8s.io/client-go/tools/remotecommand"

	"github.com/azemoning/senior-pcap-engineer/internal/resolver"
)

type ExecClient interface {
	Exec(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error)
}

type FallbackCapture struct {
	client ExecClient
}

func NewFallbackCapture(client ExecClient) *FallbackCapture {
	return &FallbackCapture{client: client}
}

func (fc *FallbackCapture) CapturePod(ctx context.Context, target resolver.PodTarget, opts TcpdumpOpts) (<-chan []byte, <-chan error, error) {
	cmd := BuildTcpdumpCommand(opts)

	executor, err := fc.client.Exec(ctx, target.Namespace, target.Name, target.ContainerName, cmd)
	if err != nil {
		return nil, nil, fmt.Errorf("creating executor: %w", err)
	}

	outCh := make(chan []byte, 100)
	errCh := make(chan error, 1)
	go func() {
		defer close(outCh)
		err := executor.StreamWithContext(ctx, remotecommand.StreamOptions{
			Stdin:  io.NopCloser(bytes.NewReader(nil)),
			Stdout: &channelWriter{ch: outCh, ctx: ctx},
			Stderr: io.Discard,
			Tty:    false,
		})
		if err != nil {
			errCh <- fmt.Errorf("streaming output: %w", err)
		}
		close(errCh)
	}()

	return outCh, errCh, nil
}

func (fc *FallbackCapture) Cleanup(ctx context.Context, namespace, podName string) error {
	return nil
}
