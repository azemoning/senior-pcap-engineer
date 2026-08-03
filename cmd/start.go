package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/azemoning/senior-pcap-engineer/internal/capture"
	"github.com/azemoning/senior-pcap-engineer/internal/k8s"
	"github.com/azemoning/senior-pcap-engineer/internal/output"
	"github.com/azemoning/senior-pcap-engineer/internal/resolver"
	"github.com/azemoning/senior-pcap-engineer/internal/session"
	"github.com/azemoning/senior-pcap-engineer/internal/upload"
)

var (
	podFilter   string
	labelSelect string
	serviceName string
	duration    string
	packets     int
	bpfFilter   string
	captureMode string
	format      string
	outputDir   string
	uploadURL   string
	debugImage  string
)

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start a packet capture session",
	Long: `Start capturing packets from one or more Kubernetes pods.
Targets can be specified by pod name pattern, label selector, or service name.`,
	RunE: runStart,
}

func init() {
	startCmd.Flags().StringVar(&podFilter, "pod", "", "pod name glob pattern (e.g., 'web-*')")
	startCmd.Flags().StringVar(&labelSelect, "label", "", "label selector (e.g., 'app=api,env=prod')")
	startCmd.Flags().StringVar(&serviceName, "service", "", "service name to capture")
	startCmd.Flags().StringVar(&duration, "duration", "", "capture duration (e.g., '5m', '30s')")
	startCmd.Flags().IntVar(&packets, "packets", 0, "packet count limit")
	startCmd.Flags().StringVar(&bpfFilter, "filter", "", "BPF filter expression (e.g., 'port 8080 and tcp')")
	startCmd.Flags().StringVar(&captureMode, "mode", "fanout", "capture mode: fanout or merge")
	startCmd.Flags().StringVar(&format, "format", "pcap", "output format: pcap, json, or both")
	startCmd.Flags().StringVar(&outputDir, "output", "", "output directory (default: ./spe-<timestamp>/)")
	startCmd.Flags().StringVar(&uploadURL, "upload", "", "S3 URL to upload results (e.g., 's3://bucket/path')")
	startCmd.Flags().StringVar(&debugImage, "debug-image", "nicolaka/netshoot", "ephemeral container image")

	rootCmd.AddCommand(startCmd)
}

func runStart(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "\nStopping capture...")
		cancel()
	}()

	k8sClient, err := k8s.NewClient(kubeconfig, namespace)
	if err != nil {
		return fmt.Errorf("connecting to cluster: %w", err)
	}

	res := resolver.New(k8sClient)
	ns := namespace
	if ns == "" {
		ns = "default"
	}

	targets, err := res.Resolve(ctx, resolver.Opts{
		Namespace:     ns,
		LabelSelector: labelSelect,
		PodGlob:       podFilter,
		ServiceName:   serviceName,
	})
	if err != nil {
		return fmt.Errorf("resolving targets: %w", err)
	}

	if len(targets) == 0 {
		return fmt.Errorf("no pods matched the specified criteria")
	}

	fmt.Printf("Found %d target(s):\n", len(targets))
	for _, t := range targets {
		fmt.Printf("  - %s/%s (node: %s)\n", t.Namespace, t.Name, t.Node)
	}

	engine := capture.NewEngine(k8sClient)
	capSession, err := engine.Start(ctx, targets, capture.CaptureOpts{
		Duration:   duration,
		Packets:    packets,
		Filter:     bpfFilter,
		Mode:       captureMode,
		OutputDir:  outputDir,
		DebugImage: debugImage,
	})
	if err != nil {
		return fmt.Errorf("capture failed: %w", err)
	}

	fmt.Printf("\nCapture complete! Session: %s\n", capSession.ID)
	fmt.Printf("Files:\n")
	for _, f := range capSession.Files {
		fmt.Printf("  - %s\n", f)
	}
	if len(capSession.Errors) > 0 {
		fmt.Fprintln(os.Stderr, "\nWarnings:")
		for _, e := range capSession.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}

	var targetNames []string
	for _, t := range capSession.Targets {
		targetNames = append(targetNames, t.Namespace+"/"+t.Name)
	}

	sess := &session.Session{
		ID:        capSession.ID,
		StartedAt: capSession.StartTime,
		Status:    capSession.Status,
		Flags: map[string]string{
			"namespace": ns,
			"pod":       podFilter,
			"label":     labelSelect,
			"service":   serviceName,
			"duration":  duration,
			"filter":    bpfFilter,
			"mode":      captureMode,
			"format":    format,
		},
		Targets:   targetNames,
		OutputDir: capSession.Opts.OutputDir,
		Files:     capSession.Files,
	}
	if err := session.Save(sess); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to save session: %v\n", err)
	}

	pipeline := output.NewPipeline()
	if err := pipeline.Process(capSession.Files, output.OutputOpts{
		Mode:      captureMode,
		Format:    format,
		OutputDir: capSession.Opts.OutputDir,
	}); err != nil {
		return fmt.Errorf("processing output: %w", err)
	}

	if uploadURL != "" {
		fmt.Printf("Uploading to %s...\n", uploadURL)
		s3Client, err := upload.NewDefaultS3Client(ctx)
		if err != nil {
			return fmt.Errorf("creating S3 client: %w", err)
		}
		if err := upload.UploadDir(ctx, s3Client, capSession.Opts.OutputDir, uploadURL); err != nil {
			return fmt.Errorf("upload failed: %w", err)
		}
		fmt.Println("Upload complete!")
	}

	return nil
}
