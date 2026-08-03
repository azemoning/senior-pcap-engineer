package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/azemoning/senior-pcap-engineer/internal/session"
	"github.com/azemoning/senior-pcap-engineer/internal/upload"
)

var exportUploadURL string

var exportCmd = &cobra.Command{
	Use:   "export <session-id>",
	Short: "Export capture session to S3",
	Long:  `Upload a completed capture session to S3 for long-term storage.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID := args[0]

		sess, err := session.Load(sessionID)
		if err != nil {
			return fmt.Errorf("loading session: %w", err)
		}

		if sess.Status != "completed" {
			return fmt.Errorf("session %s is not completed (status: %s)", sessionID, sess.Status)
		}

		fmt.Printf("Uploading session %s to %s...\n", sessionID, exportUploadURL)

		ctx := context.Background()
		s3Client, err := upload.NewDefaultS3Client(ctx)
		if err != nil {
			return fmt.Errorf("creating S3 client: %w", err)
		}
		if err := upload.UploadDir(ctx, s3Client, sess.OutputDir, exportUploadURL); err != nil {
			return fmt.Errorf("upload failed: %w", err)
		}

		sess.UploadedTo = &exportUploadURL
		if err := session.Save(sess); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to update session: %v\n", err)
		}

		fmt.Println("Export complete!")
		return nil
	},
}

func init() {
	exportCmd.Flags().StringVar(&exportUploadURL, "upload", "", "S3 URL to upload to (required)")
	exportCmd.MarkFlagRequired("upload")
	rootCmd.AddCommand(exportCmd)
}
