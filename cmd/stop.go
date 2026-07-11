package cmd

import (
	"fmt"
	"os"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/senior-pcap-engineer/spe/internal/session"
)

var stopCmd = &cobra.Command{
	Use:   "stop <session-id>",
	Short: "Stop a running capture session",
	Long:  `Stop a running capture session by sending SIGINT to the capture process.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID := args[0]

		sess, err := session.Load(sessionID)
		if err != nil {
			return fmt.Errorf("loading session: %w", err)
		}

		if sess.Status != "running" {
			return fmt.Errorf("session %s is not running (status: %s)", sessionID, sess.Status)
		}

		pid, err := findSessionPID(sessionID)
		if err != nil {
			return fmt.Errorf("finding session process: %w", err)
		}

		process, err := os.FindProcess(pid)
		if err != nil {
			return fmt.Errorf("finding process %d: %w", pid, err)
		}

		if err := process.Signal(syscall.SIGINT); err != nil {
			return fmt.Errorf("sending SIGINT: %w", err)
		}

		fmt.Printf("Sent SIGINT to session %s (PID %d)\n", sessionID, pid)
		return nil
	},
}

func findSessionPID(sessionID string) (int, error) {
	return 0, fmt.Errorf("PID tracking not yet implemented")
}

func init() {
	rootCmd.AddCommand(stopCmd)
}
