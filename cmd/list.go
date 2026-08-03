package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/azemoning/senior-pcap-engineer/internal/session"
)

var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List capture sessions",
	Long:  `List all running and completed capture sessions.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		sessions, err := session.List()
		if err != nil {
			return fmt.Errorf("listing sessions: %w", err)
		}

		if len(sessions) == 0 {
			fmt.Println("No capture sessions found.")
			return nil
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATUS\tSTARTED\tTARGETS")
		for _, s := range sessions {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d pods\n",
				s.ID,
				s.Status,
				s.StartedAt.Format("2006-01-02 15:04:05"),
				len(s.Targets),
			)
		}
		w.Flush()

		return nil
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}
