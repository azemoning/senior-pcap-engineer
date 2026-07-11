package cmd

import (
	"github.com/spf13/cobra"
)

var (
	kubeconfig string
	namespace  string
	verbose    bool
)

var rootCmd = &cobra.Command{
	Use:   "spe",
	Short: "Senior PCAP Engineer — automated multi-pod packet capture for Kubernetes",
	Long: `spe (Senior PCAP Engineer) is a standalone CLI tool for automated packet
capture across multiple Kubernetes pods, namespaces, and worker nodes.

Features:
  - Parallel fan-out capture across multiple pods
  - Composable targeting: labels, pod name patterns, services
  - Merged pcap mode for unified timeline analysis
  - Structured JSON flow logs for SIEM/ELK ingestion
  - Optional S3/GCS upload for forensics retention`,
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "path to kubeconfig file (default: ~/.kube/config)")
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", "", "target namespace (default: current context)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
}
