package main

import (
	"os"

	"github.com/azemoning/senior-pcap-engineer/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
