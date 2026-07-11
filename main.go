package main

import (
	"os"

	"github.com/senior-pcap-engineer/spe/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
