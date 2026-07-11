package capture

import (
	"fmt"
)

type TcpdumpOpts struct {
	Filter  string
	Packets int
}

func BuildTcpdumpCommand(opts TcpdumpOpts) []string {
	cmd := []string{"tcpdump", "-w", "-", "-s", "0"}

	if opts.Packets > 0 {
		cmd = append(cmd, "-c", fmt.Sprintf("%d", opts.Packets))
	}

	if opts.Filter != "" {
		cmd = append(cmd, opts.Filter)
	}

	return cmd
}
