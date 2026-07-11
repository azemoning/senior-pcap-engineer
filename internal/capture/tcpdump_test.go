package capture

import (
	"testing"
)

func TestBuildTcpdumpCommand_Basic(t *testing.T) {
	cmd := BuildTcpdumpCommand(TcpdumpOpts{})
	if cmd[0] != "tcpdump" {
		t.Errorf("expected tcpdump, got %s", cmd[0])
	}
	foundWriteStdout := false
	for i, arg := range cmd {
		if arg == "-w" && i+1 < len(cmd) && cmd[i+1] == "-" {
			foundWriteStdout = true
		}
	}
	if !foundWriteStdout {
		t.Error("expected -w - as consecutive args in command")
	}
	foundSnaplen := false
	for i, arg := range cmd {
		if arg == "-s" && i+1 < len(cmd) && cmd[i+1] == "0" {
			foundSnaplen = true
		}
	}
	if !foundSnaplen {
		t.Error("expected -s 0 in command")
	}
}

func TestBuildTcpdumpCommand_WithFilter(t *testing.T) {
	cmd := BuildTcpdumpCommand(TcpdumpOpts{
		Filter: "port 8080 and tcp",
	})
	found := false
	for _, arg := range cmd {
		if arg == "port 8080 and tcp" {
			found = true
		}
	}
	if !found {
		t.Error("expected BPF filter in command")
	}
}

func TestBuildTcpdumpCommand_WithPacketLimit(t *testing.T) {
	cmd := BuildTcpdumpCommand(TcpdumpOpts{
		Packets: 1000,
	})
	found := false
	for i, arg := range cmd {
		if arg == "-c" && i+1 < len(cmd) && cmd[i+1] == "1000" {
			found = true
		}
	}
	if !found {
		t.Error("expected -c 1000 in command")
	}
}
