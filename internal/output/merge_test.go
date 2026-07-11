package output

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func writeTestPcap(t *testing.T, path string, packets []gopacket.CaptureInfo, pktData [][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating test pcap: %v", err)
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("writing header: %v", err)
	}
	for i, ci := range packets {
		if err := w.WritePacket(ci, pktData[i]); err != nil {
			t.Fatalf("writing packet: %v", err)
		}
	}
}

func TestMergePcapFiles_Empty(t *testing.T) {
	tmpDir := t.TempDir()
	err := MergePcapFiles([]string{}, filepath.Join(tmpDir, "merged.pcap"))
	if err == nil {
		t.Error("expected error for empty input")
	}
}

func TestMergePcapFiles_SingleFile(t *testing.T) {
	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "input.pcap")
	dst := filepath.Join(tmpDir, "merged.pcap")

	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	ci := gopacket.CaptureInfo{Timestamp: base, CaptureLength: 4, Length: 4}
	data := []byte{0xde, 0xad, 0xbe, 0xef}

	writeTestPcap(t, src, []gopacket.CaptureInfo{ci}, [][]byte{data})

	if err := MergePcapFiles([]string{src}, dst); err != nil {
		t.Fatalf("MergePcapFiles failed: %v", err)
	}

	f, err := os.Open(dst)
	if err != nil {
		t.Fatalf("opening output: %v", err)
	}
	defer f.Close()

	reader, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("creating reader: %v", err)
	}

	if reader.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("expected link type Ethernet, got %v", reader.LinkType())
	}

	pktData, ciOut, err := reader.ReadPacketData()
	if err != nil {
		t.Fatalf("reading packet: %v", err)
	}
	if ciOut.Timestamp != base {
		t.Errorf("timestamp mismatch: got %v, want %v", ciOut.Timestamp, base)
	}
	if string(pktData) != string(data) {
		t.Errorf("data mismatch: got %x, want %x", pktData, data)
	}
}

func TestMergePcapFiles_MultiFileSort(t *testing.T) {
	tmpDir := t.TempDir()

	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	file1 := filepath.Join(tmpDir, "a.pcap")
	file2 := filepath.Join(tmpDir, "b.pcap")
	dst := filepath.Join(tmpDir, "merged.pcap")

	writeTestPcap(t, file1,
		[]gopacket.CaptureInfo{
			{Timestamp: base.Add(2 * time.Second), CaptureLength: 4, Length: 4},
		},
		[][]byte{{0x02, 0x02, 0x02, 0x02}},
	)
	writeTestPcap(t, file2,
		[]gopacket.CaptureInfo{
			{Timestamp: base.Add(1 * time.Second), CaptureLength: 4, Length: 4},
		},
		[][]byte{{0x01, 0x01, 0x01, 0x01}},
	)

	if err := MergePcapFiles([]string{file1, file2}, dst); err != nil {
		t.Fatalf("MergePcapFiles failed: %v", err)
	}

	f, err := os.Open(dst)
	if err != nil {
		t.Fatalf("opening output: %v", err)
	}
	defer f.Close()

	reader, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("creating reader: %v", err)
	}

	pkt1, _, err := reader.ReadPacketData()
	if err != nil {
		t.Fatalf("reading packet 1: %v", err)
	}
	pkt2, _, err := reader.ReadPacketData()
	if err != nil {
		t.Fatalf("reading packet 2: %v", err)
	}

	if pkt1[0] != 0x01 {
		t.Errorf("expected first packet to be from file2 (timestamp 1s), got %x", pkt1)
	}
	if pkt2[0] != 0x02 {
		t.Errorf("expected second packet to be from file1 (timestamp 2s), got %x", pkt2)
	}
}

func TestMergePcapFiles_InvalidFile(t *testing.T) {
	tmpDir := t.TempDir()
	dst := filepath.Join(tmpDir, "merged.pcap")

	err := MergePcapFiles([]string{"/nonexistent/file.pcap"}, dst)
	if err == nil {
		t.Error("expected error for nonexistent input file")
	}
}
