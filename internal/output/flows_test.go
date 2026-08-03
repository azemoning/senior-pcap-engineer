package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestGenerateFlowLogs_Empty(t *testing.T) {
	tmpDir := t.TempDir()
	err := GenerateFlowLogs([]string{}, tmpDir+"/flows.json")
	if err == nil {
		t.Error("expected error for empty input")
	}
}

func TestGenerateFlowLogs_SingleTCPFlow(t *testing.T) {
	tmpDir := t.TempDir()
	pcapPath := filepath.Join(tmpDir, "test.pcap")
	flowPath := filepath.Join(tmpDir, "flows.json")

	writeFlowTestPcap(t, pcapPath)

	err := GenerateFlowLogs([]string{pcapPath}, flowPath)
	if err != nil {
		t.Fatalf("GenerateFlowLogs failed: %v", err)
	}

	data, err := os.ReadFile(flowPath)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}

	var flow FlowLog
	if err := json.Unmarshal(data, &flow); err != nil {
		t.Fatalf("parsing JSON: %v", err)
	}

	if flow.SrcIP != "10.0.0.1" {
		t.Errorf("expected src IP 10.0.0.1, got %s", flow.SrcIP)
	}
	if flow.DstIP != "10.0.0.2" {
		t.Errorf("expected dst IP 10.0.0.2, got %s", flow.DstIP)
	}
	if flow.SrcPort != 12345 {
		t.Errorf("expected src port 12345, got %d", flow.SrcPort)
	}
	if flow.DstPort != 80 {
		t.Errorf("expected dst port 80, got %d", flow.DstPort)
	}
	if flow.Protocol != "TCP" {
		t.Errorf("expected protocol TCP, got %s", flow.Protocol)
	}
	if flow.Packets != 2 {
		t.Errorf("expected 2 packets, got %d", flow.Packets)
	}
	if flow.Bytes == 0 {
		t.Error("expected non-zero bytes")
	}
}

func TestGenerateFlowLogs_MultipleFiles(t *testing.T) {
	tmpDir := t.TempDir()
	pcap1 := filepath.Join(tmpDir, "a.pcap")
	pcap2 := filepath.Join(tmpDir, "b.pcap")
	flowPath := filepath.Join(tmpDir, "flows.json")

	writeFlowTestPcap(t, pcap1)
	writeFlowTestPcap(t, pcap2)

	err := GenerateFlowLogs([]string{pcap1, pcap2}, flowPath)
	if err != nil {
		t.Fatalf("GenerateFlowLogs failed: %v", err)
	}

	data, err := os.ReadFile(flowPath)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}

	var flow FlowLog
	if err := json.Unmarshal(data, &flow); err != nil {
		t.Fatalf("parsing JSON: %v", err)
	}

	if flow.Packets != 4 {
		t.Errorf("expected 4 packets from 2 files, got %d", flow.Packets)
	}
}

func TestGenerateFlowLogs_NonexistentFile(t *testing.T) {
	tmpDir := t.TempDir()
	err := GenerateFlowLogs([]string{"/nonexistent/file.pcap"}, tmpDir+"/flows.json")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestGenerateFlowLogs_UDPFlow(t *testing.T) {
	tmpDir := t.TempDir()
	pcapPath := filepath.Join(tmpDir, "udp.pcap")
	flowPath := filepath.Join(tmpDir, "flows.json")

	writeUDPFlowTestPcap(t, pcapPath)

	err := GenerateFlowLogs([]string{pcapPath}, flowPath)
	if err != nil {
		t.Fatalf("GenerateFlowLogs failed: %v", err)
	}

	data, err := os.ReadFile(flowPath)
	if err != nil {
		t.Fatalf("reading output: %v", err)
	}

	var flow FlowLog
	if err := json.Unmarshal(data, &flow); err != nil {
		t.Fatalf("parsing JSON: %v", err)
	}

	if flow.Protocol != "UDP" {
		t.Errorf("expected protocol UDP, got %s", flow.Protocol)
	}
	if flow.SrcPort != 53 {
		t.Errorf("expected src port 53, got %d", flow.SrcPort)
	}
	if flow.DstPort != 12345 {
		t.Errorf("expected dst port 12345, got %d", flow.DstPort)
	}
}

func TestGenerateFlowLogs_Deterministic(t *testing.T) {
	tmpDir := t.TempDir()
	pcapPath := filepath.Join(tmpDir, "test.pcap")
	writeFlowTestPcap(t, pcapPath)

	out1 := filepath.Join(tmpDir, "flows1.json")
	out2 := filepath.Join(tmpDir, "flows2.json")
	if err := GenerateFlowLogs([]string{pcapPath}, out1); err != nil {
		t.Fatalf("first pass failed: %v", err)
	}
	if err := GenerateFlowLogs([]string{pcapPath}, out2); err != nil {
		t.Fatalf("second pass failed: %v", err)
	}

	d1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatalf("reading first output: %v", err)
	}
	d2, err := os.ReadFile(out2)
	if err != nil {
		t.Fatalf("reading second output: %v", err)
	}
	if string(d1) != string(d2) {
		t.Error("expected deterministic flow log output across runs")
	}
}

func TestPipeline_ProcessJSONFormat(t *testing.T) {
	tmpDir := t.TempDir()
	pcapPath := filepath.Join(tmpDir, "test.pcap")
	writeFlowTestPcap(t, pcapPath)

	p := NewPipeline()
	err := p.Process([]string{pcapPath}, OutputOpts{
		Mode:      "merge",
		Format:    "json",
		OutputDir: tmpDir,
	})
	if err != nil {
		t.Fatalf("Process with json format failed: %v", err)
	}

	flowPath := filepath.Join(tmpDir, "flows.json")
	if _, err := os.Stat(flowPath); os.IsNotExist(err) {
		t.Error("expected flows.json to be created")
	}
}

func TestPipeline_ProcessBothFormat(t *testing.T) {
	tmpDir := t.TempDir()
	pcapPath := filepath.Join(tmpDir, "test.pcap")
	writeFlowTestPcap(t, pcapPath)

	p := NewPipeline()
	err := p.Process([]string{pcapPath}, OutputOpts{
		Mode:      "merge",
		Format:    "both",
		OutputDir: tmpDir,
	})
	if err != nil {
		t.Fatalf("Process with both format failed: %v", err)
	}

	flowPath := filepath.Join(tmpDir, "flows.json")
	if _, err := os.Stat(flowPath); os.IsNotExist(err) {
		t.Error("expected flows.json to be created for both format")
	}
}

func writeFlowTestPcap(t *testing.T, path string) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating pcap: %v", err)
	}
	defer f.Close()

	writer := pcapgo.NewWriter(f)
	if err := writer.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("writing header: %v", err)
	}

	for i := 0; i < 2; i++ {
		pkt := buildTCPPacket()
		ci := gopacket.CaptureInfo{
			Timestamp:     timeFromUnix(1000+int64(i), 0),
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		if err := writer.WritePacket(ci, pkt); err != nil {
			t.Fatalf("writing packet: %v", err)
		}
	}
}

func writeUDPFlowTestPcap(t *testing.T, path string) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating pcap: %v", err)
	}
	defer f.Close()

	writer := pcapgo.NewWriter(f)
	if err := writer.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("writing header: %v", err)
	}

	pkt := buildUDPPacket()
	ci := gopacket.CaptureInfo{
		Timestamp:     timeFromUnix(2000, 0),
		CaptureLength: len(pkt),
		Length:        len(pkt),
	}
	if err := writer.WritePacket(ci, pkt); err != nil {
		t.Fatalf("writing packet: %v", err)
	}
}

func buildTCPPacket() []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    []byte{10, 0, 0, 1},
		DstIP:    []byte{10, 0, 0, 2},
	}
	tcp := &layers.TCP{
		SrcPort: 12345,
		DstPort: 80,
		SYN:     true,
	}
	tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true}, eth, ip, tcp)
	return buf.Bytes()
}

func buildUDPPacket() []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{10, 0, 0, 3},
		DstIP:    []byte{10, 0, 0, 4},
	}
	udp := &layers.UDP{
		SrcPort: 53,
		DstPort: 12345,
	}
	udp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true}, eth, ip, udp)
	return buf.Bytes()
}

func timeFromUnix(sec, nsec int64) time.Time {
	return time.Unix(sec, nsec)
}
