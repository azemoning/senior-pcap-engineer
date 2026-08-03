package output

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type FlowLog struct {
	SessionID string    `json:"session_id"`
	Timestamp time.Time `json:"timestamp"`
	SrcIP     string    `json:"src_ip"`
	SrcPort   uint16    `json:"src_port"`
	DstIP     string    `json:"dst_ip"`
	DstPort   uint16    `json:"dst_port"`
	Protocol  string    `json:"protocol"`
	Packets   int       `json:"packets"`
	Bytes     int       `json:"bytes"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Flags     []string  `json:"flags"`
}

type flowKey struct {
	SrcIP    string
	SrcPort  uint16
	DstIP    string
	DstPort  uint16
	Protocol string
}

type flowData struct {
	packets   int
	bytes     int
	firstSeen time.Time
	lastSeen  time.Time
	flags     map[string]bool
}

func GenerateFlowLogs(pcapFiles []string, outputPath string) error {
	if len(pcapFiles) == 0 {
		return fmt.Errorf("no pcap files")
	}

	flows := make(map[flowKey]*flowData)

	for _, file := range pcapFiles {
		err := func() error {
			f, err := os.Open(file)
			if err != nil {
				return fmt.Errorf("opening %s: %w", file, err)
			}
			defer f.Close()

			reader, err := pcapgo.NewReader(f)
			if err != nil {
				return fmt.Errorf("creating reader for %s: %w", file, err)
			}

			source := gopacket.NewPacketSource(reader, reader.LinkType())
			source.DecodeOptions = gopacket.Lazy

			for packet := range source.Packets() {
				key, data := extractFlow(packet)
				if key == nil {
					continue
				}

				if existing, ok := flows[*key]; ok {
					existing.packets++
					existing.bytes += len(packet.Data())
					ts := packet.Metadata().CaptureInfo.Timestamp
					if ts.Before(existing.firstSeen) {
						existing.firstSeen = ts
					}
					if ts.After(existing.lastSeen) {
						existing.lastSeen = ts
					}
					for flag, val := range data.flags {
						if val {
							existing.flags[flag] = true
						}
					}
				} else {
					flows[*key] = data
				}
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}

	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("creating output: %w", err)
	}
	defer f.Close()

	encoder := json.NewEncoder(f)
	keys := make([]flowKey, 0, len(flows))
	for key := range flows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(a, b int) bool {
		ka, kb := keys[a], keys[b]
		if ka.SrcIP != kb.SrcIP {
			return ka.SrcIP < kb.SrcIP
		}
		if ka.SrcPort != kb.SrcPort {
			return ka.SrcPort < kb.SrcPort
		}
		if ka.DstIP != kb.DstIP {
			return ka.DstIP < kb.DstIP
		}
		if ka.DstPort != kb.DstPort {
			return ka.DstPort < kb.DstPort
		}
		return ka.Protocol < kb.Protocol
	})

	for _, key := range keys {
		data := flows[key]
		flags := make([]string, 0, len(data.flags))
		for flag, present := range data.flags {
			if present {
				flags = append(flags, flag)
			}
		}
		sort.Strings(flags)

		flow := FlowLog{
			SrcIP:     key.SrcIP,
			SrcPort:   key.SrcPort,
			DstIP:     key.DstIP,
			DstPort:   key.DstPort,
			Protocol:  key.Protocol,
			Packets:   data.packets,
			Bytes:     data.bytes,
			FirstSeen: data.firstSeen,
			LastSeen:  data.lastSeen,
			Flags:     flags,
		}
		if err := encoder.Encode(flow); err != nil {
			return fmt.Errorf("encoding flow: %w", err)
		}
	}

	return nil
}

func extractFlow(packet gopacket.Packet) (*flowKey, *flowData) {
	networkLayer := packet.NetworkLayer()
	if networkLayer == nil {
		return nil, nil
	}

	transportLayer := packet.TransportLayer()
	if transportLayer == nil {
		return nil, nil
	}

	srcIP, dstIP := getIPs(networkLayer)
	srcPort, dstPort, protocol, flags := getTransport(transportLayer)

	key := &flowKey{
		SrcIP:    srcIP,
		SrcPort:  srcPort,
		DstIP:    dstIP,
		DstPort:  dstPort,
		Protocol: protocol,
	}

	data := &flowData{
		packets:   1,
		bytes:     len(packet.Data()),
		firstSeen: packet.Metadata().CaptureInfo.Timestamp,
		lastSeen:  packet.Metadata().CaptureInfo.Timestamp,
		flags:     flags,
	}

	return key, data
}

func getIPs(layer gopacket.NetworkLayer) (src, dst string) {
	switch l := layer.(type) {
	case *layers.IPv4:
		return l.SrcIP.String(), l.DstIP.String()
	case *layers.IPv6:
		return l.SrcIP.String(), l.DstIP.String()
	}
	return "", ""
}

func getTransport(layer gopacket.TransportLayer) (srcPort, dstPort uint16, protocol string, flags map[string]bool) {
	flags = make(map[string]bool)

	switch l := layer.(type) {
	case *layers.TCP:
		srcPort = uint16(l.SrcPort)
		dstPort = uint16(l.DstPort)
		protocol = "TCP"
		flags["SYN"] = l.SYN
		flags["ACK"] = l.ACK
		flags["PSH"] = l.PSH
		flags["FIN"] = l.FIN
		flags["RST"] = l.RST
	case *layers.UDP:
		srcPort = uint16(l.SrcPort)
		dstPort = uint16(l.DstPort)
		protocol = "UDP"
	}

	return
}
