package output

import (
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func MergePcapFiles(inputFiles []string, outputPath string) error {
	if len(inputFiles) == 0 {
		return fmt.Errorf("no input files")
	}

	type timestampedPacket struct {
		data []byte
		ci   gopacket.CaptureInfo
	}

	var allPackets []timestampedPacket
	var linkType layers.LinkType = layers.LinkTypeEthernet

	for i, file := range inputFiles {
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

			if i == 0 {
				linkType = reader.LinkType()
			}

			for {
				data, ci, err := reader.ReadPacketData()
				if err == io.EOF {
					break
				}
				if err != nil {
					return fmt.Errorf("reading packet from %s: %w", file, err)
				}
				allPackets = append(allPackets, timestampedPacket{data: data, ci: ci})
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}

	sort.Slice(allPackets, func(i, j int) bool {
		return allPackets[i].ci.Timestamp.Before(allPackets[j].ci.Timestamp)
	})

	out, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("creating output: %w", err)
	}
	defer out.Close()

	writer := pcapgo.NewWriter(out)
	if err := writer.WriteFileHeader(65536, linkType); err != nil {
		return fmt.Errorf("writing header: %w", err)
	}

	for _, pkt := range allPackets {
		if err := writer.WritePacket(pkt.ci, pkt.data); err != nil {
			return fmt.Errorf("writing packet: %w", err)
		}
	}

	return nil
}
