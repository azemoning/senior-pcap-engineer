package output

import (
	"fmt"
	"os"
	"path/filepath"
)

type OutputOpts struct {
	Mode      string // "fanout" or "merge"
	Format    string // "pcap", "json", "both"
	OutputDir string
	UploadURL string
}

type Pipeline struct{}

func NewPipeline() *Pipeline {
	return &Pipeline{}
}

func (p *Pipeline) Process(files []string, opts OutputOpts) error {
	if len(files) == 0 {
		return fmt.Errorf("no files to process")
	}

	switch opts.Format {
	case "json":
		return GenerateFlowLogs(files, filepath.Join(opts.OutputDir, "flows.json"))
	case "both":
		if err := p.processByMode(files, opts); err != nil {
			return err
		}
		return GenerateFlowLogs(files, filepath.Join(opts.OutputDir, "flows.json"))
	case "pcap", "":
		return p.processByMode(files, opts)
	default:
		return fmt.Errorf("unsupported format: %s", opts.Format)
	}
}

func (p *Pipeline) processByMode(files []string, opts OutputOpts) error {
	switch opts.Mode {
	case "fanout":
		return p.processFanout(files)
	case "merge":
		return MergePcapFiles(files, filepath.Join(opts.OutputDir, "merged.pcap"))
	default:
		return fmt.Errorf("unsupported mode: %s", opts.Mode)
	}
}

func (p *Pipeline) processFanout(files []string) error {
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("file not found: %s", f)
		}
	}
	return nil
}

func EnsureDir(path string) error {
	return os.MkdirAll(path, 0755)
}
