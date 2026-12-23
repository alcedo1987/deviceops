// The jarvis-template command validates embedded configuration and prepares
// offline review inputs. It reads local files and writes only to stdout.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

const usage = `usage: jarvis-template candidate --stats FILE
       jarvis-template scaffold --key KEY --version 1|2
       jarvis-template validate [--templates FILE] [--rules FILE] [--coverage FILE]
       jarvis-template diff --base FILE --templates FILE`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	write := func(v any) error {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(v)
	}
	switch args[0] {
	case "candidate":
		stats := flags.String("stats", "", "sanitized stats or candidate JSON file")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *stats == "" {
			return errors.New(usage)
		}
		raw, err := readInput(*stats)
		if err != nil {
			return err
		}
		packet, err := jarvisquery.ReadJarvisCandidates(raw)
		if err != nil {
			return err
		}
		return write(packet)
	case "scaffold":
		key := flags.String("key", "", "fixed candidate key")
		version := flags.Int("version", 1, "phrase vocabulary version")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New(usage)
		}
		entry, ok := jarvisquery.JarvisPhraseCoverage(*version, *key)
		if !ok || entry.State != "candidate" {
			return errors.New("a known uncovered phrase key is required")
		}
		return write(struct {
			Draft         bool     `json:"draft"`
			PhraseKey     string   `json:"phrase_key"`
			PhraseVersion int      `json:"phrase_version"`
			Matches       []string `json:"matches"`
			Copy          string   `json:"copy"`
		}{true, *key, *version, []string{}, ""})
	case "validate":
		templates := flags.String("templates", "", "template catalog")
		rules := flags.String("rules", "", "rule catalog")
		coverage := flags.String("coverage", "", "coverage catalog")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New(usage)
		}
		templateJSON, err := readInput(*templates)
		if err != nil {
			return err
		}
		ruleJSON, err := readInput(*rules)
		if err != nil {
			return err
		}
		coverageJSON, err := readInput(*coverage)
		if err != nil {
			return err
		}
		if err = jarvisquery.ValidateJarvisTemplateCatalog(templateJSON, ruleJSON, coverageJSON); err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, "Jarvis template and coverage catalogs valid")
		return err
	case "diff":
		base := flags.String("base", "", "previous template catalog")
		templates := flags.String("templates", "", "current template catalog")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *base == "" || *templates == "" {
			return errors.New(usage)
		}
		previousJSON, err := readInput(*base)
		if err != nil {
			return err
		}
		currentJSON, err := readInput(*templates)
		if err != nil {
			return err
		}
		if err = jarvisquery.ValidateJarvisTemplateCatalogRevision(previousJSON, currentJSON); err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, "Jarvis template revisions valid")
		return err
	default:
		return errors.New(usage)
	}
}

func readInput(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular local file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open local input")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular local file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, jarvisquery.MaxJarvisCandidateBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > jarvisquery.MaxJarvisCandidateBytes {
		return nil, errors.New("input must contain 1 to 65536 bytes")
	}
	return raw, nil
}
