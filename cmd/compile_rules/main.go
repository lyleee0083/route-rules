//go:build ignore

// Build this file by name in the isolated module prepared by build_runtime.sh.
// The official CLI minimizes the format version before calling the same writer.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: compile_rules SOURCE_DIR OUTPUT_DIR STEM...")
		os.Exit(2)
	}
	for _, stem := range os.Args[3:] {
		if err := compile(os.Args[1], os.Args[2], stem); err != nil {
			fmt.Fprintf(os.Stderr, "compile %q: %v\n", stem, err)
			os.Exit(1)
		}
	}
}

const minimumRuleSetVersion = 5

func validStem(stem string) bool {
	if stem == "" {
		return false
	}
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func compile(sourceDir, outputDir, stem string) error {
	if !validStem(stem) {
		return errors.New("expected a rule-set file stem")
	}
	if constant.RuleSetVersionCurrent < minimumRuleSetVersion {
		return fmt.Errorf("obsolete writer rule-set version %d", constant.RuleSetVersionCurrent)
	}
	data, err := os.ReadFile(filepath.Join(sourceDir, stem+".json"))
	if err != nil {
		return err
	}
	source, err := json.UnmarshalExtended[option.PlainRuleSetCompat](data)
	if err != nil {
		return err
	}
	if source.Version != constant.RuleSetVersionCurrent {
		return fmt.Errorf("source version %d differs from writer version %d", source.Version, constant.RuleSetVersionCurrent)
	}
	if len(source.Options.Rules) == 0 {
		return errors.New("refusing to compile an empty rule set")
	}
	path := filepath.Join(outputDir, stem+".srs")
	output, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	err = srs.Write(output, source.Options, constant.RuleSetVersionCurrent)
	if err := errors.Join(err, output.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
