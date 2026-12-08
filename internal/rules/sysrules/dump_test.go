package sysrules

import (
	"fmt"
	"os"
	"sort"
	"testing"
)

func TestDump(t *testing.T) {
	if os.Getenv("SYSRULES_DUMP") == "" {
		t.Skip("set SYSRULES_DUMP=1 to print every finding of the test scenarios")
	}
	sc := scenarios()
	names := make([]string, 0, len(sc))
	for n := range sc {
		names = append(names, n)
	}
	sort.Strings(names)
	pol := os.Getenv("SYSRULES_DUMP")
	for _, n := range names {
		for _, f := range eval(t, pol, sc[n], "") {
			fmt.Printf("=== %s / %s  %s  [%s/%s] src=%v tags=%v\nTITLE: %s\nLOC: %s\n", n, pol, f.RuleID, f.Wave, f.Severity, f.Sources, f.Tags, f.Title, f.Location)
			for _, e := range f.Evidence {
				fmt.Println("  E:", e)
			}
			fmt.Println("WHY:", f.Why)
			if f.Fix != nil {
				fmt.Println("FIX:", f.Fix.Summary)
				for i, s := range f.Fix.Steps {
					fmt.Printf("  %d. %s", i+1, s.Text)
					if s.Command != "" {
						fmt.Printf("\n       $ %s", s.Command)
					}
					if s.Patch != "" {
						fmt.Printf("\n       [%s] %s", s.File, s.Patch)
					}
					fmt.Println()
				}
				for _, b := range f.Fix.Breaks {
					fmt.Println("  BREAKS:", b)
				}
				fmt.Println("  VERIFY:", f.Fix.Verify)
			}
		}
	}
}
