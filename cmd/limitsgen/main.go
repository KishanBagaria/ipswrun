package main

import (
	"cmp"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

func main() {
	root := flag.String("root", "", "repository root (default: auto-detected from go.mod)")
	write := flag.Bool("write", false, "write limits-inventory.md")
	check := flag.Bool("check", false, "verify limits-inventory.md is up to date and limits.md links/counts are valid")
	audit := flag.Bool("audit", false, "print detailed audit report with file:line locations and unmentioned files")
	flag.Parse()

	repoRoot := *root
	if repoRoot == "" {
		var err error
		repoRoot, err = findRepoRoot(".")
		if err != nil {
			fmt.Fprintf(os.Stderr, "limitsgen: %v\n", err)
			os.Exit(2)
		}
	}

	inv, err := Extract(repoRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "limitsgen: extract: %v\n", err)
		os.Exit(1)
	}

	rendered := Render(inv)
	invPath := filepath.Join(repoRoot, "limits-inventory.md")

	if *write {
		if err := os.WriteFile(invPath, []byte(rendered), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "limitsgen: write %s: %v\n", invPath, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s (%d bytes)\n", invPath, len(rendered))
	}

	if *audit {
		printAudit(repoRoot, inv)
	}

	if *check {
		problems := Check(repoRoot, inv, rendered)
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, p)
		}
		if len(problems) > 0 {
			os.Exit(1)
		}
	}

	if !*write && !*check && !*audit {
		fmt.Print(rendered)
	}
}

func findRepoRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", start)
		}
		dir = parent
	}
}

func printAudit(root string, inv *Inventory) {
	fmt.Printf("=== Limits Audit ===\n")
	fmt.Printf("BSD syscalls:   %d / %d implemented (%d unimplemented)\n",
		len(inv.BSDKnown)-len(inv.BSDMissing), len(inv.BSDKnown), len(inv.BSDMissing))
	fmt.Printf("Mach traps:     %d / %d implemented (%d unimplemented)\n",
		len(inv.MachKnown)-len(inv.MachMissing), len(inv.MachKnown), len(inv.MachMissing))
	fmt.Printf("MIG routines:   %d kernel + %d object dispatchers + %d launchd\n",
		len(inv.MIGRoutines), len(inv.ObjectMIG), len(inv.LaunchdRoutines))
	fmt.Printf("Sysctl keys:    %d\n", len(inv.SysctlKeys))
	fmt.Printf("Stop sites:     %d\n", len(inv.StopSites))
	fmt.Printf("Structured:     %d\n", len(inv.StructuredLimits))
	fmt.Printf("Caveat blocks:  %d\n", len(inv.Caveats))
	fmt.Printf("Commands suite: %d known diff / %d total\n\n", len(inv.CommandsKnownDiff), inv.CommandsTotal)

	if problems, err := CheckLimitsMD(root, inv); err == nil && len(problems) > 0 {
		fmt.Printf("--- limits.md integrity problems (%d) ---\n", len(problems))
		for _, p := range problems {
			fmt.Printf("  %s\n", p)
		}
		fmt.Println()
	}

	if unmentioned, err := UnmentionedStopFiles(root, inv); err == nil && len(unmentioned) > 0 {
		fmt.Printf("--- files with stop sites not explicitly named in limits.md (%d) ---\n", len(unmentioned))
		for _, u := range unmentioned {
			fmt.Printf("  %s\n", u)
		}
		fmt.Println()
	}

	if len(inv.StructuredLimits) > 0 {
		fmt.Printf("--- structured // limit(...) annotations (%d) ---\n", len(inv.StructuredLimits))
		for _, c := range inv.StructuredLimits {
			fmt.Printf("  %s:%d [%s] %s\n", c.File, c.Line, c.Category, c.Text)
		}
		fmt.Println()
	}

	catCounts := countCaveats(inv.Caveats)
	fmt.Printf("--- epistemic caveats by category ---\n")
	for _, cat := range caveatCategories {
		fmt.Printf("  %-15s %d\n", cat.key+":", catCounts[cat.key])
	}
	fmt.Println()

	fmt.Printf("--- files with most stop sites ---\n")
	byFile := map[string]int{}
	for _, s := range inv.StopSites {
		byFile[s.File]++
	}
	type pair struct {
		f string
		n int
	}
	var pairs []pair
	for f, n := range byFile {
		pairs = append(pairs, pair{f, n})
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		if c := cmp.Compare(b.n, a.n); c != 0 {
			return c
		}
		return cmp.Compare(a.f, b.f)
	})
	for _, p := range pairs {
		fmt.Printf("  %3d  %s\n", p.n, p.f)
	}
}
