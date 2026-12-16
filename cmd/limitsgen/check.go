package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	mdLinkRe    = regexp.MustCompile(`\[[^\]]+\]\(([^)\s]+)\)`)
	htmlIDRe    = regexp.MustCompile(`<a\s+id="([^"]+)"`)
	codePathRe  = regexp.MustCompile("`((?:apfsdisk|emulator|rangefs|dyldcache|cmd|tests|examples)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)`")
	cmdCountRe  = regexp.MustCompile(`(\d+)\s+of\s+(\d+)\s+commands\s+in\s+\[tests/commands\]`)
	slugStripRe = regexp.MustCompile(`[^a-z0-9 _-]`)
)

// Check reports every way limits-inventory.md (against rendered) and limits.md are out of
// date or broken. It backs both `-check` and the package tests.
func Check(root string, inv *Inventory, rendered string) []string {
	var problems []string
	existing, err := os.ReadFile(filepath.Join(root, "limits-inventory.md"))
	if err != nil {
		problems = append(problems, fmt.Sprintf("limits-inventory.md missing (%v); run: go run ./cmd/limitsgen -write", err))
	} else if string(existing) != rendered {
		problems = append(problems, "limits-inventory.md is out of date; run: go run ./cmd/limitsgen -write")
	}
	mdProblems, err := CheckLimitsMD(root, inv)
	if err != nil {
		problems = append(problems, fmt.Sprintf("check limits.md: %v", err))
	}
	return append(problems, mdProblems...)
}

// CheckLimitsMD verifies internal anchors, file links, backticked paths, and command counts in limits.md.
func CheckLimitsMD(root string, inv *Inventory) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "limits.md"))
	if err != nil {
		return nil, err
	}
	text := string(data)
	anchors := collectAnchors(text)
	targetAnchorCache := map[string]map[string]bool{
		"limits.md": anchors,
	}

	var problems []string

	// 1. Verify all markdown links.
	for _, m := range mdLinkRe.FindAllStringSubmatch(text, -1) {
		target := m[1]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		if strings.HasPrefix(target, "#") {
			frag := strings.TrimPrefix(target, "#")
			if !anchors[frag] {
				problems = append(problems, fmt.Sprintf("limits.md: broken internal anchor #%s", frag))
			}
			continue
		}
		filePart, frag, hasFrag := strings.Cut(target, "#")
		full := filepath.Join(root, filepath.FromSlash(filePart))
		if _, err := os.Stat(full); err != nil {
			problems = append(problems, fmt.Sprintf("limits.md: broken link target %q", target))
			continue
		}
		if hasFrag && strings.HasSuffix(filePart, ".md") {
			ta, ok := targetAnchorCache[filePart]
			if !ok {
				td, err := os.ReadFile(full)
				if err == nil {
					ta = collectAnchors(string(td))
					targetAnchorCache[filePart] = ta
				}
			}
			if ta != nil && !ta[frag] {
				problems = append(problems, fmt.Sprintf("limits.md: broken anchor %q in %s", "#"+frag, filePart))
			}
		}
	}

	// 2. Verify backticked repository file paths exist.
	seenPaths := map[string]bool{}
	for _, m := range codePathRe.FindAllStringSubmatch(text, -1) {
		p := strings.TrimRight(m[1], ".,;:")
		if seenPaths[p] || strings.Contains(p, "*") {
			continue
		}
		seenPaths[p] = true
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
			problems = append(problems, fmt.Sprintf("limits.md: referenced path %q does not exist", p))
		}
	}

	// 3. Verify tests/commands counts match tests/commands/*.list and known.tsv.
	if inv.CommandsTotal > 0 {
		for _, m := range cmdCountRe.FindAllStringSubmatch(text, -1) {
			gotDiff, _ := strconv.Atoi(m[1])
			gotTotal, _ := strconv.Atoi(m[2])
			if gotDiff != len(inv.CommandsKnownDiff) || gotTotal != inv.CommandsTotal {
				problems = append(problems, fmt.Sprintf(
					"limits.md: states %d of %d commands in tests/commands, actual is %d of %d",
					gotDiff, gotTotal, len(inv.CommandsKnownDiff), inv.CommandsTotal))
			}
		}
	}

	// 4. Verify readme.md links into limits.md resolve to existing anchors.
	if readmeData, err := os.ReadFile(filepath.Join(root, "readme.md")); err == nil {
		for _, m := range mdLinkRe.FindAllStringSubmatch(string(readmeData), -1) {
			if frag, ok := strings.CutPrefix(m[1], "limits.md#"); ok && !anchors[frag] {
				problems = append(problems, fmt.Sprintf("readme.md: broken anchor #%s in limits.md", frag))
			}
		}
	}

	slices.Sort(problems)
	return slices.Compact(problems), nil
}

// collectAnchors gathers GitHub-style heading anchors and explicit <a id="..."> anchors.
func collectAnchors(md string) map[string]bool {
	out := map[string]bool{}
	dupCount := map[string]int{}
	inFence := false
	for _, line := range strings.Split(md, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, m := range htmlIDRe.FindAllStringSubmatch(line, -1) {
			out[m[1]] = true
		}
		if strings.HasPrefix(trimmed, "#") {
			heading := strings.TrimLeft(trimmed, "#")
			heading = strings.TrimSpace(heading)
			// Strip inline HTML anchors and markdown formatting from heading text.
			heading = htmlIDRe.ReplaceAllString(heading, "")
			heading = strings.ReplaceAll(heading, "</a>", "")
			heading = strings.ReplaceAll(heading, "`", "")
			heading = strings.ReplaceAll(heading, "*", "")
			slug := githubSlug(heading)
			if slug == "" {
				continue
			}
			if n := dupCount[slug]; n > 0 {
				out[fmt.Sprintf("%s-%d", slug, n)] = true
			} else {
				out[slug] = true
			}
			dupCount[slug]++
		}
	}
	return out
}

func githubSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugStripRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, " ", "-")
	return s
}

// UnmentionedStopFiles returns files with stop sites or caveats whose basename/path is not
// mentioned in limits.md (useful during manual audits).
func UnmentionedStopFiles(root string, inv *Inventory) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "limits.md"))
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(string(data))
	files := map[string]int{}
	for _, s := range inv.StopSites {
		files[s.File]++
	}
	var out []string
	for f, n := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".go")
		if !strings.Contains(lower, strings.ToLower(f)) && !strings.Contains(lower, strings.ToLower(base)) {
			out = append(out, fmt.Sprintf("%s (%d stop sites)", f, n))
		}
	}
	slices.Sort(out)
	return out, nil
}
