package main

import (
	"testing"
)

func TestLimits(t *testing.T) {
	root, err := findRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Extract(root)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}

	t.Run("InventoryAndLimitsMD", func(t *testing.T) {
		for _, p := range Check(root, inv, Render(inv)) {
			t.Error(p)
		}
	})

	t.Run("ExtractSanity", func(t *testing.T) {
		if len(inv.BSDKnown) < 300 {
			t.Errorf("expected >300 known BSD syscalls, got %d", len(inv.BSDKnown))
		}
		if len(inv.BSDImplemented) < 150 {
			t.Errorf("expected >150 implemented BSD syscalls, got %d", len(inv.BSDImplemented))
		}
		if len(inv.MachKnown) < 40 {
			t.Errorf("expected >40 known Mach traps, got %d", len(inv.MachKnown))
		}
		if len(inv.MIGRoutines) < 40 {
			t.Errorf("expected >40 kernel MIG routines, got %d", len(inv.MIGRoutines))
		}
		if len(inv.StopSites) < 400 {
			t.Errorf("expected >400 stop sites, got %d", len(inv.StopSites))
		}
	})
}
