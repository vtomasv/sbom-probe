//go:build darwin

package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// En un Mac de verdad (el runner macOS de GitHub Actions): el modo nativo da lo mismo que sw_vers y encuentra los
// programas de /Applications.
func TestMacInventoryEnEsteMac(t *testing.T) {
	programs, system, err := macInventory(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]string{"-productVersion": system.Version, "-productName": system.Description} {
		out, err := exec.Command("sw_vers", flag).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("sw_vers %s = %q, la sonda dice %q", flag, got, want)
		}
	}
	out, err := exec.Command("sw_vers", "-buildVersion").Output()
	if err != nil {
		t.Fatal(err)
	}
	build := ""
	for _, p := range system.Properties {
		if p.Name == macPrefix+"rsr_build" || (p.Name == macPrefix+"build" && build == "") {
			build = p.Value
		}
	}
	if got := strings.TrimSpace(string(out)); got != build {
		t.Errorf("sw_vers -buildVersion = %q, la sonda dice %q", got, build)
	}
	if len(programs) == 0 {
		t.Fatal("ningún programa en /Applications")
	}
	document, err := buildDocument(nativeTool(), system, programs)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM(document); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s (%s) · %d programas", system.Description, system.Version, build, len(programs))
	for _, p := range programs[:min(len(programs), 15)] {
		t.Logf("  %s %s", p.Name, p.Version)
	}
}
