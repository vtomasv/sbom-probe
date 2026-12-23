//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// En un Debian o Ubuntu de verdad (un contenedor basta): el modo nativo cuenta los mismos paquetes instalados que
// dpkg-query y declara el sistema de /etc/os-release. Se salta sin dpkg.
func TestDebianInventoryEnEsteEquipo(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/status"); err != nil {
		t.Skip("sin dpkg")
	}
	programs, system, err := debianInventory(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("dpkg-query", "-W", "-f", "${db:Status-Status}\n").Output()
	if err != nil {
		t.Fatal(err)
	}
	installed := strings.Count(string(out), "installed\n")
	if len(programs) != installed {
		t.Errorf("la sonda lee %d paquetes; dpkg-query dice %d instalados", len(programs), installed)
	}
	if system == nil || system.Name == "" || system.Version == "" {
		t.Fatalf("sistema %+v", system)
	}
	document, err := inventoryDocument(system, programs)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM(document); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s · %d paquetes", system.Name, system.Version, len(programs))
}

// En un Red Hat, Rocky, Alma, Oracle, Amazon o SUSE de verdad: el modo nativo cuenta los mismos paquetes que rpm -qa.
// Se salta sin base RPM o con dpkg.
func TestRPMInventoryEnEsteEquipo(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil || !hasRPMDatabase("/") {
		t.Skip("sin base RPM")
	}
	programs, system, err := linuxInventory(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("rpm", "-qa").Output()
	if err != nil {
		t.Fatal(err)
	}
	if installed := strings.Count(string(out), "\n"); len(programs) != installed {
		t.Errorf("la sonda lee %d paquetes; rpm -qa dice %d", len(programs), installed)
	}
	if system == nil || system.Name == "" || system.Version == "" {
		t.Fatalf("sistema %+v", system)
	}
	t.Logf("%s %s · %d paquetes", system.Name, system.Version, len(programs))
}
