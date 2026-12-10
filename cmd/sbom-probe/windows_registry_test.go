//go:build windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// En un Windows de verdad, como el usuario que corre las pruebas: lee el registro sin PowerShell, en menos de un
// segundo por lo general, con el build completo y sin ningún SID en lo que sale.
func TestRegistryFactsEnEsteEquipo(t *testing.T) {
	start := time.Now()
	facts := registryFacts()
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("el registro tardó %v", elapsed)
	}
	if facts.Reading != readingOwnProfile || facts.ProfilesRead != 1 {
		t.Errorf("lectura %q con %d perfiles; como usuario es %q con 1", facts.Reading, facts.ProfilesRead, readingOwnProfile)
	}
	if facts.ProfilesNotRead == nil {
		t.Error("ProfileList no se leyó")
	}
	if len(facts.Sources) != 3 || facts.Sources[0].Scope != sourceScopeMachine || facts.Sources[2].Scope != sourceScopeUserName {
		t.Fatalf("lecturas: %d", len(facts.Sources))
	}
	if len(facts.Sources[0].Entries) == 0 {
		t.Error("HKLM sin programas")
	}
	build := windowsBuild(facts.OS)
	if !regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`).MatchString(build) {
		t.Errorf("build %q", build)
	}
	if facts.ProductType == nil {
		t.Error("sin ProductType")
	}
	system, programs := windowsComponents(facts)
	if system == nil || system.Version != build || len(programs) == 0 {
		t.Fatalf("sistema %+v con %d programas", system, len(programs))
	}
	content, err := json.Marshal(struct {
		S *osComponent
		P []inventoryComponent
	}{system, programs})
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`S-1-(5-21|12-1)-`).Match(content) || strings.Contains(string(content), `\Users\`) {
		t.Error("un SID o una ruta de perfil salió en el inventario")
	}
	t.Logf("build %s · %d programas · %d perfiles sin leer · tipo %d", build, len(programs), *facts.ProfilesNotRead, *facts.ProductType)
}

// Con SBOM_PROBE_DOCUMENTO=<archivo>, arma el inventario nativo completo de este equipo (también CIM, que puede
// tardar minutos) y lo deja en ese archivo, para validarlo con el embudo. No corre en la suite normal.
func TestDocumentoNativoDeEsteEquipo(t *testing.T) {
	destination := os.Getenv("SBOM_PROBE_DOCUMENTO")
	if destination == "" {
		t.Skip("sin SBOM_PROBE_DOCUMENTO")
	}
	document, err := nativeInventory(context.Background(), `C:\`)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM(document); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, document, 0o600); err != nil {
		t.Fatal(err)
	}
}
