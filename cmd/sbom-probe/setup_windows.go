package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

//go:embed windows_install.ps1
var installScript string

//go:embed windows_inventory.ps1
var inventoryScript string

// publisher es el editor que muestra Aplicaciones de Windows. native.py lo fija con -ldflags, igual que los datos de
// versión del ejecutable.
var publisher = "EGS Latam"

func powershell() string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}
func removeSetup() error           { return windowsInstaller("uninstall", nil) }
func runSetup(args []string) error { return windowsInstaller("install", args) }
func windowsInstaller(action string, args []string) error {
	if len(args) > 1 {
		return errors.New("uso: sbom-probe-setup.exe install [equipo.sbom]")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	profile := filepath.Join(filepath.Dir(self), "equipo.sbom")
	if len(args) == 1 {
		profile, err = filepath.Abs(args[0])
		if err != nil {
			return err
		}
	}
	cmd := exec.Command(powershell(), "-NoProfile", "-STA", "-Command", installScript)
	cmd.Env = append(os.Environ(), "SBOM_SETUP_ACTION="+action, "SBOM_SETUP_SOURCE="+self, "SBOM_SETUP_PROFILE="+profile, "SBOM_SETUP_PID="+strconv.Itoa(os.Getpid()), "SBOM_SETUP_PUBLISHER="+publisher)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// cimTimeout acota la lectura de CIM: en algunos equipos powershell.exe tarda minutos en partir. Sin ella, el
// inventario sale igual, sin KB ni chasis, y lo dice por stderr.
const cimTimeout = 4 * time.Minute

// windowsInventory lee el registro en Go (programas de las dos vistas y de las sesiones, versión, tipo y Office) y,
// aparte y con tope, los KB y el chasis por CIM. No llama a Win32_Product, que puede disparar reparaciones de MSI.
func windowsInventory(ctx context.Context) ([]inventoryComponent, *osComponent, error) {
	facts := withCIM(registryFacts(), readCIM(ctx))
	system, programs := windowsComponents(facts)
	return programs, system, nil
}

// readCIM corre el script embebido; emite UTF-8. Si falla o se pasa del tope, nil.
func readCIM(ctx context.Context) *windowsCIM {
	ctx, cancel := context.WithTimeout(ctx, cimTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, powershell(), "-NoProfile", "-NonInteractive", "-Command", inventoryScript)
	output := &boundedBuffer{limit: 4 * 1024 * 1024}
	stderr := &boundedBuffer{limit: 64 * 1024}
	cmd.Stdout, cmd.Stderr = output, stderr
	if err := cmd.Run(); err != nil {
		log.Printf("aviso: inventario sin KB ni chasis: CIM no respondió (%v)", err)
		return nil
	}
	var cim windowsCIM
	if err := json.Unmarshal(output.Bytes(), &cim); err != nil {
		log.Printf("aviso: inventario sin KB ni chasis: %v", err)
		return nil
	}
	return &cim
}
