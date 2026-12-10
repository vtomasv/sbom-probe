package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Inventario nativo de macOS, sin Syft y sin ejecutar nada: el sistema sale de
// /System/Library/CoreServices/SystemVersion.plist (lo mismo que muestra sw_vers) y los programas del Info.plist de
// cada .app en /Applications (y una carpeta más abajo, como /Applications/Utilities) y, por usuario, en
// /Users/<usuario>/Applications. Solo lectura y sin seguir enlaces. Ningún nombre de usuario sale: los perfiles se
// cuentan. Todo con la raíz como parámetro, para probarlo en cualquier sistema.

const (
	macPrefix         = "sbom-probe:macos:"
	systemVersionPath = "System/Library/CoreServices/SystemVersion.plist"
	// Con una respuesta rápida de seguridad (RSR, macOS 13 o posterior), la versión con su sufijo «(a)» está en la
	// copia del cryptex del sistema; sw_vers la muestra desde ahí.
	rsrVersionPath        = "System/Volumes/Preboot/Cryptexes/OS/System/Library/CoreServices/SystemVersion.plist"
	maxMacApplications    = 5000
	macApplicationsFolder = "Applications"
)

type macApp struct {
	name, version, bundleID string
}

// macInventory arma el sistema y los programas desde root (/ en un equipo).
func macInventory(_ context.Context, root string) ([]inventoryComponent, *osComponent, error) {
	system, err := macSystem(root, runtime.GOARCH)
	if err != nil {
		return nil, nil, err
	}
	machine := macApplications(filepath.Join(root, macApplicationsFolder))
	var users [][]macApp
	if entries, err := os.ReadDir(filepath.Join(root, "Users")); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() || entry.Name() == "Shared" || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			if apps := macApplications(filepath.Join(root, "Users", entry.Name(), macApplicationsFolder)); len(apps) > 0 {
				users = append(users, apps)
			}
		}
	}
	return macPrograms(machine, users), system, nil
}

// macSystem lee SystemVersion.plist: ProductName (macOS), ProductVersion (15.5) y ProductBuildVersion (24F74), las
// claves que muestra sw_vers. Con una RSR instalada, ProductVersionExtra ((a)) y su build salen de la copia del
// cryptex.
func macSystem(root, goarch string) (*osComponent, error) {
	content, err := readSmallFile(filepath.Join(root, systemVersionPath))
	if err != nil {
		return nil, errors.New("leer la versión de macOS: " + err.Error())
	}
	values, err := readPlistStrings(content)
	if err != nil {
		return nil, errors.New("leer la versión de macOS: " + err.Error())
	}
	version := strings.TrimSpace(values["ProductVersion"])
	if version == "" {
		return nil, errors.New("leer la versión de macOS: SystemVersion.plist sin ProductVersion")
	}
	system := &osComponent{Type: "operating-system", BOMRef: "os:macos@" + version, Name: "macos", Version: version,
		Description: strings.TrimSpace(values["ProductName"])}
	extra, rsrBuild := values["ProductVersionExtra"], ""
	if content, err := readSmallFile(filepath.Join(root, rsrVersionPath)); err == nil {
		if rsr, err := readPlistStrings(content); err == nil && strings.TrimSpace(rsr["ProductVersionExtra"]) != "" {
			extra, rsrBuild = rsr["ProductVersionExtra"], rsr["ProductBuildVersion"]
		}
	}
	for _, item := range []struct{ name, value string }{
		{"architecture", goarch},
		{"build", values["ProductBuildVersion"]},
		{"rsr_build", rsrBuild},
		{"version_extra", extra},
	} {
		if value := strings.TrimSpace(item.value); value != "" {
			system.Properties = append(system.Properties, property{Name: macPrefix + item.name, Value: value})
		}
	}
	return system, nil
}

// macApplications busca .app en la carpeta y una carpeta más abajo; dentro de un .app no busca (los ayudantes de un
// programa no son programas instalados).
func macApplications(folder string) []macApp {
	var apps []macApp
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if len(apps) >= maxMacApplications || !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if strings.HasSuffix(entry.Name(), ".app") {
				if app, ok := macApplication(path); ok {
					apps = append(apps, app)
				}
			} else if depth == 0 {
				walk(path, 1)
			}
		}
	}
	walk(folder, 0)
	return apps
}

// macApplication lee Contents/Info.plist: el nombre visible (CFBundleDisplayName, CFBundleName o el de la carpeta),
// la versión de mercado (CFBundleShortVersionString o, si falta, CFBundleVersion) y el identificador.
func macApplication(path string) (macApp, bool) {
	content, err := readSmallFile(filepath.Join(path, "Contents", "Info.plist"))
	if err != nil {
		return macApp{}, false
	}
	values, err := readPlistStrings(content)
	if err != nil {
		return macApp{}, false
	}
	name := firstNonEmpty(values["CFBundleDisplayName"], values["CFBundleName"],
		strings.TrimSuffix(filepath.Base(path), ".app"))
	version := firstNonEmpty(values["CFBundleShortVersionString"], values["CFBundleVersion"])
	return macApp{name: name, version: version, bundleID: strings.TrimSpace(values["CFBundleIdentifier"])}, name != ""
}

// macPrograms une como Windows: sin repetir por nombre, versión e identificador; del equipo si está en
// /Applications; si no, de usuario con cuántos perfiles lo tienen.
func macPrograms(machine []macApp, users [][]macApp) []inventoryComponent {
	type key = macApp
	inMachine := map[key]bool{}
	profiles := map[key]int{}
	var order []key
	for _, app := range machine {
		if !inMachine[app] {
			if profiles[app] == 0 {
				order = append(order, app)
			}
			inMachine[app] = true
		}
	}
	for _, apps := range users {
		seen := map[key]bool{}
		for _, app := range apps {
			if seen[app] {
				continue
			}
			seen[app] = true
			if !inMachine[app] && profiles[app] == 0 {
				order = append(order, app)
			}
			profiles[app]++
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].name < order[j].name })
	programs := make([]inventoryComponent, 0, len(order))
	for _, app := range order {
		component := inventoryComponent{Type: "application", Name: app.name, Version: app.version}
		if app.bundleID != "" {
			component.Properties = append(component.Properties, property{Name: macPrefix + "bundle_id", Value: app.bundleID})
		}
		if !inMachine[app] {
			component.Properties = append(component.Properties,
				property{Name: macPrefix + "profiles", Value: strconv.Itoa(profiles[app])},
				property{Name: macPrefix + "scope", Value: "user"})
		}
		programs = append(programs, component)
	}
	return programs
}

func readSmallFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPlistBytes {
		return nil, errors.New("no es un archivo regular o es demasiado grande")
	}
	return os.ReadFile(path)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
