package main

import (
	"sort"
	"strconv"
	"strings"
)

// Inventario de Windows: lo mismo que lee el colector EGS de PowerShell (egs-colector/2), para que una sola
// herramienta lea los equipos. El registro se lee en Go (windows_registry.go) y CIM con un script corto
// (windows_inventory.ps1); los dos entregan hechos en bruto y todo lo que decide (build, unión de programas,
// propiedades) está aquí, en Go puro, para probarlo en cualquier sistema. Ningún SID, nombre de usuario ni ruta de
// perfil sale de la lectura: solo índices y conteos.

const windowsPrefix = "sbom-probe:windows:"

// windowsFacts son los hechos tal cual se leyeron del registro y de CIM.
type windowsFacts struct {
	OS              windowsVersion  `json:"os"`
	Architecture    string          `json:"architecture"`
	Reading         string          `json:"reading"`
	ProfilesRead    int             `json:"profiles_read"`
	ProfilesNotRead *int            `json:"profiles_not_read"`
	Sources         []windowsSource `json:"sources"`
	KB              []string        `json:"kb"`
	ProductType     *int            `json:"product_type"`
	Chassis         []int           `json:"chassis"`
	Office          *windowsOffice  `json:"office"`
	// Packages son los nombres completos de los paquetes de la Tienda (AppX/MSIX) del repositorio de paquetes.
	Packages []string `json:"packages"`
}

// windowsCIM es lo que entrega el script de CIM: lo único que el registro no tiene.
type windowsCIM struct {
	KB      []string `json:"kb"`
	Chassis []int    `json:"chassis"`
}

// withCIM suma los KB y el chasis; sin lectura de CIM, el inventario queda sin ellos.
func withCIM(facts windowsFacts, cim *windowsCIM) windowsFacts {
	if cim == nil {
		return facts
	}
	if cim.KB != nil {
		facts.KB = cim.KB
	}
	if cim.Chassis != nil {
		facts.Chassis = cim.Chassis
	}
	return facts
}

// productType traduce ProductOptions\ProductType al ProductType de Win32_OperatingSystem: WinNT 1 (estación),
// LanmanNT 2 (controlador de dominio), ServerNT 3 (servidor).
func productType(value string) *int {
	codes := map[string]int{"winnt": 1, "lanmannt": 2, "servernt": 3}
	if code, ok := codes[strings.ToLower(strings.TrimSpace(value))]; ok {
		return &code
	}
	return nil
}

// windowsVersion son los valores de HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, como texto.
type windowsVersion struct {
	ProductName    string `json:"ProductName"`
	DisplayVersion string `json:"DisplayVersion"`
	ReleaseID      string `json:"ReleaseId"`
	Major          string `json:"CurrentMajorVersionNumber"`
	Minor          string `json:"CurrentMinorVersionNumber"`
	CurrentVersion string `json:"CurrentVersion"`
	CurrentBuild   string `json:"CurrentBuild"`
	UBR            string `json:"UBR"`
}

// windowsSource es una lectura de Uninstall: el equipo (HKLM en las dos vistas, y el HKCU de SYSTEM) o un perfil
// de persona, con un índice opaco.
type windowsSource struct {
	Scope   string         `json:"scope"`
	Profile int            `json:"profile"`
	Entries []windowsEntry `json:"entries"`
}

type windowsEntry struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
}

// windowsOffice es HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration (vista de 64 bits).
type windowsOffice struct {
	Version       string `json:"VersionToReport"`
	CDNBaseURL    string `json:"CDNBaseUrl"`
	UpdateChannel string `json:"UpdateChannel"`
	Platform      string `json:"Platform"`
}

// windowsBuild arma el build como el colector: <mayor>.<menor>.<CurrentBuild>.<UBR>; si faltan mayor o menor
// (Windows 8.1 y Server 2012 R2), CurrentVersion como prefijo. Sin alguna parte, vacío.
func windowsBuild(v windowsVersion) string {
	prefix := strings.TrimSpace(v.CurrentVersion)
	if major, minor := strings.TrimSpace(v.Major), strings.TrimSpace(v.Minor); major != "" && minor != "" {
		prefix = major + "." + minor
	}
	build, ubr := strings.TrimSpace(v.CurrentBuild), strings.TrimSpace(v.UBR)
	if prefix == "" || build == "" || ubr == "" {
		return ""
	}
	return prefix + "." + build + "." + ubr
}

// windowsPrograms une las lecturas como Unir-Programas del colector: sin repetir por nombre, versión y editor
// (recortados; un nombre en blanco no cuenta). Del equipo si aparece en una lectura del equipo; si no, de usuario,
// con cuántos perfiles distintos lo tienen.
func windowsPrograms(sources []windowsSource) []inventoryComponent {
	type seen struct {
		entry    windowsEntry
		machine  bool
		profiles map[int]bool
	}
	all := make(map[windowsEntry]*seen)
	for _, source := range sources {
		for _, raw := range source.Entries {
			entry := windowsEntry{strings.TrimSpace(raw.Name), strings.TrimSpace(raw.Version), strings.TrimSpace(raw.Publisher)}
			if entry.Name == "" {
				continue
			}
			item, ok := all[entry]
			if !ok {
				item = &seen{entry: entry, profiles: make(map[int]bool)}
				all[entry] = item
			}
			if source.Scope == "machine" {
				item.machine = true
			} else {
				item.profiles[source.Profile] = true
			}
		}
	}
	programs := make([]inventoryComponent, 0, len(all))
	for _, item := range all {
		program := inventoryComponent{Type: "application", Name: item.entry.Name, Version: item.entry.Version,
			Publisher: item.entry.Publisher}
		if !item.machine {
			program.Properties = []property{
				{Name: windowsPrefix + "profiles", Value: strconv.Itoa(len(item.profiles))},
				{Name: windowsPrefix + "scope", Value: "user"},
			}
		}
		programs = append(programs, program)
	}
	return programs
}

// windowsSystem es el componente operating-system de Windows: nombre windows, versión el build y descripción el
// ProductName (como el ID y PRETTY_NAME de Linux). Va siempre, aunque falte el build: dice qué se leyó.
func windowsSystem(facts windowsFacts) *osComponent {
	build := windowsBuild(facts.OS)
	system := &osComponent{Type: "operating-system", BOMRef: "os:windows", Name: "windows", Version: build,
		Description: strings.TrimSpace(facts.OS.ProductName)}
	if build != "" {
		system.BOMRef += "@" + build
	}
	values := map[string]string{
		"architecture":  strings.TrimSpace(facts.Architecture),
		"user_programs": facts.Reading,
		"profiles_read": strconv.Itoa(facts.ProfilesRead),
	}
	values["display_version"] = strings.TrimSpace(facts.OS.DisplayVersion)
	if values["display_version"] == "" {
		values["display_version"] = strings.TrimSpace(facts.OS.ReleaseID)
	}
	if facts.ProfilesNotRead != nil {
		values["profiles_not_read"] = strconv.Itoa(*facts.ProfilesNotRead)
	}
	if facts.ProductType != nil {
		values["product_type"] = strconv.Itoa(*facts.ProductType)
	}
	values["chassis"] = joinInts(facts.Chassis)
	values["kb"] = joinKB(facts.KB)
	if office := facts.Office; office != nil {
		values["office:version"] = strings.TrimSpace(office.Version)
		values["office:cdn_base_url"] = strings.TrimSpace(office.CDNBaseURL)
		values["office:update_channel"] = strings.TrimSpace(office.UpdateChannel)
		values["office:platform"] = strings.TrimSpace(office.Platform)
	}
	names := make([]string, 0, len(values))
	for name, value := range values {
		if value != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		system.Properties = append(system.Properties, property{Name: windowsPrefix + name, Value: values[name]})
	}
	return system
}

func joinInts(values []int) string {
	unique := make(map[int]bool)
	sorted := make([]int, 0, len(values))
	for _, v := range values {
		if !unique[v] {
			unique[v] = true
			sorted = append(sorted, v)
		}
	}
	sort.Ints(sorted)
	texts := make([]string, len(sorted))
	for i, v := range sorted {
		texts[i] = strconv.Itoa(v)
	}
	return strings.Join(texts, ",")
}

// joinKB deja los KB como el lector del colector en el embudo: en mayúsculas, sin repetir y ordenados.
func joinKB(values []string) string {
	unique := make(map[string]bool)
	sorted := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.ToUpper(strings.TrimSpace(v))
		if v != "" && !unique[v] {
			unique[v] = true
			sorted = append(sorted, v)
		}
	}
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// windowsComponents pasa los hechos del script al sistema operativo y los programas del documento.
func windowsComponents(facts windowsFacts) (*osComponent, []inventoryComponent) {
	return windowsSystem(facts), append(windowsPrograms(facts.Sources), windowsPackages(facts.Packages)...)
}

// windowsPackages convierte los paquetes de la Tienda (AppX/MSIX: Teams y Outlook nuevos, OneDrive, apps de la
// Tienda) en programas. El nombre completo es <nombre>_<versión>_<arquitectura>_<recurso>_<editor>. Quedan fuera los
// paquetes de recursos (idioma, escala), que no son programas. Windows deja en el repositorio la versión anterior
// hasta limpiarla (verificado el 17-12 con Teams: dos versiones registradas y Get-AppxPackage muestra solo la nueva),
// así que de cada paquete (nombre y editor) va solo la versión más alta. Un nombre que no calza no se adivina.
func windowsPackages(fullNames []string) []inventoryComponent {
	type pkg struct{ name, version, arch, publisher string }
	best := map[string]pkg{}
	for _, full := range fullNames {
		parts := strings.Split(strings.TrimSpace(full), "_")
		if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[4] == "" || parts[3] != "" {
			continue
		}
		candidate := pkg{parts[0], parts[1], parts[2], parts[4]}
		key := strings.ToLower(candidate.name + "_" + candidate.publisher)
		if current, ok := best[key]; !ok || compareVersions(candidate.version, current.version) > 0 {
			best[key] = candidate
		}
	}
	keys := make([]string, 0, len(best))
	for key := range best {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	programs := make([]inventoryComponent, 0, len(keys))
	for _, key := range keys {
		p := best[key]
		program := inventoryComponent{Type: "application", Name: p.name, Version: p.version,
			Properties: []property{{Name: windowsPrefix + "source", Value: "appx"},
				{Name: windowsPrefix + "appx:publisher_id", Value: p.publisher}}}
		if p.arch != "" {
			program.Properties = append(program.Properties, property{Name: windowsPrefix + "appx:architecture", Value: p.arch})
		}
		programs = append(programs, program)
	}
	return programs
}

// compareVersions compara versiones de paquete (cuatro números separados por punto); una parte que no es número
// vale 0. Devuelve -1, 0 o 1.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
