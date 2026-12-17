package main

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// windowsFactsJSON es lo que entrega el script en un Windows 11 sintético corrido como SYSTEM: dos vistas de HKLM, el
// HKCU de SYSTEM y dos sesiones; Office Click-to-Run y un perfil sin sesión.
const windowsFactsJSON = `{"os":{"ProductName":"Windows 10 Pro","DisplayVersion":"24H2","ReleaseId":"2009",
"CurrentMajorVersionNumber":"10","CurrentMinorVersionNumber":"0","CurrentVersion":"6.3","CurrentBuild":"26100","UBR":"2894"},
"architecture":"AMD64","reading":"sesiones","profiles_read":2,"profiles_not_read":1,
"sources":[
 {"scope":"machine","profile":0,"entries":[{"name":"7-Zip 24.09 (x64)","version":"24.09","publisher":"Igor Pavlov"},
   {"name":"Microsoft 365 Apps para empresas - es-es","version":"16.0.18227.20162","publisher":"Microsoft Corporation"}]},
 {"scope":"machine","profile":0,"entries":[{"name":" 7-Zip 24.09 (x64) ","version":"24.09 ","publisher":"Igor Pavlov"},
   {"name":"","version":"1.0","publisher":"Nadie"}]},
 {"scope":"machine","profile":0,"entries":[]},
 {"scope":"user","profile":1,"entries":[{"name":"Zoom Workplace","version":"6.3.0","publisher":"Zoom Communications, Inc."},
   {"name":"7-Zip 24.09 (x64)","version":"24.09","publisher":"Igor Pavlov"}]},
 {"scope":"user","profile":2,"entries":[{"name":"Zoom Workplace","version":"6.3.0","publisher":"Zoom Communications, Inc."},
   {"name":"Notepad++ (64-bit x64)","version":"","publisher":""}]}],
"kb":["kb5048667","KB5048667","KB5047621"," "],"product_type":1,"chassis":[10,3,10],
"office":{"VersionToReport":"16.0.18227.20162","CDNBaseUrl":"http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60","UpdateChannel":"","Platform":"x64"}}`

func windowsTestFacts(t *testing.T) windowsFacts {
	t.Helper()
	var facts windowsFacts
	if err := json.Unmarshal([]byte(windowsFactsJSON), &facts); err != nil {
		t.Fatal(err)
	}
	return facts
}

func propertyMap(properties []property) map[string]string {
	result := make(map[string]string)
	for _, p := range properties {
		result[p.Name] = p.Value
	}
	return result
}

func TestWindowsBuildComoElColector(t *testing.T) {
	cases := []struct {
		name string
		v    windowsVersion
		want string
	}{
		{"windows 10 y posteriores", windowsVersion{Major: "10", Minor: "0", CurrentVersion: "6.3", CurrentBuild: "26100", UBR: "2894"}, "10.0.26100.2894"},
		{"8.1 sin mayor ni menor", windowsVersion{CurrentVersion: "6.3", CurrentBuild: "9600", UBR: "21620"}, "6.3.9600.21620"},
		{"solo mayor usa CurrentVersion", windowsVersion{Major: "10", CurrentVersion: "6.3", CurrentBuild: "9600", UBR: "1"}, "6.3.9600.1"},
		{"sin UBR", windowsVersion{Major: "10", Minor: "0", CurrentBuild: "26100"}, ""},
		{"sin CurrentBuild", windowsVersion{Major: "10", Minor: "0", UBR: "2894"}, ""},
		{"sin prefijo", windowsVersion{CurrentBuild: "26100", UBR: "2894"}, ""},
		{"con espacios", windowsVersion{Major: " 10", Minor: "0 ", CurrentBuild: " 26100 ", UBR: "2894 "}, "10.0.26100.2894"},
	}
	for _, c := range cases {
		if got := windowsBuild(c.v); got != c.want {
			t.Errorf("%s: %q, se esperaba %q", c.name, got, c.want)
		}
	}
}

func TestProgramasUnidosComoElColector(t *testing.T) {
	programs := windowsPrograms(windowsTestFacts(t).Sources)
	got := make(map[string]inventoryComponent)
	for _, p := range programs {
		if p.Type != "application" {
			t.Errorf("tipo %q", p.Type)
		}
		got[p.Name+"|"+p.Version+"|"+p.Publisher] = p
	}
	if len(programs) != 4 || len(got) != 4 {
		t.Fatalf("se esperaban 4 programas sin repetir: %+v", programs)
	}
	// En una vista del equipo y en un perfil: del equipo, sin propiedades (bytes como antes).
	if p := got["7-Zip 24.09 (x64)|24.09|Igor Pavlov"]; p.Properties != nil {
		t.Errorf("programa del equipo con propiedades: %+v", p)
	}
	if p := got["Microsoft 365 Apps para empresas - es-es|16.0.18227.20162|Microsoft Corporation"]; p.Properties != nil {
		t.Errorf("programa del equipo con propiedades: %+v", p)
	}
	zoom := propertyMap(got["Zoom Workplace|6.3.0|Zoom Communications, Inc."].Properties)
	if !reflect.DeepEqual(zoom, map[string]string{"sbom-probe:windows:scope": "user", "sbom-probe:windows:profiles": "2"}) {
		t.Errorf("Zoom de dos perfiles: %v", zoom)
	}
	notepad := got["Notepad++ (64-bit x64)||"]
	if notepad.Version != "" || notepad.Publisher != "" || propertyMap(notepad.Properties)["sbom-probe:windows:profiles"] != "1" {
		t.Errorf("programa sin versión ni editor de un perfil: %+v", notepad)
	}
}

func TestDosVersionesSonDosProgramas(t *testing.T) {
	sources := []windowsSource{{Scope: "machine", Entries: []windowsEntry{{Name: "VLC", Version: "3.0.20"}, {Name: "VLC", Version: "3.0.21"}}}}
	if n := len(windowsPrograms(sources)); n != 2 {
		t.Fatalf("%d programas", n)
	}
	if n := len(windowsPrograms(nil)); n != 0 {
		t.Fatalf("sin lecturas: %d programas", n)
	}
}

func TestSistemaOperativoDeWindows(t *testing.T) {
	system := windowsSystem(windowsTestFacts(t))
	if system.Type != "operating-system" || system.Name != "windows" || system.Version != "10.0.26100.2894" ||
		system.BOMRef != "os:windows@10.0.26100.2894" || system.Description != "Windows 10 Pro" {
		t.Fatalf("sistema: %+v", system)
	}
	want := map[string]string{
		"sbom-probe:windows:architecture":        "AMD64",
		"sbom-probe:windows:chassis":             "3,10",
		"sbom-probe:windows:display_version":     "24H2",
		"sbom-probe:windows:kb":                  "KB5047621,KB5048667",
		"sbom-probe:windows:office:cdn_base_url": "http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60",
		"sbom-probe:windows:office:platform":     "x64",
		"sbom-probe:windows:office:version":      "16.0.18227.20162",
		"sbom-probe:windows:product_type":        "1",
		"sbom-probe:windows:profiles_not_read":   "1",
		"sbom-probe:windows:profiles_read":       "2",
		"sbom-probe:windows:user_programs":       "sesiones",
	}
	if got := propertyMap(system.Properties); !reflect.DeepEqual(got, want) {
		t.Fatalf("propiedades:\n%v\nse esperaba\n%v", got, want)
	}
	for i := 1; i < len(system.Properties); i++ {
		if system.Properties[i-1].Name >= system.Properties[i].Name {
			t.Fatalf("propiedades sin ordenar: %v", system.Properties)
		}
	}
}

func TestSistemaSinBuildNiDatosOpcionales(t *testing.T) {
	facts := windowsFacts{OS: windowsVersion{ProductName: "Windows Server 2012 R2 Standard", ReleaseID: "1607"}, Reading: "propio", ProfilesRead: 1}
	system := windowsSystem(facts)
	if system.Version != "" || system.BOMRef != "os:windows" {
		t.Fatalf("sin build: %+v", system)
	}
	want := map[string]string{"sbom-probe:windows:display_version": "1607", "sbom-probe:windows:profiles_read": "1",
		"sbom-probe:windows:user_programs": "propio"}
	if got := propertyMap(system.Properties); !reflect.DeepEqual(got, want) {
		t.Fatalf("propiedades: %v", got)
	}
}

func TestDocumentoDeWindows(t *testing.T) {
	system, programs := windowsComponents(windowsTestFacts(t))
	content, err := buildDocument(nativeTool(), system, programs)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Format   string `json:"bomFormat"`
		Spec     string `json:"specVersion"`
		Metadata struct {
			Tools struct {
				Components []toolComponent `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	if document.Format != "CycloneDX" || document.Spec != "1.6" {
		t.Fatalf("documento: %s", content)
	}
	tools := document.Metadata.Tools.Components
	if len(tools) != 1 || tools[0].Name != "sbom-probe" || tools[0].Version != version ||
		!reflect.DeepEqual(tools[0].Properties, []property{{"sbom-probe:inventory_mode", "native"}}) {
		t.Fatalf("herramienta: %+v", tools)
	}
	if len(document.Components) != 5 || document.Components[0]["type"] != "operating-system" {
		t.Fatalf("componentes: %v", document.Components)
	}
	// El embudo rechaza las propiedades egs: dentro del SBOM y solo acepta timestamp, tools y component en metadata.
	if strings.Contains(string(content), `"egs:`) || strings.Contains(string(content), `"properties":[]`) {
		t.Fatalf("propiedad egs: o lista vacía: %s", content)
	}
	again, _ := buildDocument(nativeTool(), windowsSystem(windowsTestFacts(t)), windowsPrograms(windowsTestFacts(t).Sources))
	if string(again) != string(content) {
		t.Fatal("el documento no es determinista")
	}
}

func TestLinuxSinMetadata(t *testing.T) {
	content, err := inventoryDocument(nil, []inventoryComponent{{Type: "library", Name: "a", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"a","version":"1"}]}`; string(content) != want {
		t.Fatalf("bytes de Linux cambiaron: %s", content)
	}
}

// El script solo lee por CIM lo que el registro no tiene, con tope de tiempo, entrega exactamente las claves que lee
// Go y no usa Win32_Product ni escribe en el registro.
func TestScriptDeInventario(t *testing.T) {
	script, err := os.ReadFile("windows_inventory.ps1")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	var code strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code.WriteString(line + "\n")
		}
	}
	for _, forbidden := range []string{"Win32_Product", "SetValue", "CreateSubKey", "DeleteSubKey", "Set-ItemProperty", "New-Item", "Registry"} {
		if strings.Contains(code.String(), forbidden) {
			t.Errorf("el script usa %s", forbidden)
		}
	}
	keys := regexp.MustCompile(`(\w+) = \[object\[\]\]`).FindAllStringSubmatch(text, -1)
	var got []string
	for _, k := range keys {
		got = append(got, k[1])
	}
	var want []string
	typ := reflect.TypeOf(windowsCIM{})
	for i := 0; i < typ.NumField(); i++ {
		want = append(want, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("claves del script %v, Go lee %v", got, want)
	}
	for _, timeout := range []string{"Win32_SystemEnclosure -OperationTimeoutSec", "Win32_QuickFixEngineering -OperationTimeoutSec"} {
		if !strings.Contains(text, timeout) {
			t.Errorf("lectura CIM sin tope de tiempo: %s", timeout)
		}
	}
}

// ProductOptions\ProductType se traduce al ProductType de Win32_OperatingSystem, como lo lee el colector.
func TestProductType(t *testing.T) {
	for value, want := range map[string]int{"WinNT": 1, "LanmanNT": 2, " ServerNT ": 3} {
		if got := productType(value); got == nil || *got != want {
			t.Errorf("productType(%q) = %v, quiero %d", value, got, want)
		}
	}
	for _, value := range []string{"", "Otro"} {
		if got := productType(value); got != nil {
			t.Errorf("productType(%q) = %d, quiero nil", value, *got)
		}
	}
}

// Sin CIM (WMI lento o dañado) el inventario sale igual, sin KB ni chasis; con CIM, se suman.
func TestWithCIM(t *testing.T) {
	facts := windowsFacts{KB: []string{}, Chassis: []int{}}
	if got := withCIM(facts, nil); len(got.KB) != 0 || len(got.Chassis) != 0 {
		t.Fatalf("sin CIM: %+v", got)
	}
	got := withCIM(facts, &windowsCIM{KB: []string{"KB1"}, Chassis: []int{10}})
	if !reflect.DeepEqual(got.KB, []string{"KB1"}) || !reflect.DeepEqual(got.Chassis, []int{10}) {
		t.Fatalf("con CIM: %+v", got)
	}
}

// Nombres reales del repositorio de paquetes de un Windows 11 (17-12-2026): dos Teams registrados, de los que
// Get-AppxPackage muestra solo el más nuevo.
func TestPaquetesDeLaTienda(t *testing.T) {
	programs := windowsPackages([]string{
		"MSTeams_26304.1215.5447.8183_x64__8wekyb3d8bbwe",
		"MSTeams_26334.1703.5459.7547_x64__8wekyb3d8bbwe",
		"Claude_19.9903.0.0_x64__pzs8sxrjxfjjc",
		"Claude_19.28495.1.0_x64__pzs8sxrjxfjjc",
		"Microsoft.OutlookForWindows_1.2026.1201.200_x64__8wekyb3d8bbwe",
		"Microsoft.OneDriveSync_26228.1122.3.0_neutral__8wekyb3d8bbwe",
		"Microsoft.LanguageExperiencePackes-ES_26100.176.275.0_neutral_split.language-es_8wekyb3d8bbwe",
		"nombre-que-no-calza",
		"",
	})
	got := map[string]string{}
	for _, p := range programs {
		got[p.Name] = p.Version
		if p.Type != "application" || p.Properties[0] != (property{windowsPrefix + "source", "appx"}) {
			t.Fatalf("programa: %+v", p)
		}
	}
	want := map[string]string{"MSTeams": "26334.1703.5459.7547", "Claude": "19.28495.1.0",
		"Microsoft.OutlookForWindows": "1.2026.1201.200", "Microsoft.OneDriveSync": "26228.1122.3.0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paquetes: %v", got)
	}
	if len(windowsPackages(nil)) != 0 {
		t.Fatal("sin paquetes debe dar ninguno")
	}
}

func TestCompararVersiones(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"19.28495.1.0", "19.9903.0.0", 1}, {"1.2", "1.2.0.0", 0}, {"1.0", "1.0.1", -1}, {"x", "0", 0}}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Fatalf("%s contra %s: %d", c.a, c.b, got)
		}
	}
}
