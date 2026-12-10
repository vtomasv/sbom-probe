package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testdata/macos/raiz es un macOS de juguete escrito con plistlib de Python (testdata/macos/generar.py): XML y binario.
var macRoot = filepath.Join("testdata", "macos", "raiz")

func TestPlistXMLYBinario(t *testing.T) {
	xmlValues, err := readPlistStrings(mustRead(t, filepath.Join(macRoot, "Applications", "Firefox.app", "Contents", "Info.plist")))
	if err != nil {
		t.Fatal(err)
	}
	if xmlValues["CFBundleIdentifier"] != "org.mozilla.firefox" || xmlValues["CFBundleShortVersionString"] != "199.0.1" {
		t.Fatalf("XML: %v", xmlValues)
	}
	if _, ok := xmlValues["NSHighResolutionCapable"]; ok {
		t.Error("un valor que no es texto salió como texto")
	}
	binValues, err := readPlistStrings(mustRead(t, filepath.Join(macRoot, "Applications", "Google Chrome.app", "Contents", "Info.plist")))
	if err != nil {
		t.Fatal(err)
	}
	if len(binValues) < 7 || binValues["CFBundleDisplayName"] != "Google Chrome" || binValues["KSProductID"] != "com.google.Chrome" {
		t.Fatalf("binario: %v", binValues)
	}
	utf16Values, err := readPlistStrings(mustRead(t, filepath.Join(macRoot, "Applications", "Utilities", "Café Ficticio.app", "Contents", "Info.plist")))
	if err != nil || utf16Values["CFBundleName"] != "Café Ficticio" {
		t.Fatalf("UTF-16: %v %v", utf16Values, err)
	}
}

// Una lista cortada en cualquier punto o con bytes cambiados da error o un mapa, nunca un pánico.
func TestPlistDanadoNoRevienta(t *testing.T) {
	for _, path := range []string{
		filepath.Join(macRoot, "Applications", "Google Chrome.app", "Contents", "Info.plist"),
		filepath.Join(macRoot, "Applications", "Firefox.app", "Contents", "Info.plist"),
	} {
		content := mustRead(t, path)
		for n := 0; n < len(content); n++ {
			_, _ = readPlistStrings(content[:n])
			changed := bytes.Clone(content)
			changed[n] ^= 0xFF
			_, _ = readPlistStrings(changed)
		}
	}
	for _, bad := range [][]byte{nil, []byte("bplist00"), []byte("<plist><array/></plist>"), []byte("no")} {
		if _, err := readPlistStrings(bad); err == nil {
			t.Errorf("%q se leyó", bad)
		}
	}
}

func TestMacSystem(t *testing.T) {
	system, err := macSystem(macRoot, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	want := &osComponent{Type: "operating-system", BOMRef: "os:macos@15.5", Name: "macos", Version: "15.5",
		Description: "macOS", Properties: []property{
			{macPrefix + "architecture", "arm64"}, {macPrefix + "build", "24F74"},
			{macPrefix + "rsr_build", "24F74909a"}, {macPrefix + "version_extra", "(a)"}}}
	if !reflect.DeepEqual(system, want) {
		t.Fatalf("sistema %+v", system)
	}
	if _, err := macSystem(t.TempDir(), "arm64"); err == nil {
		t.Fatal("sin SystemVersion.plist no es error")
	}
}

func TestMacInventory(t *testing.T) {
	programs, system, err := macInventory(context.Background(), macRoot)
	if err != nil || system == nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range programs {
		line := p.Name + " " + p.Version
		for _, prop := range p.Properties {
			line += " " + strings.TrimPrefix(prop.Name, macPrefix) + "=" + prop.Value
		}
		got = append(got, line)
	}
	want := []string{
		"Café Ficticio 7.1 bundle_id=cl.ficticio.cafe",
		"Firefox 199.0.1 bundle_id=org.mozilla.firefox",
		"Google Chrome 199.0.9999.1 bundle_id=com.google.Chrome",
		"VLC 3.0.99 bundle_id=org.videolan.vlc profiles=2 scope=user",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("programas:\n%s", strings.Join(got, "\n"))
	}
	document, err := buildDocument(nativeTool(), system, programs)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM(document); err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"ana", "beto", "Users", "Compartida", "plugin-container"} {
		if bytes.Contains(document, []byte(private)) {
			t.Errorf("%q salió en el inventario", private)
		}
	}
	var parsed struct {
		Metadata documentMetadata `json:"metadata"`
	}
	if json.Unmarshal(document, &parsed) != nil || parsed.Metadata.Tools.Components[0].Properties[0].Value != "native" {
		t.Error("sin modo native declarado")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
