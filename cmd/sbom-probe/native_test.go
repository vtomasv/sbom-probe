package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const debianRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n" +
	"VERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\nID_LIKE=\"base-uno base-dos\"\nHOME_URL=\"https://www.debian.org/\"\n"

const debianStatus = "Package: zeta\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0-1\n\n" +
	"Package: libc6\nSource: glibc (2.36-9+deb12u4)\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9+deb12u4+b1\n\n" +
	"Package: libc6\nSource: glibc (2.36-9+deb12u4)\nStatus: install ok installed\nArchitecture: i386\nVersion: 2.36-9+deb12u4+b1\n"

// linuxDocument arma el documento de Linux desde una raíz sintética, en cualquier sistema.
func linuxDocument(t *testing.T, release, status string) (json.RawMessage, map[string]any) {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{"etc/os-release": release, "var/lib/dpkg/status": status} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	packages, system, err := debianInventory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	content, err := inventoryDocument(system, packages)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	return content, document
}

func components(t *testing.T, document map[string]any) []map[string]any {
	t.Helper()
	list, ok := document["components"].([]any)
	if !ok {
		t.Fatalf("components no es una lista: %v", document["components"])
	}
	result := make([]map[string]any, len(list))
	for i, item := range list {
		if result[i], ok = item.(map[string]any); !ok {
			t.Fatalf("components[%d] no es un objeto", i)
		}
	}
	return result
}

func TestDpkgOnlyInstalled(t *testing.T) {
	status := "Package: borrado\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.3+1\n"
	got, err := readDpkg(context.Background(), strings.NewReader(status), "debian", "13")
	if err != nil || len(got) != 1 || got[0].Name != "demo" || !strings.Contains(got[0].PURL, "distro=debian-13") {
		t.Fatalf("inventario: %v %v", got, err)
	}
}

// El paquete fuente viaja en el calificador upstream con la regla de Syft: ausente si dpkg no trae Source,
// "nombre" o "nombre@versión"; url.Values codifica '@', '+' y ':' y Grype los decodifica antes de separar.
func TestDpkgSourceUpstream(t *testing.T) {
	cases := []struct {
		name   string
		status string
		purls  []string
	}{
		{"ausente", "Package: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n",
			[]string{"pkg:deb/debian/demo@1.0-1?arch=amd64&distro=debian-12"}},
		{"solo nombre", "Package: libdemo1\nSource: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n",
			[]string{"pkg:deb/debian/libdemo1@1.0-1?arch=amd64&distro=debian-12&upstream=demo"}},
		{"con versión", "Package: libc6\nSource: glibc (2.36-9+deb12u4)\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9+deb12u4+b1\n",
			[]string{"pkg:deb/debian/libc6@2.36-9+deb12u4+b1?arch=amd64&distro=debian-12&upstream=glibc%402.36-9%2Bdeb12u4"}},
		{"con época", "Package: passwd\nSource: shadow (1:4.13+dfsg1-1)\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:4.13+dfsg1-1+b1\n",
			[]string{"pkg:deb/debian/passwd@1:4.13+dfsg1-1+b1?arch=amd64&distro=debian-12&upstream=shadow%401%3A4.13%2Bdfsg1-1"}},
		{"multiarch", "Package: libc6\nSource: glibc\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9\n\n" +
			"Package: libc6\nSource: glibc\nStatus: install ok installed\nArchitecture: i386\nVersion: 2.36-9\n",
			[]string{"pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12&upstream=glibc",
				"pkg:deb/debian/libc6@2.36-9?arch=i386&distro=debian-12&upstream=glibc"}},
		{"mal formado", "Package: libuno\nSource: demo (1.0-1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n" +
			"Package: libdos\nSource: demo extra\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0-1\n",
			[]string{"pkg:deb/debian/libuno@1.0-1?arch=amd64&distro=debian-12&upstream=demo",
				"pkg:deb/debian/libdos@1.0-1?arch=all&distro=debian-12&upstream=demo"}},
		{"sin fuga", "Package: borrado\nSource: fuente-borrada\nStatus: deinstall ok config-files\nVersion: 1\n\n" +
			"Package: sola\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\nDescription: demo\n Source: falso\n\n" +
			"Source: real\nPackage: libreal\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3\n",
			[]string{"pkg:deb/debian/sola@2?arch=amd64&distro=debian-12",
				"pkg:deb/debian/libreal@3?arch=amd64&distro=debian-12&upstream=real"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := readDpkg(context.Background(), strings.NewReader(c.status), "debian", "12")
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.purls) {
				t.Fatalf("se esperaban %d paquetes y salieron %d: %v", len(c.purls), len(got), got)
			}
			for i, want := range c.purls {
				if got[i].PURL != want {
					t.Errorf("purl %d:\n got  %s\n want %s", i, got[i].PURL, want)
				}
			}
		})
	}
}

// Lo que Grype lee después de decodificar: la época, los '+' y el '@' que separa fuente y versión.
func TestDpkgUpstreamDecodes(t *testing.T) {
	status := "Package: passwd\nSource: shadow (1:4.13+dfsg1-1)\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:4.13+dfsg1-1+b1\n"
	got, err := readDpkg(context.Background(), strings.NewReader(status), "debian", "12")
	if err != nil || len(got) != 1 {
		t.Fatalf("inventario: %v %v", got, err)
	}
	base, query, _ := strings.Cut(got[0].PURL, "?")
	_, rawVersion, _ := strings.Cut(base, "@")
	version, err := url.PathUnescape(rawVersion)
	if err != nil || version != "1:4.13+dfsg1-1+b1" {
		t.Fatalf("versión decodificada %q: %v", version, err)
	}
	qualifiers, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	if name, sourceVersion, _ := strings.Cut(qualifiers.Get("upstream"), "@"); name != "shadow" || sourceVersion != "1:4.13+dfsg1-1" {
		t.Fatalf("upstream decodificado %q", qualifiers.Get("upstream"))
	}
}

// Caso 8: un solo operating-system, primero, con la forma mínima; ID_LIKE no viaja por ahora.
func TestLinuxDocumentDeclaresOperatingSystem(t *testing.T) {
	content, _ := linuxDocument(t, debianRelease, debianStatus)
	want := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
		`{"type":"operating-system","bom-ref":"os:debian@12","name":"debian","version":"12","description":"Debian GNU/Linux 12 (bookworm)"},` +
		`{"type":"library","name":"libc6","version":"2.36-9+deb12u4+b1","purl":"pkg:deb/debian/libc6@2.36-9+deb12u4+b1?arch=amd64\u0026distro=debian-12\u0026upstream=glibc%402.36-9%2Bdeb12u4"},` +
		`{"type":"library","name":"libc6","version":"2.36-9+deb12u4+b1","purl":"pkg:deb/debian/libc6@2.36-9+deb12u4+b1?arch=i386\u0026distro=debian-12\u0026upstream=glibc%402.36-9%2Bdeb12u4"},` +
		`{"type":"library","name":"zeta","version":"2.0-1","purl":"pkg:deb/debian/zeta@2.0-1?arch=amd64\u0026distro=debian-12"}]}`
	if string(content) != want {
		t.Fatalf("documento:\n got  %s\n want %s", content, want)
	}
}

// Caso 9: sin VERSION_ID no hay version ni distro, y sin PRETTY_NAME no hay description.
func TestOperatingSystemOmitsMissingFields(t *testing.T) {
	cases := []struct {
		name, release string
		system        map[string]any
		purl          string
	}{
		{"sin VERSION_ID", "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux trixie/sid\"\nVERSION_CODENAME=trixie\n",
			map[string]any{"type": "operating-system", "bom-ref": "os:debian", "name": "debian", "description": "Debian GNU/Linux trixie/sid"},
			"pkg:deb/debian/demo@1.0-1?arch=amd64"},
		{"sin PRETTY_NAME", "ID=debian\nVERSION_ID=12\n",
			map[string]any{"type": "operating-system", "bom-ref": "os:debian@12", "name": "debian", "version": "12"},
			"pkg:deb/debian/demo@1.0-1?arch=amd64&distro=debian-12"},
		{"solo ID", "ID=debian\n",
			map[string]any{"type": "operating-system", "bom-ref": "os:debian", "name": "debian"},
			"pkg:deb/debian/demo@1.0-1?arch=amd64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, document := linuxDocument(t, c.release, "Package: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n")
			list := components(t, document)
			if len(list) != 2 || !reflect.DeepEqual(list[0], c.system) || list[1]["purl"] != c.purl {
				t.Fatalf("componentes: %v", list)
			}
		})
	}
}

// Caso 11: las reglas que el embudo aplica al documento de la sonda (bom_sonda.py, bom.py y el esquema 1.6).
func TestLinuxDocumentFitsConsumerRules(t *testing.T) {
	content, document := linuxDocument(t, debianRelease, debianStatus)
	keys := make([]string, 0, len(document))
	for key := range document {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, []string{"bomFormat", "components", "specVersion", "version"}) {
		t.Fatalf("claves de la raíz: %v", keys)
	}
	if document["specVersion"] != "1.6" || strings.Contains(string(content), "egs:") {
		t.Fatal("specVersion distinta de 1.6 o propiedad egs:")
	}
	allowed := map[string]bool{"type": true, "bom-ref": true, "name": true, "version": true, "description": true, "publisher": true, "purl": true}
	systems, refs := 0, map[string]bool{}
	for i, component := range components(t, document) {
		for key := range component {
			if !allowed[key] {
				t.Errorf("components[%d] trae la clave %q", i, key)
			}
		}
		if name, _ := component["name"].(string); name == "" || component["type"] == "" {
			t.Errorf("components[%d] sin type o name", i)
		}
		if component["type"] == "operating-system" {
			systems++
			if i != 0 {
				t.Errorf("el sistema operativo está en components[%d], no primero", i)
			}
		}
		if ref, ok := component["bom-ref"].(string); ok {
			if ref == "" || ref == "equipo" || refs[ref] {
				t.Errorf("bom-ref vacío, repetido o igual al del equipo: %q", ref)
			}
			refs[ref] = true
		}
	}
	if systems != 1 {
		t.Fatalf("se esperaba un solo operating-system y hay %d", systems)
	}
}

// Caso 12: sin sistema operativo (Windows) el documento sale con los mismos bytes que antes del cambio.
func TestDocumentWithoutSystemKeepsTodayBytes(t *testing.T) {
	programs := []inventoryComponent{
		{Type: "application", Name: "Zeta <Beta> & Co", Version: "2.0", Publisher: "Editor"},
		{Type: "application", Name: "Alfa", Version: "1.0"},
	}
	for _, c := range []struct {
		name     string
		packages []inventoryComponent
		want     string
	}{
		{"programas", programs, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
			`{"type":"application","name":"Alfa","version":"1.0"},` +
			`{"type":"application","name":"Zeta \u003cBeta\u003e \u0026 Co","version":"2.0","publisher":"Editor"}]}`},
		{"lista vacía", []inventoryComponent{}, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`},
		{"sin lista", nil, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":null}`},
	} {
		packages := c.packages
		if packages != nil {
			packages = append(make([]inventoryComponent, 0, len(packages)), packages...)
		}
		got, err := inventoryDocument(nil, packages)
		if err != nil || string(got) != c.want {
			t.Fatalf("%s:\n got  %s\n want %s (%v)", c.name, got, c.want, err)
		}
	}
	// Copia literal de la estructura de antes del cambio, con la lista ya ordenada.
	sorted := []inventoryComponent{programs[1], programs[0]}
	before, err := json.Marshal(struct {
		Format     string               `json:"bomFormat"`
		Spec       string               `json:"specVersion"`
		Version    int                  `json:"version"`
		Components []inventoryComponent `json:"components"`
	}{"CycloneDX", "1.6", 1, sorted})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := inventoryDocument(nil, append([]inventoryComponent(nil), sorted...)); err != nil || string(got) != string(before) {
		t.Fatalf("difiere de la estructura anterior:\n got  %s\n want %s", got, before)
	}
}

// Caso 14: la misma entrada da los mismos bytes, en cualquier orden.
func TestNativeDocumentIsDeterministic(t *testing.T) {
	first, _ := linuxDocument(t, debianRelease, debianStatus)
	stanzas := strings.Split(strings.TrimSuffix(debianStatus, "\n"), "\n\n")
	reversed := ""
	for i := len(stanzas) - 1; i >= 0; i-- {
		reversed += stanzas[i] + "\n\n"
	}
	second, _ := linuxDocument(t, debianRelease, reversed)
	if string(first) != string(second) {
		t.Fatalf("el orden de dpkg cambia el documento:\n%s\n%s", first, second)
	}
}

// Derivado: se fija el comportamiento de hoy (espacio de nombres y distro con ID); ID_LIKE no se usa.
func TestDerivativeKeepsItsOwnID(t *testing.T) {
	release := "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nPRETTY_NAME=\"Linux Mint 22\"\n"
	content, document := linuxDocument(t, release, "Package: libdemo1\nSource: demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n")
	list := components(t, document)
	system := map[string]any{"type": "operating-system", "bom-ref": "os:linuxmint@22", "name": "linuxmint", "version": "22", "description": "Linux Mint 22"}
	if len(list) != 2 || !reflect.DeepEqual(list[0], system) ||
		list[1]["purl"] != "pkg:deb/linuxmint/libdemo1@1.0-1?arch=amd64&distro=linuxmint-22&upstream=demo" {
		t.Fatalf("componentes: %v", list)
	}
	if strings.Contains(string(content), "ubuntu") {
		t.Fatal("ID_LIKE no debe aparecer en el documento")
	}
}

// Presupuesto: 5.000 paquetes de nombre, versión y fuente largos caben bajo el tope de 4 MiB del receptor de EGS.
func TestFiveThousandLongPackagesFitUnderFourMiB(t *testing.T) {
	var status strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&status, "Package: libpaquete-sintetico-con-nombre-largo-%05d-complementos\n"+
			"Source: fuente-sintetica-con-nombre-largo-%05d (1:12.345.6789+dfsg1-2ubuntu0.24.04.1)\n"+
			"Status: install ok installed\nArchitecture: amd64\nVersion: 1:12.345.6789+dfsg1-2ubuntu0.24.04.1+b1\n\n", i, i)
	}
	packages, err := readDpkg(context.Background(), strings.NewReader(status.String()), "ubuntu", "24.04")
	if err != nil || len(packages) != 5000 {
		t.Fatalf("inventario: %d %v", len(packages), err)
	}
	system := &osComponent{Type: "operating-system", BOMRef: "os:ubuntu@24.04", Name: "ubuntu", Version: "24.04", Description: "Ubuntu 24.04.1 LTS"}
	content, err := inventoryDocument(system, packages)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d bytes, %d por paquete", len(content), len(content)/5000)
	if len(content) >= 4<<20 {
		t.Fatalf("%d bytes: pasa el tope de 4 MiB", len(content))
	}
}

func TestEnrollValidatesBeforePublishing(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if _, err := tls.X509KeyPair([]byte(crt), []byte(private)); err != nil {
		t.Fatal(err)
	}
	p := profile{Version: 1, ServerURL: server.URL, ClientID: "cliente", CA: crt, Certificate: crt, Key: private, Token: strings.Repeat("a", 32)}
	dir := t.TempDir()
	source, target := filepath.Join(dir, "equipo.sbom"), filepath.Join(dir, "config.json")
	write := func() {
		b, _ := json.Marshal(p)
		if err := os.WriteFile(source, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if err := enroll(source, target); err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfig(target)
	if err != nil || cfg.InventoryMode != "native" {
		t.Fatal(err)
	}
	id, err := getMachineID(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(target)
	p.Key = "dañada"
	write()
	if err := enroll(source, target); err == nil {
		t.Fatal("clave inválida aceptada")
	}
	current, _ := os.ReadFile(target)
	if string(current) != string(original) {
		t.Fatal("configuración dañada")
	}
	p.Key = private
	write()
	if err := enroll(source, target); err != nil {
		t.Fatal(err)
	}
	cfg, err = readConfig(target)
	if err != nil {
		t.Fatal(err)
	}
	if id2, err := getMachineID(cfg.StateDir); err != nil || id2 != id {
		t.Fatal("identidad rotada")
	}
	// Cambio de cliente: se rechaza con la causa y el camino para hacerlo, sin tocar la configuración.
	p.ClientID = "otro"
	write()
	original, _ = os.ReadFile(target)
	err = enroll(source, target)
	if err == nil || !strings.Contains(err.Error(), "otro cliente (cliente)") ||
		!strings.Contains(err.Error(), "del cliente otro") || !strings.Contains(err.Error(), target) {
		t.Fatalf("mensaje de cambio de cliente: %v", err)
	}
	if current, _ := os.ReadFile(target); string(current) != string(original) {
		t.Fatal("configuración cambiada al rechazar otro cliente")
	}
	// El camino que indica el mensaje funciona y conserva la identidad del equipo.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := enroll(source, target); err != nil {
		t.Fatal(err)
	}
	if cfg, err = readConfig(target); err != nil || cfg.ClientID != "otro" {
		t.Fatalf("cliente nuevo: %v", err)
	}
	if id3, err := getMachineID(cfg.StateDir); err != nil || id3 != id {
		t.Fatal("identidad rotada al cambiar de cliente")
	}
}
