package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Salida de rpm -qa con rpmFormat en un RHEL 9.9 (UBI) y los purl que Syft 1.57.2 armó para esos mismos paquetes.
const rpmRHEL = "dbus\t1\t1.12.20\t10.el9_9.1\tx86_64\tdbus-1.12.20-10.el9_9.1.src.rpm\n" +
	"gpg-pubkey\t(none)\t5a6340b3\t6229229e\t(none)\t(none)\n" +
	"tzdata\t(none)\t2026f\t1.el9_9\tnoarch\ttzdata-2026f-1.el9_9.src.rpm\n" +
	"alternatives\t(none)\t1.24\t2.el9\tx86_64\tchkconfig-1.24-2.el9.src.rpm\n" +
	"libstdc++\t(none)\t11.5.0\t11.el9\tx86_64\tgcc-11.5.0-11.el9.src.rpm\n" +
	"línea sin tabuladores\n"

var syftRHEL = map[string][2]string{
	"dbus":         {"1:1.12.20-10.el9_9.1", "pkg:rpm/redhat/dbus@1.12.20-10.el9_9.1?arch=x86_64&distro=rhel-9.9&epoch=1&upstream=dbus-1.12.20-10.el9_9.1.src.rpm"},
	"gpg-pubkey":   {"5a6340b3-6229229e", "pkg:rpm/redhat/gpg-pubkey@5a6340b3-6229229e?distro=rhel-9.9"},
	"tzdata":       {"2026f-1.el9_9", "pkg:rpm/redhat/tzdata@2026f-1.el9_9?arch=noarch&distro=rhel-9.9&upstream=tzdata-2026f-1.el9_9.src.rpm"},
	"alternatives": {"1.24-2.el9", "pkg:rpm/redhat/alternatives@1.24-2.el9?arch=x86_64&distro=rhel-9.9&upstream=chkconfig-1.24-2.el9.src.rpm"},
	"libstdc++":    {"11.5.0-11.el9", "pkg:rpm/redhat/libstdc%2B%2B@11.5.0-11.el9?arch=x86_64&distro=rhel-9.9&upstream=gcc-11.5.0-11.el9.src.rpm"},
}

// mismoPurl compara dos purl ya decodificados: Grype los lee así, y Syft escapa el + del nombre y la sonda no.
func mismoPurl(t *testing.T, a, b string) bool {
	t.Helper()
	parse := func(s string) (string, url.Values) {
		base, query, _ := strings.Cut(s, "?")
		decoded, err := url.PathUnescape(base)
		if err != nil {
			t.Fatal(err)
		}
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		return decoded, values
	}
	ba, qa := parse(a)
	bb, qb := parse(b)
	return ba == bb && qa.Encode() == qb.Encode()
}

func TestRPMComoSyft(t *testing.T) {
	packages, err := readRPM(context.Background(), strings.NewReader(rpmRHEL), "rhel", "9.9")
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != len(syftRHEL) {
		t.Fatalf("%d paquetes; se esperaban %d (la línea rota se ignora)", len(packages), len(syftRHEL))
	}
	for _, p := range packages {
		want, ok := syftRHEL[p.Name]
		if !ok {
			t.Fatalf("paquete inesperado %q", p.Name)
		}
		if p.Type != "library" || p.Version != want[0] {
			t.Errorf("%s: tipo %q versión %q; Syft dice library %q", p.Name, p.Type, p.Version, want[0])
		}
		if !mismoPurl(t, p.PURL, want[1]) {
			t.Errorf("%s:\n sonda %s\n Syft  %s", p.Name, p.PURL, want[1])
		}
	}
}

func TestRPMNamespaceComoSyft(t *testing.T) {
	for id, want := range map[string]string{"rhel": "redhat", "rocky": "rocky", "almalinux": "almalinux", "ol": "ol",
		"amzn": "amzn", "sles": "sles", "opensuse-leap": "opensuse", "opensuse-tumbleweed": "opensuse", "centos": "centos"} {
		if got := rpmNamespace(id); got != want {
			t.Errorf("%s: %s; Syft usa %s", id, got, want)
		}
	}
}

func raizLinux(t *testing.T, osRelease string, dpkg, rpmdb bool) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", osRelease)
	if dpkg {
		write("var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2-1\n\n")
	}
	if rpmdb {
		write("var/lib/rpm/rpmdb.sqlite", "x")
	}
	return root
}

func falsoRPM(t *testing.T, salida string, err error) *int {
	t.Helper()
	llamadas := 0
	antes := rpmQuery
	rpmQuery = func(context.Context, string) ([]byte, error) { llamadas++; return []byte(salida), err }
	t.Cleanup(func() { rpmQuery = antes })
	return &llamadas
}

func TestLinuxSinDpkgLeeRPM(t *testing.T) {
	llamadas := falsoRPM(t, rpmRHEL, nil)
	root := raizLinux(t, "ID=\"rhel\"\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"Red Hat Enterprise Linux 9.9 (Plow)\"\n", false, true)
	packages, system, err := linuxInventory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if *llamadas != 1 || len(packages) != len(syftRHEL) {
		t.Fatalf("llamadas a rpm %d, paquetes %d", *llamadas, len(packages))
	}
	if system.Name != "rhel" || system.Version != "9.9" || system.BOMRef != "os:rhel@9.9" {
		t.Fatalf("sistema %+v", system)
	}
	document, err := inventoryDocument(system, packages)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM(document); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxConDpkgNoLlamaRPM(t *testing.T) {
	llamadas := falsoRPM(t, rpmRHEL, nil)
	root := raizLinux(t, "ID=ubuntu\nVERSION_ID=\"24.04\"\n", true, true)
	packages, _, err := linuxInventory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if *llamadas != 0 || len(packages) != 1 || !strings.HasPrefix(packages[0].PURL, "pkg:deb/ubuntu/bash@") {
		t.Fatalf("llamadas a rpm %d, paquetes %+v", *llamadas, packages)
	}
}

func TestLinuxSinInventarioLoDice(t *testing.T) {
	falsoRPM(t, "", nil)
	root := raizLinux(t, "ID=alpine\nVERSION_ID=3.20\n", false, false)
	if _, _, err := linuxInventory(context.Background(), root); err == nil || !strings.Contains(err.Error(), "ni rpm") {
		t.Fatalf("error %v", err)
	}
}

func TestRPMFallaOVacioEsError(t *testing.T) {
	root := raizLinux(t, "ID=rocky\nVERSION_ID=9.9\n", false, true)
	falsoRPM(t, "", errors.New("rpm roto"))
	if _, _, err := linuxInventory(context.Background(), root); err == nil {
		t.Fatal("una falla de rpm debe ser error, no un inventario vacío")
	}
	falsoRPM(t, "", nil)
	if _, _, err := linuxInventory(context.Background(), root); err == nil {
		t.Fatal("una base sin paquetes debe ser error: no se manda un equipo vacío")
	}
}
