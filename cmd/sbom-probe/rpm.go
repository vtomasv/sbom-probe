package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// rpmFormat pide a rpm un paquete por línea, con los campos separados por tabulador. Un campo vacío sale «(none)».
const rpmFormat = `%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// rpmDatabases son las ubicaciones de la base RPM: la clásica y la de los sistemas que la movieron a /usr.
var rpmDatabases = []string{"var/lib/rpm", "usr/lib/sysimage/rpm"}

func hasRPMDatabase(root string) bool {
	for _, dir := range rpmDatabases {
		if entries, err := os.ReadDir(filepath.Join(root, dir)); err == nil && len(entries) > 0 {
			return true
		}
	}
	return false
}

// rpmQuery corre rpm -qa sobre root. Se reemplaza en las pruebas, que no tienen rpm.
var rpmQuery = func(ctx context.Context, root string) ([]byte, error) {
	binary, err := exec.LookPath("rpm")
	if err != nil {
		for _, candidate := range []string{"/usr/bin/rpm", "/bin/rpm"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				binary, err = candidate, nil
				break
			}
		}
	}
	if err != nil {
		return nil, errors.New("el equipo tiene base RPM pero no el comando rpm")
	}
	args := []string{"-qa", "--qf", rpmFormat}
	if clean := filepath.Clean(root); clean != "/" {
		args = append([]string{"--root", clean}, args...)
	}
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	command.WaitDelay = 5 * time.Second
	output := &boundedBuffer{limit: maxSBOMBytes}
	stderr := &boundedBuffer{limit: 64 * 1024}
	command.Stdout, command.Stderr = output, stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("leer la base RPM: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return output.Bytes(), nil
}

func rpmInventory(ctx context.Context, root string) ([]inventoryComponent, *osComponent, error) {
	release, err := readOSRelease(root)
	if err != nil {
		return nil, nil, err
	}
	output, err := rpmQuery(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	packages, err := readRPM(ctx, bytes.NewReader(output), release["ID"], release["VERSION_ID"])
	if err != nil {
		return nil, nil, err
	}
	if len(packages) == 0 {
		return nil, nil, errors.New("la base RPM no devolvió paquetes")
	}
	return packages, linuxSystem(release), nil
}

// rpmNamespace es el espacio del purl, el mismo que usa Syft: el ID de os-release, con rhel como redhat y todos los
// openSUSE como opensuse. Así Grype compara igual que con un SBOM de Syft.
func rpmNamespace(id string) string {
	switch {
	case id == "rhel":
		return "redhat"
	case strings.HasPrefix(id, "opensuse"):
		return "opensuse"
	}
	return id
}

// readRPM convierte la salida de rpmFormat en componentes con el purl de Syft: versión-release en la versión del
// purl, la época como calificador (y adelante de la versión del componente), arquitectura, distro y el RPM fuente
// en upstream, que Grype usa para cruzar con los avisos del fabricante, escritos por paquete fuente.
func readRPM(ctx context.Context, source io.Reader, distro, release string) ([]inventoryComponent, error) {
	packages := make([]inventoryComponent, 0)
	value := func(field string) string {
		if field == "(none)" {
			return ""
		}
		return field
	}
	scanner := bufio.NewScanner(source)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 6 {
			continue
		}
		name, epoch, ver, rel, arch, srpm := value(fields[0]), value(fields[1]), value(fields[2]), value(fields[3]), value(fields[4]), value(fields[5])
		if name == "" || ver == "" {
			continue
		}
		full := ver
		if rel != "" {
			full += "-" + rel
		}
		q := url.Values{}
		if arch != "" {
			q.Set("arch", arch)
		}
		componentVersion := full
		if epoch != "" {
			if _, err := strconv.Atoi(epoch); err == nil {
				q.Set("epoch", epoch)
				componentVersion = epoch + ":" + full
			}
		}
		if srpm != "" {
			q.Set("upstream", srpm)
		}
		if distro != "" && release != "" {
			q.Set("distro", distro+"-"+release)
		}
		purl := "pkg:rpm/" + url.PathEscape(rpmNamespace(distro)) + "/" + url.PathEscape(name) + "@" + url.PathEscape(full)
		if query := q.Encode(); query != "" {
			purl += "?" + query
		}
		packages = append(packages, inventoryComponent{Type: "library", Name: name, Version: componentVersion, PURL: purl})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return packages, nil
}
