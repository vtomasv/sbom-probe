package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// dpkgSource es la expresión con que Syft separa "Source: nombre (versión)"; Grype lee el calificador upstream.
var dpkgSource = regexp.MustCompile(`(?P<name>\S+)( \((?P<version>.*)\))?`)

type inventoryComponent struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	PURL      string `json:"purl,omitempty"`
	// Properties solo la usa Windows (programas instalados por usuario); sin ella, los bytes son los de antes.
	Properties []property `json:"properties,omitempty"`
}

// property es una propiedad de CycloneDX. Las de la sonda van con el prefijo sbom-probe:.
type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// osComponent es el sistema operativo, con la forma mínima. Linux no lleva propiedades; Windows lleva build,
// arquitectura, tipo de equipo, Office y el resumen de la lectura de usuarios.
type osComponent struct {
	Type        string     `json:"type"`
	BOMRef      string     `json:"bom-ref"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	Properties  []property `json:"properties,omitempty"`
}

// toolComponent es la sonda en metadata.tools, con el modo de inventario declarado.
type toolComponent struct {
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type documentMetadata struct {
	Tools struct {
		Components []toolComponent `json:"components"`
	} `json:"tools"`
}

// nativeTool declara la sonda y el modo native (O8 de sonda-windows-evaluacion en el embudo).
func nativeTool() *documentMetadata {
	metadata := &documentMetadata{}
	metadata.Tools.Components = []toolComponent{{Type: "application", Name: "sbom-probe", Version: version,
		Properties: []property{{Name: "sbom-probe:inventory_mode", Value: "native"}}}}
	return metadata
}

func nativeInventory(ctx context.Context, root string) (json.RawMessage, error) {
	var packages []inventoryComponent
	var system *osComponent
	var err error
	switch runtime.GOOS {
	case "windows":
		packages, system, err = windowsInventory(ctx)
		if err != nil {
			return nil, err
		}
		return buildDocument(nativeTool(), system, packages)
	case "darwin":
		packages, system, err = macInventory(ctx, root)
		if err != nil {
			return nil, err
		}
		return buildDocument(nativeTool(), system, packages)
	case "linux":
		packages, system, err = linuxInventory(ctx, root)
	default:
		return nil, errors.New("el inventario nativo requiere Windows, macOS o Linux con dpkg o rpm; use el modo syft en este sistema")
	}
	if err != nil {
		return nil, err
	}
	return inventoryDocument(system, packages)
}

// inventoryDocument arma el CycloneDX en cualquier sistema. Sin sistema operativo, los bytes son los de antes.
func inventoryDocument(system *osComponent, packages []inventoryComponent) (json.RawMessage, error) {
	return buildDocument(nil, system, packages)
}

// buildDocument es inventoryDocument con metadata opcional (Windows y macOS declaran la herramienta).
func buildDocument(metadata *documentMetadata, system *osComponent, packages []inventoryComponent) (json.RawMessage, error) {
	sort.Slice(packages, func(i, j int) bool {
		a, b := packages[i], packages[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.PURL != b.PURL {
			return a.PURL < b.PURL
		}
		return a.Publisher < b.Publisher
	})
	var components any = packages
	if system != nil {
		all := []any{system}
		for _, item := range packages {
			all = append(all, item)
		}
		components = all
	}
	document := struct {
		Format     string            `json:"bomFormat"`
		Spec       string            `json:"specVersion"`
		Version    int               `json:"version"`
		Metadata   *documentMetadata `json:"metadata,omitempty"`
		Components any               `json:"components"`
	}{"CycloneDX", "1.6", 1, metadata, components}
	content, err := json.Marshal(document)
	if len(content) > maxSBOMBytes {
		return nil, errors.New("el inventario supera el tamaño permitido")
	}
	return content, err
}

// linuxInventory lee dpkg si el equipo lo tiene (Debian, Ubuntu y derivadas) y, si no, la base RPM (Red Hat, Rocky,
// Alma, Oracle, Amazon Linux, SUSE). Un equipo sin ninguna de las dos no tiene inventario nativo.
func linuxInventory(ctx context.Context, root string) ([]inventoryComponent, *osComponent, error) {
	if _, err := os.Stat(filepath.Join(root, "var/lib/dpkg/status")); err == nil {
		return debianInventory(ctx, root)
	}
	if hasRPMDatabase(root) {
		return rpmInventory(ctx, root)
	}
	return nil, nil, errors.New("no se encontró el inventario de paquetes: ni dpkg (/var/lib/dpkg/status) ni rpm (/var/lib/rpm)")
}

func debianInventory(ctx context.Context, root string) ([]inventoryComponent, *osComponent, error) {
	status, err := os.Open(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil {
		return nil, nil, fmt.Errorf("abrir el inventario dpkg: %w", err)
	}
	defer status.Close()
	release, err := readOSRelease(root)
	if err != nil {
		return nil, nil, err
	}
	packages, err := readDpkg(ctx, status, release["ID"], release["VERSION_ID"])
	if err != nil {
		return nil, nil, err
	}
	return packages, linuxSystem(release), nil
}

// readOSRelease lee /etc/os-release, que trae todo Linux con systemd.
func readOSRelease(root string) (map[string]string, error) {
	file, err := os.Open(filepath.Join(root, "etc/os-release"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	release := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if ok {
			release[k] = strings.Trim(v, "\"'")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if release["ID"] == "" {
		return nil, errors.New("falta ID en os-release")
	}
	return release, nil
}

func linuxSystem(release map[string]string) *osComponent {
	system := &osComponent{Type: "operating-system", BOMRef: "os:" + release["ID"], Name: release["ID"],
		Version: release["VERSION_ID"], Description: release["PRETTY_NAME"]}
	if system.Version != "" {
		system.BOMRef += "@" + system.Version
	}
	return system
}

func readDpkg(ctx context.Context, source io.Reader, distro, release string) ([]inventoryComponent, error) {
	packages := make([]inventoryComponent, 0)
	fields := make(map[string]string)
	finish := func() {
		if fields["Status"] == "install ok installed" && fields["Package"] != "" && fields["Version"] != "" {
			q := url.Values{}
			if fields["Architecture"] != "" {
				q.Set("arch", fields["Architecture"])
			}
			if release != "" {
				q.Set("distro", distro+"-"+release)
			}
			if match := dpkgSource.FindStringSubmatch(fields["Source"]); match != nil {
				upstream := match[dpkgSource.SubexpIndex("name")]
				if version := match[dpkgSource.SubexpIndex("version")]; version != "" {
					upstream += "@" + version
				}
				q.Set("upstream", upstream)
			}
			purl := "pkg:deb/" + url.PathEscape(distro) + "/" + url.PathEscape(fields["Package"]) + "@" + url.PathEscape(fields["Version"])
			if query := q.Encode(); query != "" {
				purl += "?" + query
			}
			packages = append(packages, inventoryComponent{Type: "library", Name: fields["Package"], Version: fields["Version"], PURL: purl})
		}
		clear(fields)
	}
	scanner := bufio.NewScanner(source)
	scanner.Buffer(make([]byte, 4096), 2<<20)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := scanner.Text()
		if line == "" {
			finish()
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		if ok {
			switch k {
			case "Package", "Status", "Architecture", "Version", "Source":
				fields[k] = v
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	finish()
	return packages, nil
}
