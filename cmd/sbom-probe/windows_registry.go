//go:build windows

package main

import (
	"encoding/binary"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"
)

// Lectura del registro en Go, sin PowerShell: en algunos equipos powershell.exe tarda minutos solo en partir, y el
// registro es casi todo el inventario. Solo lectura (KEY_READ), con la vista pedida explícitamente: también en ARM64
// y desde un binario de 32 bits. Ningún SID sale de aquí: los perfiles leídos se cuentan y se numeran.

const (
	keyWow64_64Key      = 0x0100
	keyWow64_32Key      = 0x0200
	errorNoMoreItems    = syscall.Errno(259)
	maxRegistryValue    = 64 * 1024
	uninstallPath       = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	currentVersionPath  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	profileListPath     = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	productOptionsPath  = `SYSTEM\CurrentControlSet\Control\ProductOptions`
	clickToRunPath      = `SOFTWARE\Microsoft\Office\ClickToRun\Configuration`
	packageRepository   = `SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages`
	localSystemSID      = "S-1-5-18"
	readingSessions     = "sesiones"
	readingOwnProfile   = "propio"
	sourceScopeMachine  = "machine"
	sourceScopeUserName = "user"
)

// personSID son las cuentas locales y de dominio (S-1-5-21-) o de Entra ID (S-1-12-1-): fuera _Classes, .DEFAULT y
// las de servicio. La misma regla del colector EGS.
var personSID = regexp.MustCompile(`^S-1-(5-21|12-1)-\d+-\d+-\d+-\d+$`)

type regKey struct{ h syscall.Handle }

func openKey(root syscall.Handle, path string, view uint32) (regKey, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return regKey{}, false
	}
	var h syscall.Handle
	if syscall.RegOpenKeyEx(root, p, 0, syscall.KEY_READ|view, &h) != nil {
		return regKey{}, false
	}
	return regKey{h}, true
}

func (k regKey) close() { _ = syscall.RegCloseKey(k.h) }

// subKeys enumera en un solo hilo del sistema: RegEnumKeyEx exige que las llamadas sucesivas vayan en el mismo
// hilo (documentación de syscall), y una goroutine puede cambiar de hilo en medio del ciclo.
func (k regKey) subKeys() []string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var names []string
	buf := make([]uint16, 256)
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(k.h, i, &buf[0], &n, nil, nil, nil, nil)
		if err == errorNoMoreItems {
			return names
		}
		if err == syscall.ERROR_MORE_DATA && len(buf) < 32768 {
			buf = make([]uint16, 32768)
			i--
			continue
		}
		if err != nil {
			return names
		}
		names = append(names, syscall.UTF16ToString(buf[:n]))
	}
}

// value lee un valor como texto: REG_SZ y REG_EXPAND_SZ tal cual (sin expandir), REG_DWORD y REG_QWORD en decimal,
// como los entrega el GetValue del colector. Si no está o es de otro tipo, vacío.
func (k regKey) value(name string) string {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var kind, size uint32
	if syscall.RegQueryValueEx(k.h, p, nil, &kind, nil, &size) != nil || size == 0 || size > maxRegistryValue {
		return ""
	}
	buf := make([]byte, size)
	if syscall.RegQueryValueEx(k.h, p, nil, &kind, &buf[0], &size) != nil {
		return ""
	}
	buf = buf[:size]
	switch kind {
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		words := make([]uint16, len(buf)/2)
		for i := range words {
			words[i] = binary.LittleEndian.Uint16(buf[2*i:])
		}
		for len(words) > 0 && words[len(words)-1] == 0 {
			words = words[:len(words)-1]
		}
		return strings.TrimSpace(string(utf16.Decode(words)))
	case syscall.REG_DWORD:
		if len(buf) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(buf)), 10)
		}
	case syscall.REG_QWORD:
		if len(buf) >= 8 {
			return strconv.FormatUint(binary.LittleEndian.Uint64(buf), 10)
		}
	}
	return ""
}

// uninstallEntries lee Uninstall bajo root: un programa por subclave con DisplayName.
func uninstallEntries(root syscall.Handle, prefix string, view uint32) []windowsEntry {
	list, ok := openKey(root, prefix+uninstallPath, view)
	if !ok {
		return []windowsEntry{}
	}
	defer list.close()
	entries := []windowsEntry{}
	for _, id := range list.subKeys() {
		item, ok := openKey(list.h, id, view)
		if !ok {
			continue
		}
		if name := item.value("DisplayName"); name != "" {
			entries = append(entries, windowsEntry{Name: name, Version: item.value("DisplayVersion"),
				Publisher: item.value("Publisher")})
		}
		item.close()
	}
	return entries
}

// processSID es el SID del proceso: SYSTEM (la tarea de la sonda) lee las sesiones abiertas.
func processSID() string {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return ""
	}
	return sid
}

func architecture() string {
	if a := strings.TrimSpace(os.Getenv("PROCESSOR_ARCHITEW6432")); a != "" {
		return a
	}
	return strings.TrimSpace(os.Getenv("PROCESSOR_ARCHITECTURE"))
}

// registryFacts arma los hechos del inventario que salen del registro: todo menos los KB y el chasis (CIM).
func registryFacts() windowsFacts {
	facts := windowsFacts{Architecture: architecture(), KB: []string{}, Chassis: []int{}}
	for _, view := range []uint32{keyWow64_64Key, keyWow64_32Key} {
		facts.Sources = append(facts.Sources, windowsSource{Scope: sourceScopeMachine,
			Entries: uninstallEntries(syscall.HKEY_LOCAL_MACHINE, "", view)})
	}

	var profiles []string
	if key, ok := openKey(syscall.HKEY_LOCAL_MACHINE, profileListPath, keyWow64_64Key); ok {
		profiles = []string{}
		for _, sid := range key.subKeys() {
			if personSID.MatchString(sid) {
				profiles = append(profiles, sid)
			}
		}
		key.close()
	}

	read := map[string]bool{}
	self := processSID()
	if self == localSystemSID {
		facts.Reading = readingSessions
		facts.Sources = append(facts.Sources, windowsSource{Scope: sourceScopeMachine,
			Entries: uninstallEntries(syscall.HKEY_CURRENT_USER, "", keyWow64_64Key)})
		if users, ok := openKey(syscall.HKEY_USERS, "", keyWow64_64Key); ok {
			for _, sid := range users.subKeys() {
				if !personSID.MatchString(sid) {
					continue
				}
				hive, ok := openKey(syscall.HKEY_USERS, sid, keyWow64_64Key)
				if !ok {
					continue
				}
				hive.close()
				read[sid] = true
				facts.Sources = append(facts.Sources, windowsSource{Scope: sourceScopeUserName, Profile: len(read),
					Entries: uninstallEntries(syscall.HKEY_USERS, sid+`\`, keyWow64_64Key)})
			}
			users.close()
		}
	} else {
		facts.Reading = readingOwnProfile
		read[self] = true
		facts.Sources = append(facts.Sources, windowsSource{Scope: sourceScopeUserName, Profile: 1,
			Entries: uninstallEntries(syscall.HKEY_CURRENT_USER, "", keyWow64_64Key)})
	}
	facts.ProfilesRead = len(read)
	if profiles != nil {
		notRead := 0
		for _, sid := range profiles {
			if !read[sid] {
				notRead++
			}
		}
		facts.ProfilesNotRead = &notRead
	}

	if key, ok := openKey(syscall.HKEY_LOCAL_MACHINE, currentVersionPath, keyWow64_64Key); ok {
		facts.OS = windowsVersion{ProductName: key.value("ProductName"), DisplayVersion: key.value("DisplayVersion"),
			ReleaseID: key.value("ReleaseId"), Major: key.value("CurrentMajorVersionNumber"),
			Minor: key.value("CurrentMinorVersionNumber"), CurrentVersion: key.value("CurrentVersion"),
			CurrentBuild: key.value("CurrentBuild"), UBR: key.value("UBR")}
		key.close()
	}
	if key, ok := openKey(syscall.HKEY_LOCAL_MACHINE, productOptionsPath, keyWow64_64Key); ok {
		facts.ProductType = productType(key.value("ProductType"))
		key.close()
	}
	// Paquetes de la Tienda de todo el equipo: la clave se lee sin ser administrador (verificado el 17-12 en
	// Windows 11; Get-AppxPackage -AllUsers, en cambio, exige administrador).
	facts.Packages = []string{}
	if key, ok := openKey(syscall.HKEY_LOCAL_MACHINE, packageRepository, keyWow64_64Key); ok {
		facts.Packages = key.subKeys()
		key.close()
	}
	if key, ok := openKey(syscall.HKEY_LOCAL_MACHINE, clickToRunPath, keyWow64_64Key); ok {
		facts.Office = &windowsOffice{Version: key.value("VersionToReport"), CDNBaseURL: key.value("CDNBaseUrl"),
			UpdateChannel: key.value("UpdateChannel"), Platform: key.value("Platform")}
		key.close()
	}
	return facts
}
