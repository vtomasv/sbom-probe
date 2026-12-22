package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// perfilDePrueba arma un equipo.sbom válido contra el servidor de prueba.
func perfilDePrueba(t *testing.T, server *httptest.Server, cliente string) profile {
	t.Helper()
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
	return profile{Version: 1, ServerURL: server.URL, ClientID: cliente, CA: crt, Certificate: crt, Key: private, Token: strings.Repeat("a", 32)}
}

func escribirPerfil(t *testing.T, path string, p profile) {
	t.Helper()
	b, _ := json.Marshal(p)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// Reinstalar o actualizar vuelve a inscribir: debe quedar una sola copia de la llave y el token, la que usa la
// configuración vigente, y la identidad del equipo no cambia.
func TestReinscribirDejaUnaSolaCopiaDeCredenciales(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	dir := t.TempDir()
	source, target := filepath.Join(dir, "equipo.sbom"), filepath.Join(dir, "config.json")
	escribirPerfil(t, source, perfilDePrueba(t, server, "cliente"))
	var id string
	for i := 0; i < 3; i++ {
		if err := enroll(source, target); err != nil {
			t.Fatal(err)
		}
		cfg, err := readConfig(target)
		if err != nil {
			t.Fatal(err)
		}
		perfiles, _ := filepath.Glob(filepath.Join(dir, "perfil-*"))
		if len(perfiles) != 1 || filepath.Dir(cfg.TokenFile) != perfiles[0] {
			t.Fatalf("inscripción %d: carpetas %v, token en %s", i+1, perfiles, cfg.TokenFile)
		}
		if _, _, err := newClient(cfg); err != nil {
			t.Fatalf("la configuración vigente no carga sus credenciales: %v", err)
		}
		got, err := getMachineID(cfg.StateDir)
		if err != nil || (id != "" && got != id) {
			t.Fatalf("identidad cambió: %v", err)
		}
		id = got
	}
	// Una inscripción que falla no toca la vigente.
	p := perfilDePrueba(t, server, "cliente")
	p.Key = "dañada"
	escribirPerfil(t, source, p)
	if err := enroll(source, target); err == nil {
		t.Fatal("clave inválida aceptada")
	}
	cfg, _ := readConfig(target)
	if _, err := os.Stat(cfg.TokenFile); err != nil {
		t.Fatalf("la inscripción fallida borró las credenciales vigentes: %v", err)
	}
}

func pendienteDePrueba(t *testing.T, dir string) (string, string, string) {
	t.Helper()
	machineID, err := getMachineID(dir)
	if err != nil {
		t.Fatal(err)
	}
	reportID, _ := newID()
	data, _ := json.Marshal(report{ClientID: "client-a", MachineID: machineID, ReportID: reportID})
	path := filepath.Join(dir, "pending-report.json")
	if err := writeAtomic(path, data); err != nil {
		t.Fatal(err)
	}
	return machineID, reportID, path
}

// Un rechazo que no cambia al reintentar (400, 409, 413, 415) aparta el pendiente para que la sonda siga; un 401, un 403
// o un 5xx lo dejan pendiente para el próximo ciclo.
func TestRechazoPermanenteApartaElPendiente(t *testing.T) {
	var status atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	client, token := testClient(t, server)
	permanente := map[int]bool{400: true, 409: true, 413: true, 415: true}
	for _, code := range []int{400, 409, 413, 415, 401, 403, 503} {
		dir := t.TempDir()
		machineID, _, path := pendienteDePrueba(t, dir)
		status.Store(int32(code))
		cfg := settings{configFile: configFile{ClientID: "client-a", StateDir: dir, SyftPath: "does-not-exist"}, Endpoint: server.URL}
		_, err := sendCycle(context.Background(), cfg, machineID, client, token)
		var rejected rejectedError
		apartados, _ := filepath.Glob(filepath.Join(dir, "pending-report.rechazado-*.json"))
		_, sigue := os.Stat(path)
		if permanente[code] {
			if !errors.As(err, &rejected) || rejected.status != code || len(apartados) != 1 || sigue == nil {
				t.Fatalf("HTTP %d: err=%v apartados=%v pendiente=%v", code, err, apartados, sigue)
			}
		} else if err == nil || errors.As(err, &rejected) || len(apartados) != 0 || sigue != nil {
			t.Fatalf("HTTP %d: err=%v apartados=%v pendiente=%v", code, err, apartados, sigue)
		}
	}
}

func TestSeConservanCincoApartados(t *testing.T) {
	dir := t.TempDir()
	outbox := filepath.Join(dir, "pending-report.json")
	for i := 0; i < 8; i++ {
		if err := os.WriteFile(outbox, []byte(fmt.Sprint(i)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := setAside(outbox); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	apartados, _ := filepath.Glob(filepath.Join(dir, "pending-report.rechazado-*.json"))
	if len(apartados) != maxSetAside {
		t.Fatalf("%d apartados", len(apartados))
	}
	if ultimo, _ := os.ReadFile(apartados[len(apartados)-1]); string(ultimo) != "7" {
		t.Fatalf("no quedó el más reciente: %q", ultimo)
	}
}

// Tras un rechazo permanente se espera el intervalo completo; tras una falla común, de 1 a 15 minutos.
func TestEsperaTrasUnRechazo(t *testing.T) {
	interval := 24 * time.Hour
	if d, r := nextDelay(rejectedError{status: 413}, interval, 8*time.Minute); d != interval || r != time.Minute {
		t.Fatalf("rechazo: %s %s", d, r)
	}
	if d, r := nextDelay(errors.New("sin red"), interval, 8*time.Minute); d != 8*time.Minute || r != 15*time.Minute {
		t.Fatalf("falla común: %s %s", d, r)
	}
	if d, r := nextDelay(nil, interval, 8*time.Minute); d != interval || r != time.Minute {
		t.Fatalf("éxito: %s %s", d, r)
	}
}

func TestRegistroRotaAlPasarElTope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sonda.log")
	l, err := openLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if _, err := l.Write([]byte("una línea del registro\n")); err != nil {
			t.Fatal(err)
		}
	}
	l.file.Close()
	actual, _ := os.Stat(path)
	anterior, err := os.Stat(path + ".1")
	if err != nil || actual.Size() > 130 || anterior.Size() < 100 {
		t.Fatalf("rotación: actual=%v anterior=%v err=%v", actual.Size(), anterior, err)
	}
	// Al abrir de nuevo un registro que ya pasó el tope, parte uno nuevo.
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 200)), 0600); err != nil {
		t.Fatal(err)
	}
	l, err = openLog(path, 100)
	if err != nil || l.size != 0 {
		t.Fatalf("reapertura: %v %d", err, l.size)
	}
	l.file.Close()
}

// La sonda sale por un proxy con solo la variable HTTPS_PROXY, sin cambiar su código ni la configuración, y el mTLS
// sigue de punta a punta a través del túnel. Corre en un proceso aparte porque Go lee las variables de proxy una vez.
func TestProxySoloConLaVariable(t *testing.T) {
	if os.Getenv("SONDA_PRUEBA_PROXY") == "" {
		var recibidos atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "example.com:"+strings.Split(r.Host, ":")[1] || r.Header.Get("Authorization") == "" {
				t.Errorf("pedido inesperado: %s", r.Host)
			}
			recibidos.Add(1)
			w.WriteHeader(http.StatusCreated)
		}))
		defer server.Close()
		var tuneles atomic.Int32
		// Proxy HTTP CONNECT mínimo: lleva example.com al servidor de prueba (el certificado de httptest vale para
		// example.com) y no ve el contenido, que va cifrado.
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || !strings.HasPrefix(r.Host, "example.com:") {
				http.Error(w, "solo CONNECT", http.StatusMethodNotAllowed)
				return
			}
			destino, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			tuneles.Add(1)
			w.WriteHeader(http.StatusOK)
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			go func() { io.Copy(destino, rw); destino.Close() }()
			io.Copy(conn, destino)
			conn.Close()
		}))
		defer proxy.Close()
		dir := t.TempDir()
		pem.Encode(mustCreate(t, filepath.Join(dir, "ca.crt")), &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
		os.WriteFile(filepath.Join(dir, "token"), []byte(strings.Repeat("a", 32)), 0600)
		port := strings.Split(server.Listener.Addr().String(), ":")[1]
		cmd := exec.Command(os.Args[0], "-test.run=^TestProxySoloConLaVariable$", "-test.count=1")
		cmd.Env = append(os.Environ(), "SONDA_PRUEBA_PROXY="+dir, "SONDA_PRUEBA_URL=https://example.com:"+port,
			"HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("proceso con proxy: %v\n%s", err, out)
		}
		if tuneles.Load() != 1 || recibidos.Load() != 1 {
			t.Fatalf("túneles=%d reportes=%d", tuneles.Load(), recibidos.Load())
		}
		return
	}
	dir := os.Getenv("SONDA_PRUEBA_PROXY")
	cfg := settings{configFile: configFile{CAFile: filepath.Join(dir, "ca.crt"), TokenFile: filepath.Join(dir, "token")}, RequestLimit: 10 * time.Second}
	client, token, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := upload(context.Background(), client, os.Getenv("SONDA_PRUEBA_URL")+"/v1/reports", token, []byte("{}")); err != nil {
		t.Fatal(err)
	}
}

func mustCreate(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
