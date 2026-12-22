package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
)

type report struct {
	SchemaVersion int             `json:"schema_version"`
	ReportID      string          `json:"report_id"`
	MachineID     string          `json:"machine_id"`
	ClientID      string          `json:"client_id"`
	CollectedAt   time.Time       `json:"collected_at"`
	Hostname      string          `json:"hostname"`
	OS            string          `json:"os"`
	Arch          string          `json:"arch"`
	Source        string          `json:"source"`
	Metadata      metadata        `json:"metadata"`
	SBOM          json.RawMessage `json:"sbom"`
}

// rejectedError es un rechazo del servidor que no cambia al reintentar el mismo reporte: sobre inválido (400), mismo
// report_id con otro contenido (409), demasiado grande (413) o tipo de contenido (415). Ese reporte se aparta para no
// bloquear los siguientes y el próximo inventario espera el intervalo completo. Un 401 o un 403 no entran: pueden ser
// pasajeros (por ejemplo, el caché del autorizador con una llave nueva) y el reporte sigue pendiente.
type rejectedError struct{ status int }

func (e rejectedError) Error() string {
	return fmt.Sprintf("el servidor rechazó el reporte (HTTP %d); se apartó y no se reintentará", e.status)
}

func permanentRejection(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		return true
	}
	return false
}

// maxSetAside es cuántos reportes apartados se conservan para revisarlos; los más antiguos se borran.
const maxSetAside = 5

// setAside aparta el reporte pendiente con otro nombre y deja solo los maxSetAside más recientes.
func setAside(outbox string) (string, error) {
	aside := filepath.Join(filepath.Dir(outbox), "pending-report.rechazado-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".json")
	if err := os.Rename(outbox, aside); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(outbox), "pending-report.rechazado-*.json"))
	sort.Strings(old)
	for len(old) > maxSetAside {
		_ = os.Remove(old[0])
		old = old[1:]
	}
	return aside, nil
}

// deliver entrega el reporte guardado en outbox y lo borra. Si el servidor lo rechaza para siempre, lo aparta.
func deliver(ctx context.Context, client *http.Client, cfg settings, token, outbox string, data []byte) error {
	err := upload(ctx, client, cfg.Endpoint, token, data)
	var rejected rejectedError
	if errors.As(err, &rejected) {
		aside, moveErr := setAside(outbox)
		if moveErr != nil {
			return moveErr
		}
		log.Printf("reporte rechazado por el servidor (HTTP %d), apartado en %s", rejected.status, aside)
		return err
	}
	if err != nil {
		return err
	}
	return os.Remove(outbox)
}

func newClient(cfg settings) (*http.Client, string, error) {
	tokenBytes, err := readFileLimited(cfg.TokenFile, 16*1024)
	if err != nil {
		return nil, "", fmt.Errorf("leer token: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if len(token) < 24 || len(token) > 512 || strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return nil, "", errors.New("token_file debe contener un token de 24 a 512 bytes sin espacios ni caracteres de control")
	}
	certBytes, err := readFileLimited(cfg.CAFile, 1024*1024)
	if err != nil {
		return nil, "", fmt.Errorf("leer CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certBytes) {
		return nil, "", errors.New("ca_file debe contener certificados PEM válidos")
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if cfg.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("cargar certificado mTLS: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsConfig,
		ResponseHeaderTimeout: cfg.RequestLimit, IdleConnTimeout: 30 * time.Second,
	}
	client := &http.Client{
		Transport: transport, Timeout: cfg.RequestLimit,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("el servidor no debe redirigir reportes")
		},
	}
	return client, token, nil
}

func collectAndSend(ctx context.Context, cfg settings, machineID string, client *http.Client, token string) error {
	_, err := sendCycle(ctx, cfg, machineID, client, token)
	return err
}

// sendCycle entrega el reporte pendiente, si lo hay, o hace un inventario nuevo y lo entrega. Devuelve true cuando lo
// que entregó fue un pendiente: ese reporte es de antes (por ejemplo, de la versión que se acaba de reemplazar), así
// que quien llama debe hacer un inventario nuevo de inmediato en vez de esperar el intervalo completo.
func sendCycle(ctx context.Context, cfg settings, machineID string, client *http.Client, token string) (bool, error) {
	lock, err := acquireRunLock(filepath.Join(cfg.StateDir, "run.lock"))
	if err != nil {
		return false, fmt.Errorf("otra ejecución está activa: %w", err)
	}
	defer lock.Close()
	outbox := filepath.Join(cfg.StateDir, "pending-report.json")
	data, err := readFileLimited(outbox, 64*1024*1024)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	var pending report
	if err == nil && (json.Unmarshal(data, &pending) != nil || pending.ClientID != cfg.ClientID ||
		pending.MachineID != machineID || !uuidV4.MatchString(pending.ReportID)) {
		// Un pendiente que no es de este cliente o de esta identidad (por ejemplo, tras cambiar el equipo de cliente)
		// no se puede entregar nunca: se aparta con otro nombre para no bloquear los reportes siguientes.
		aside, moveErr := setAside(outbox)
		if moveErr != nil {
			return false, moveErr
		}
		log.Printf("reporte pendiente de otro cliente o identidad apartado en %s; se hace un inventario nuevo", aside)
		err = os.ErrNotExist
	}
	if err == nil {
		if err := deliver(ctx, client, cfg, token, outbox, data); err != nil {
			return false, err
		}
		log.Printf("reporte pendiente entregado, máquina=%s", machineID)
		return true, nil
	}
	scanCtx, cancel := context.WithTimeout(ctx, cfg.ScanLimit)
	sbom, err := scan(scanCtx, cfg)
	cancel()
	if err != nil {
		return false, err
	}
	reportID, err := newID()
	if err != nil {
		return false, err
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return false, errors.New("no se pudo determinar hostname")
	}
	payload := report{
		SchemaVersion: 1, ReportID: reportID, MachineID: machineID, ClientID: cfg.ClientID,
		CollectedAt: time.Now().UTC(), Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Source: cfg.ScanPath, Metadata: cfg.Metadata, SBOM: sbom,
	}
	data, err = json.Marshal(payload)
	if err != nil {
		return false, err
	}
	if len(data) > 64*1024*1024 {
		return false, errors.New("el reporte supera 64 MiB")
	}
	if err := writeAtomic(outbox, data); err != nil {
		return false, err
	}
	if err := deliver(ctx, client, cfg, token, outbox, data); err != nil {
		return false, err
	}
	log.Printf("reporte entregado, cliente=%s máquina=%s reporte=%s", cfg.ClientID, machineID, reportID)
	return false, nil
}

func writeAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func upload(ctx context.Context, client *http.Client, endpoint, token string, data []byte) error {
	var lastError error
	for attempt := 0; attempt < 3; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusCreated {
				return nil
			}
			if permanentRejection(response.StatusCode) {
				return rejectedError{status: response.StatusCode}
			}
			lastError = fmt.Errorf("el servidor respondió HTTP %d", response.StatusCode)
			if response.StatusCode != http.StatusTooManyRequests && response.StatusCode < 500 {
				return lastError
			}
		} else {
			lastError = fmt.Errorf("enviar reporte: %w", err)
		}
		if attempt == 2 {
			break
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("%w, reporte conservado para el próximo ciclo", lastError)
}
