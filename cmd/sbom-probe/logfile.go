package main

import (
	"os"
	"sync"
)

// logLimit es el tamaño desde el que el registro se renombra a .1 (se conserva uno anterior).
const logLimit = 1 << 20

// rotatingLog es el archivo de registro de la sonda. En Windows la tarea programada no guarda la salida en ningún
// lado: sin este archivo no habría cómo saber por qué un equipo no reporta. Linux usa el journal y macOS la carpeta
// logs, así que ahí no se pasa -log.
type rotatingLog struct {
	mu    sync.Mutex
	path  string
	limit int64
	file  *os.File
	size  int64
}

func openLog(path string, limit int64) (*rotatingLog, error) {
	l := &rotatingLog{path: path, limit: limit}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *rotatingLog) open() error {
	if info, err := os.Stat(l.path); err == nil && info.Size() >= l.limit {
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}
	l.file, l.size = file, info.Size()
	return nil
}

func (l *rotatingLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size >= l.limit {
		l.file.Close()
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	return n, err
}
