package main

import (
	"bytes"
	"os"
	"sync"
)

const maxLog = 512 << 10 // it lies in memory

// logFile keeps the last lines at hand for the page.
type logFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
	last bytes.Buffer
}

func openLog(path string) (*logFile, error) {
	l := &logFile{path: path}
	return l, l.open()
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.f, l.size = f, 0
	if fi, err := f.Stat(); err == nil {
		l.size = fi.Size()
	}
	return nil
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.Len() > 64<<10 {
		b := append([]byte(nil), l.last.Bytes()[l.last.Len()-32<<10:]...)
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
		l.last.Reset()
		l.last.Write(b)
	}
	l.last.Write(p)
	if l.size > maxLog {
		l.f.Close()
		os.Rename(l.path, l.path+".old")
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *logFile) tail() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.last.String()
}
