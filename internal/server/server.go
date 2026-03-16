// Package server contains all transport server implementations.
// This package only needs to compile for the Kali (linux) server binary.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Stage manages the file staging directory shared by all transports.
type Stage struct {
	dir string
	mu  sync.Mutex
}

func NewStage(dir string) (*Stage, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &Stage{dir: dir}, nil
}

func (s *Stage) Store(name string, r io.Reader) (int64, error) {
	if err := validateName(name); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Create(filepath.Join(s.dir, filepath.Base(name)))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.Copy(f, r)
}

func (s *Stage) StoreBytes(name string, data []byte) error {
	_, err := s.Store(name, strings.NewReader(string(data)))
	return err
}

func (s *Stage) StoreDirect(name string) (*os.File, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	return os.Create(filepath.Join(s.dir, filepath.Base(name)))
}

func (s *Stage) Open(name string) (*os.File, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	return os.Open(filepath.Join(s.dir, filepath.Base(name)))
}

func (s *Stage) ReadAll(name string) ([]byte, error) {
	f, err := s.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func (s *Stage) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

func (s *Stage) Dir() string { return s.dir }

func validateName(name string) error {
	base := filepath.Base(name)
	if base == "." || base == ".." || strings.Contains(base, "/") || strings.Contains(base, "\\") {
		return fmt.Errorf("invalid filename %q", name)
	}
	return nil
}

// ─── HTTP/HTTPS Server ────────────────────────────────────────────────────────

type HTTPServer struct {
	Addr  string
	TLS   bool
	Cert  string
	Key   string
	stage *Stage
	mux   *http.ServeMux
}

func NewHTTPServer(addr string, tls bool, cert, key string, stage *Stage) *HTTPServer {
	s := &HTTPServer{Addr: addr, TLS: tls, Cert: cert, Key: key, stage: stage}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/files/", s.filesHandler)
	return s
}

func (s *HTTPServer) ListenAndServe() error {
	proto := "HTTP"
	if s.TLS {
		proto = "HTTPS"
	}
	fmt.Printf("  [%s] listening on %s\n", proto, s.Addr)
	if s.TLS {
		return http.ListenAndServeTLS(s.Addr, s.Cert, s.Key, s.mux)
	}
	return http.ListenAndServe(s.Addr, s.mux)
}

func (s *HTTPServer) filesHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/files/")
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if name == "" {
			http.Error(w, "filename required", 400)
			return
		}
		n, err := s.stage.Store(name, r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Printf("  [HTTP] stored %s (%d bytes)\n", name, n)
		w.WriteHeader(201)

	case http.MethodGet:
		if name == "" {
			names, _ := s.stage.List()
			json.NewEncoder(w).Encode(names)
			return
		}
		f, err := s.stage.Open(name)
		if err != nil {
			http.Error(w, "not found", 404)
			return
		}
		defer f.Close()
		stat, _ := f.Stat()
		http.ServeContent(w, r, name, stat.ModTime(), f)

	default:
		http.Error(w, "method not allowed", 405)
	}
}
