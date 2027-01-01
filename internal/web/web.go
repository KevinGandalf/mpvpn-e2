// Package web is the web interface for a phone or PC in the own network, and
// the same API for the plugin on the TV over a local socket.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/app"
	"github.com/KevinGandalf/mpvpn-e2/internal/netcfg"
	"github.com/KevinGandalf/mpvpn-e2/internal/split"
	"github.com/KevinGandalf/mpvpn-e2/internal/winsys"

	qrcode "github.com/skip2/go-qrcode"
)

// Port of the web interface.
const Port = 7878

const (
	cookie     = "mpvpne2"
	codeTTL    = 10 * time.Minute
	codeTries  = 5
	sessionTTL = 12 * time.Hour
	maxSession = 8
)

var (
	//go:embed index.html
	page string
	//go:embed login.html
	loginPage string
	//go:embed logo.png
	logoPNG []byte
	logo    = "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG)
)

// Server serves the page and its API.
type Server struct {
	App     *app.App
	Logs    func() string // last lines of the log
	Quit    func()
	Version string
	Run     string // folder in memory, for the QR code

	mu       sync.Mutex
	sessions map[string]time.Time
	code     string // shown on the TV, lets one browser in
	ticket   string // the same as a link, for the QR code
	codeAt   time.Time
	tries    int
}

func token() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// Serve answers browsers in the own network until l is closed.
func (s *Server) Serve(l net.Listener) error {
	srv := &http.Server{Handler: s.outer(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	return srv.Serve(&limited{Listener: l, open: map[string]int{}})
}

// maxPerAddress connections at once: any device of the own network gets this
// far without a code, and the receiver has little memory.
const maxPerAddress = 32

type limited struct {
	net.Listener
	mu   sync.Mutex
	open map[string]int
}

func (l *limited) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		l.mu.Lock()
		ok := l.open[host] < maxPerAddress
		if ok {
			l.open[host]++
		}
		l.mu.Unlock()
		if ok {
			return &counted{Conn: c, end: func() {
				l.mu.Lock()
				defer l.mu.Unlock()
				if l.open[host]--; l.open[host] == 0 {
					delete(l.open, host)
				}
			}}, nil
		}
		c.Close()
	}
}

type counted struct {
	net.Conn
	once sync.Once
	end  func()
}

func (c *counted) Close() error {
	c.once.Do(c.end)
	return c.Conn.Close()
}

// ServeLocal answers the plugin. Only root can open the socket, so there is
// no login.
func (s *Server) ServeLocal(l net.Listener) error {
	m := http.NewServeMux()
	s.routes(m, func(f http.HandlerFunc) http.HandlerFunc { return f })
	m.HandleFunc("POST /api/pair", s.api(func(*http.Request) (any, error) { return s.pair() }))
	m.HandleFunc("POST /api/quit", s.api(func(*http.Request) (any, error) { go s.Quit(); return struct{}{}, nil }))
	srv := &http.Server{Handler: m, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}

var localAddr = netcfg.LocalAddr // replaced in tests

// pair makes a new code for the TV screen. The old one ends.
func (s *Server) pair() (any, error) {
	addr := localAddr()
	if !addr.IsValid() {
		return nil, errors.New("Der Receiver hat gerade keine Netzwerkverbindung")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return nil, err
	}
	code, ticket := fmt.Sprintf("%06d", n), token()
	base := "http://" + netip.AddrPortFrom(addr, Port).String()
	png := filepath.Join(s.Run, "qr.png")
	if err := qrcode.WriteFile(base+"/open/"+ticket, qrcode.Medium, 360, png); err != nil {
		png = ""
	} else {
		os.Chmod(png, 0o600)
	}
	s.mu.Lock()
	s.code, s.ticket, s.codeAt, s.tries = code, ticket, time.Now(), 0
	s.mu.Unlock()
	return map[string]any{"url": base, "code": code, "qr": png, "minutes": int(codeTTL.Minutes())}, nil
}

// redeem checks a code or ticket and, if right, starts a session. Both work
// once. Five wrong codes end the code.
func (s *Server) redeem(code, ticket string) (session string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code == "" || time.Since(s.codeAt) > codeTTL {
		s.code, s.ticket = "", ""
		return "", false
	}
	if !same(s.code, code) && !same(s.ticket, ticket) {
		if s.tries++; s.tries >= codeTries {
			s.code, s.ticket = "", ""
		}
		return "", false
	}
	s.code, s.ticket = "", ""
	if s.sessions == nil {
		s.sessions = map[string]time.Time{}
	}
	oldest := ""
	for k, at := range s.sessions {
		if time.Since(at) > sessionTTL {
			delete(s.sessions, k)
		} else if oldest == "" || at.Before(s.sessions[oldest]) {
			oldest = k
		}
	}
	if len(s.sessions) >= maxSession {
		delete(s.sessions, oldest)
	}
	session = token()
	s.sessions[session] = time.Now()
	return session, true
}

func (s *Server) loggedIn(r *http.Request) bool {
	c, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.sessions[c.Value]
	return ok && time.Since(at) < sessionTTL
}

// near reports whether a is in a network this receiver is directly in.
func near(a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	as, _ := net.InterfaceAddrs()
	for _, x := range as {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) outer() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.index)
	m.HandleFunc("GET /open/{ticket}", func(w http.ResponseWriter, r *http.Request) { s.login(w, r, "", r.PathValue("ticket")) })
	m.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		s.login(w, r, strings.TrimSpace(r.PostFormValue("code")), "")
	})
	s.routes(m, func(f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.loggedIn(r) {
				fail(w, http.StatusUnauthorized, "Nicht angemeldet. Bitte die Seite neu laden.")
				return
			}
			if r.Method != http.MethodGet && r.Header.Get("X-MPVPN") != "1" {
				fail(w, http.StatusForbidden, "Anfrage kam nicht von dieser Seite")
				return
			}
			f(w, r)
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !near(from.Addr().Unmap()) {
			http.Error(w, "only for the own network", http.StatusForbidden)
			return
		}
		// Another website could point its name at this address (DNS
		// rebinding): only the plain address is served.
		here, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if here == nil || r.Host != here.String() {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); r.Method != http.MethodGet && o != "" && o != "http://"+r.Host {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, code, ticket string) {
	session, ok := s.redeem(code, ticket)
	if !ok {
		if s.loggedIn(r) { // the QR code scanned twice
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.showLogin(w, "Der Code stimmt nicht oder ist abgelaufen. Öffne am Fernseher „Mit dem Handy einrichten“ für einen neuen.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func csp(w http.ResponseWriter, form string) (nonce string) {
	nonce = token()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; img-src data:; base-uri 'none'; form-action "+form+"; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return nonce
}

func (s *Server) showLogin(w http.ResponseWriter, text string) {
	nonce := csp(w, "'self'")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, strings.NewReplacer("{{nonce}}", nonce, "{{logo}}", logo, "{{text}}", text).Replace(loginPage))
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if !s.loggedIn(r) {
		s.showLogin(w, "")
		return
	}
	nonce := csp(w, "'none'")
	fmt.Fprint(w, strings.NewReplacer("{{nonce}}", nonce, "{{logo}}", logo).Replace(page))
}

type request struct {
	Name string `json:"name"`
	Conf string `json:"conf"`
	On   bool   `json:"on"`
	// OpenVPN
	Files []app.File `json:"files"`
	User  string     `json:"user"`
	Pass  string     `json:"pass"`
}

func (s *Server) routes(m *http.ServeMux, guard func(http.HandlerFunc) http.HandlerFunc) {
	get := func(path string, f func(r *http.Request) (any, error)) {
		m.HandleFunc("GET /api/"+path, guard(s.api(f)))
	}
	do := func(path string, f func(q request) error) {
		m.HandleFunc("POST /api/"+path, guard(s.api(func(r *http.Request) (any, error) {
			var q request
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				return nil, errors.New("Ungültige Anfrage")
			}
			if err := f(q); err != nil {
				return nil, err
			}
			return s.status(), nil
		})))
	}
	block := func(path string, f func(q app.BlockerEdit) error) {
		m.HandleFunc("POST /api/blocker/"+path, guard(s.api(func(r *http.Request) (any, error) {
			var q app.BlockerEdit
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				return nil, errors.New("Ungültige Anfrage")
			}
			if err := f(q); err != nil {
				return nil, err
			}
			return s.App.Blocker(), nil
		})))
	}
	get("status", func(*http.Request) (any, error) { return s.status(), nil })
	get("log", func(*http.Request) (any, error) { return map[string]string{"log": s.Logs()}, nil })
	get("check", func(r *http.Request) (any, error) { return s.check(r.Context()), nil })
	get("leak", s.leak)
	get("blocker", func(*http.Request) (any, error) { return s.App.Blocker(), nil })
	get("split", func(*http.Request) (any, error) { return s.App.Split(), nil })
	get("programs", func(*http.Request) (any, error) { return winsys.Programs(), nil })
	m.HandleFunc("POST /api/split/set", guard(s.api(func(r *http.Request) (any, error) {
		var rs []split.Rule
		if err := json.NewDecoder(r.Body).Decode(&rs); err != nil {
			return nil, errors.New("Ungültige Anfrage")
		}
		if err := s.App.SetSplit(rs); err != nil {
			return nil, err
		}
		return s.App.Split(), nil
	})))
	do("connect", func(request) error { return s.App.Connect() })
	do("disconnect", func(request) error { return s.App.Disconnect() })
	do("lock", func(request) error { return s.App.Lock() })
	do("tunnel/add", func(q request) error { return s.App.AddWith(q.Name, q.Conf, q.Files, q.User, q.Pass) })
	do("tunnel/remove", func(q request) error { return s.App.Remove(q.Name) })
	do("tunnel/enable", func(q request) error { return s.App.Enable(q.Name, q.On) })
	do("tunnel/first", func(q request) error { return s.App.First(q.Name) })
	do("strategy", func(q request) error { return s.App.SetStrategy(q.Name) })
	do("kill", func(q request) error { return s.App.SetKillSwitch(q.On) })
	do("autostart", func(q request) error { return s.App.SetAutostart(q.On) })
	block("set", s.App.SetBlocker)
	block("allow", func(q app.BlockerEdit) error { return s.App.AllowName(q.Name) })
	block("pause", func(q app.BlockerEdit) error { return s.App.PauseBlocker(time.Duration(q.Minutes) * time.Minute) })
	block("refresh", func(app.BlockerEdit) error { return s.App.RefreshBlocker() })
}

func fail(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": text})
}

func (s *Server) api(f func(r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		v, err := f(r)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
}

func (s *Server) status() any {
	return struct {
		app.Status
		Version string `json:"version"`
	}{s.App.Status(), s.Version}
}

func (s *Server) leak(r *http.Request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	return s.leakTest(ctx)
}
