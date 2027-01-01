package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-e2/internal/app"
)

type noLock struct{}

func (noLock) Locked() (bool, error) { return false, nil }
func (noLock) Engage() error         { return nil }
func (noLock) Release() error        { return nil }

// What a device in the own network, another website or a guess can do.
func TestAttacks(t *testing.T) {
	a, err := app.New(t.TempDir(), t.TempDir(), func(func(string)) (app.Net, error) { return nil, errors.New("no network") }, noLock{})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{App: a, Logs: func() string { return "log" }, Run: t.TempDir(), Quit: func() {}}
	localAddr = func() netip.Addr { return netip.MustParseAddr("192.168.1.5") }
	h := s.outer()
	const host = "192.168.1.5:7878"
	type opt func(r *http.Request)
	head := func(k, v string) opt { return func(r *http.Request) { r.Header.Set(k, v) } }
	from := func(a string) opt { return func(r *http.Request) { r.RemoteAddr = a } }
	do := func(method, path, body string, os ...opt) *http.Response {
		r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(net.TCPAddrFromAddrPort(netip.MustParseAddrPort(host)))))
		r.RemoteAddr = "127.0.0.1:5555"
		for _, o := range os {
			o(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result()
	}
	want := func(what string, r *http.Response, code int) {
		t.Helper()
		if r.StatusCode != code {
			b, _ := io.ReadAll(r.Body)
			t.Errorf("%s: %d %.80s", what, r.StatusCode, b)
		}
	}
	form := head("Content-Type", "application/x-www-form-urlencoded")
	login := func(code string) *http.Response { return do("POST", "/login", url.Values{"code": {code}}.Encode(), form) }
	pair := func() string {
		p, err := s.pair()
		if err != nil {
			t.Fatal(err)
		}
		return p.(map[string]any)["code"].(string)
	}

	want("from the internet", do("GET", "/", "", from("203.0.113.7:1")), 403)
	want("name of another website", do("GET", "/", "", func(r *http.Request) { r.Host = "evil.example" }), 403)
	for _, p := range []string{"status", "log", "check", "split", "blocker", "programs", "leak"} {
		want("no login: "+p, do("GET", "/api/"+p, ""), 401)
	}
	want("no login: disconnect", do("POST", "/api/disconnect", "{}", head("X-MPVPN", "1")), 401)
	want("socket only: quit", do("POST", "/api/quit", "{}"), 404)
	want("empty code, none shown", login(""), 401)

	code := pair()
	for i := range codeTries {
		wrong := "000000"
		if code == wrong {
			wrong = "000001"
		}
		want("guess", login(wrong), 401)
		_ = i
	}
	want("right code after five wrong ones", login(code), 401)

	code = pair()
	r := login(code)
	want("right code", r, 303)
	c := r.Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie %v", c)
	}
	want("code used twice", login(code), 401)
	in := head("Cookie", c.Name+"="+c.Value)
	want("with login", do("GET", "/api/status", "", in), 200)
	want("form of another website", do("POST", "/api/disconnect", "{}", in), 403)
	want("foreign origin", do("POST", "/api/disconnect", "{}", in, head("X-MPVPN", "1"), head("Origin", "http://evil.example")), 403)
	want("huge body", do("POST", "/api/tunnel/add", `{"conf":"`+strings.Repeat("x", 2<<20)+`"}`, in, head("X-MPVPN", "1")), 400)
	page := do("GET", "/", "", in)
	if csp := page.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP %q", csp)
	}
}
