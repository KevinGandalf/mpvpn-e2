// mpvpn-e2 sends the internet traffic of an Enigma2 receiver through several
// WireGuard tunnels at once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/app"
	"github.com/KevinGandalf/mpvpn-e2/internal/netcfg"
	"github.com/KevinGandalf/mpvpn-e2/internal/web"
)

// version is set by the build.
var version = "dev"

func main() {
	dir := flag.String("dir", "/etc/mpvpn-e2", "settings")
	run := flag.String("run", "/run/mpvpn-e2", "folder in memory: log, socket, blocklists")
	show := flag.Bool("version", false, "print the version")
	lock := flag.Bool("lock", false, "while booting: hold the receiver offline if the kill switch is to be on")
	unlock := flag.Bool("unlock", false, "end the kill switch, so that the receiver is online without tunnels")
	quit := flag.Bool("quit", false, "end a running mpvpn-e2; the kill switch stays")
	flag.Parse()
	netcfg.Dir = *dir
	var err error
	switch {
	case *show:
		fmt.Println(version)
	case *lock:
		var c app.Config
		if c, err = app.Load(*dir); err == nil && c.LockAtStart(true) {
			err = netcfg.Engage()
		}
	case *unlock:
		err = netcfg.Release()
	case *quit:
		err = stopOther(*run)
	default:
		err = serve(*dir, *run)
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type killSwitch struct{}

func (killSwitch) Locked() (bool, error) { return netcfg.Locked() }
func (killSwitch) Engage() error         { return netcfg.Engage() }
func (killSwitch) Release() error        { return netcfg.Release() }

func serve(dir, run string) error {
	for _, d := range []string{dir, run} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil { // private keys
			return err
		}
	}
	own, err := os.OpenFile(filepath.Join(run, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer own.Close()
	if syscall.Flock(int(own.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("already running")
	}
	limitMemory()
	logs, err := openLog(filepath.Join(run, "log.txt"))
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	slog.Info("start", "version", version)
	restoreClock(filepath.Join(dir, "clock"))

	// the first start since the receiver was switched on?
	started := filepath.Join(run, "started")
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	last, serr := os.ReadFile(started)
	boot := serr != nil || string(last) != string(id)

	a, err := app.New(dir, run, func(f func(string)) (app.Net, error) { return netcfg.Start(f) }, killSwitch{})
	if err != nil {
		return fmt.Errorf("Einstellungen lesen: %w", err)
	}
	if err := os.WriteFile(started, id, 0o600); err != nil {
		return err
	}
	done := make(chan struct{})
	var once sync.Once
	s := &web.Server{App: a, Logs: logs.tail, Version: version, Run: run,
		Quit: func() { time.Sleep(200 * time.Millisecond); once.Do(func() { close(done) }) }}

	sock := filepath.Join(run, "api.sock")
	os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() { failed <- s.ServeLocal(l) }()
	if t, err := net.Listen("tcp4", fmt.Sprintf(":%d", web.Port)); err != nil {
		slog.Error("web interface", "error", err) // the TV still works
	} else {
		go s.Serve(t)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go a.Resume(boot)
	go keepClock(filepath.Join(dir, "clock"), done)
	select {
	case <-done:
	case <-sig:
	case err = <-failed:
	}
	a.Shutdown()
	saveClock(filepath.Join(dir, "clock"))
	l.Close()
	slog.Info("end")
	return err
}

// limitMemory keeps the program small: the receiver needs its memory for
// recordings and picture.
func limitMemory() {
	b, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				debug.SetMemoryLimit(max(64<<20, kb<<10/6))
			}
		}
	}
	debug.SetGCPercent(50)
}

// Receivers often have no clock that runs without power. WireGuard servers
// refuse a client whose time went backwards, and the kill switch keeps the
// time servers away. So the clock never falls behind the last known time; the
// right one comes from the satellite or through the tunnel.

func restoreClock(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || time.Now().Unix() >= sec {
		return
	}
	tv := syscall.NsecToTimeval(sec * int64(time.Second))
	if err := syscall.Settimeofday(&tv); err != nil {
		slog.Warn("clock", "error", err)
		return
	}
	slog.Info("the clock was behind and is set to the last known time")
}

func saveClock(path string) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0o600); err == nil {
		os.Rename(tmp, path)
	}
}

func keepClock(path string, done chan struct{}) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			saveClock(path)
		}
	}
}

// stopOther ends the running instance and waits until it is gone.
func stopOther(run string) error {
	sock := filepath.Join(run, "api.sock")
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	r, err := c.Post("http://mpvpn/api/quit", "application/json", nil)
	if err != nil {
		return nil // not running
	}
	r.Body.Close()
	for range 150 {
		f, err := os.OpenFile(filepath.Join(run, "lock"), os.O_RDWR, 0)
		if err != nil {
			return nil
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		f.Close()
		if err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("still running")
}
