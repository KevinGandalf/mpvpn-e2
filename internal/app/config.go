package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/sinkhole"
	"github.com/KevinGandalf/mpvpn-e2/internal/engine"
	"github.com/KevinGandalf/mpvpn-e2/internal/netcfg"
	"github.com/KevinGandalf/mpvpn-e2/internal/split"
)

// Tunnel is a stored WireGuard file or OpenVPN profile.
type Tunnel struct {
	Name    string `json:"name"`
	Conf    string `json:"conf"` // with the private key: never leaves the program
	Enabled bool   `json:"enabled"`
}

// Config is config.json.
type Config struct {
	Tunnels  []Tunnel `json:"tunnels"`
	Strategy string   `json:"strategy"`
	// KillSwitch: nothing leaves the receiver except through a tunnel.
	KillSwitch bool `json:"kill_switch"`
	// Autostart: connect after the receiver was switched on, when it was
	// connected before.
	Autostart bool `json:"autostart"`
	// Connected: connect again when the program starts.
	Connected bool `json:"connected"`
	// Locked: the user cut the receiver off by hand. Lock again after a restart.
	Locked bool `json:"locked"`
	// Blocker is the ad blocker, off by default.
	Blocker sinkhole.Config `json:"blocker"`
	// Split are the exceptions from the usual spread, first match wins.
	Split []split.Rule `json:"split"`
}

func (c Config) mode() netcfg.Mode { return netcfg.Mode{Kill: c.KillSwitch} }

// Load reads dir/config.json.
func Load(dir string) (Config, error) { return loadConfig(filepath.Join(dir, "config.json")) }

// LockAtStart: the receiver has to stay offline until the tunnels are up.
func (c Config) LockAtStart(boot bool) bool {
	return c.Locked || c.Connected && c.KillSwitch && (c.Autostart || !boot)
}

func loadConfig(path string) (Config, error) {
	c := Config{Strategy: engine.Sites, KillSwitch: true, Autostart: true}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if !engine.ValidStrategy(c.Strategy) {
		c.Strategy = engine.Sites
	}
	return c, nil
}

// save replaces the file in one step, so a crash cannot leave half of it.
func (c Config) save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "config.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
