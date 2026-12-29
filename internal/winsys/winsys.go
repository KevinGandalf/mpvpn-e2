// Package winsys finds the program a connection belongs to. It has the name of
// its Windows counterpart in mpvpn-win, so that the code using it is the same.
package winsys

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var proc = "/proc"

type socket struct {
	local, remote string // address:port as the kernel prints them
	inode         string
}

func parse(r io.Reader) (out []socket) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 9 && strings.Contains(f[1], ":") {
			out = append(out, socket{f[1], f[2], f[9]})
		}
	}
	return out
}

func table(name string) []socket {
	f, err := os.Open(filepath.Join(proc, "net", name))
	if err != nil {
		return nil
	}
	defer f.Close()
	return parse(f)
}

// hex4 is how /proc/net prints an IPv4 address on little-endian CPUs, which
// all receivers have.
func hex4(a netip.AddrPort) string {
	b := a.Addr().Unmap().As4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", b[3], b[2], b[1], b[0], a.Port())
}

// Owner returns the path of the program that uses the local address ("" =
// unknown).
func Owner(udp bool, local netip.AddrPort) string {
	if !local.Addr().Unmap().Is4() {
		return ""
	}
	name, want := "tcp", hex4(local)
	if udp {
		name = "udp"
	}
	_, port, _ := strings.Cut(want, ":")
	// an exact match first, then sockets bound to every address, IPv6 ones too
	for _, try := range []struct{ table, local string }{
		{name, want}, {name, "00000000:" + port},
		{name + "6", "0000000000000000FFFF0000" + want}, {name + "6", strings.Repeat("0", 32) + ":" + port},
	} {
		for _, s := range table(try.table) {
			if s.local == try.local && s.inode != "0" {
				return programs(map[string]bool{"socket:[" + s.inode + "]": true})[0]
			}
		}
	}
	return ""
}

// programs finds who holds the sockets. At least one element, maybe "".
func programs(sockets map[string]bool) []string {
	var out []string
	fds, _ := filepath.Glob(proc + "/[0-9]*/fd")
	for _, d := range fds {
		es, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range es {
			if l, err := os.Readlink(filepath.Join(d, e.Name())); err == nil && sockets[l] {
				if exe, err := os.Readlink(filepath.Join(filepath.Dir(d), "exe")); err == nil {
					exe = strings.TrimSuffix(exe, " (deleted)")
					if len(sockets) == 1 {
						return []string{exe}
					}
					out = append(out, exe)
				}
				break
			}
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// Programs lists the programs that have connections right now.
func Programs() []string {
	want := map[string]bool{}
	for _, t := range []string{"tcp", "tcp6", "udp", "udp6"} {
		for _, s := range table(t) {
			if s.inode != "0" && !strings.HasSuffix(s.remote, ":0000") {
				want["socket:["+s.inode+"]"] = true
			}
		}
	}
	want["none"] = true // more than one: do not stop at the first
	self, _ := os.Executable()
	out := []string{}
	for _, p := range programs(want) {
		if p != "" && p != self && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// FlushDNS has nothing to do: images have no name cache of their own.
func FlushDNS() {}
