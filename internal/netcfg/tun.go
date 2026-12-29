package netcfg

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Name is the virtual network card.
const Name = "mpvpn0"

var tunNodes = []string{"/dev/net/tun", "/dev/tun"}

func tunNode() (string, error) {
	for _, p := range tunNodes {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

// HaveTUN makes the TUN driver ready. Most images ship it as a module that is
// not loaded, some without the device node.
func HaveTUN() error {
	if _, err := os.Stat("/sys/class/misc/tun"); err != nil {
		out, err := exec.Command("modprobe", "tun").CombinedOutput()
		if _, serr := os.Stat("/sys/class/misc/tun"); serr != nil {
			if _, nerr := tunNode(); nerr != nil {
				return fmt.Errorf("Diesem Image fehlt der TUN-Treiber (Paket kernel-module-tun): %v %s", err, strings.TrimSpace(string(out)))
			}
		}
	}
	if _, err := tunNode(); err == nil {
		return nil
	}
	if err := os.MkdirAll("/dev/net", 0o755); err != nil {
		return err
	}
	return unix.Mknod(tunNodes[0], unix.S_IFCHR|0o600, int(unix.Mkdev(10, 200)))
}

type ifreq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

func ioctl(fd int, req uint, arg uintptr) error {
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), arg); e != 0 {
		return e
	}
	return nil
}

// openTUN attaches to the virtual card and creates it if there is none.
func openTUN() (*os.File, error) {
	if err := HaveTUN(); err != nil {
		return nil, err
	}
	node, err := tunNode()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(node, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", node, err)
	}
	r := ifreq{flags: unix.IFF_TUN | unix.IFF_NO_PI}
	copy(r.name[:], Name)
	if err := ioctl(fd, unix.TUNSETIFF, uintptr(unsafe.Pointer(&r))); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EBUSY) {
			return nil, errors.New("Die virtuelle Netzwerkkarte ist belegt, läuft MPVPN schon?")
		}
		return nil, fmt.Errorf("virtuelle Netzwerkkarte: %w", err)
	}
	return os.NewFile(uintptr(fd), node), nil
}

// persist decides whether the card outlives the program. That is the kill
// switch: the routes into a card nobody reads from stay, so nothing gets out.
func persist(f *os.File, on bool) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	v := uintptr(0)
	if on {
		v = 1
	}
	var ierr error
	if err := c.Control(func(fd uintptr) { ierr = ioctl(int(fd), unix.TUNSETPERSIST, v) }); err != nil {
		return err
	}
	return ierr
}
