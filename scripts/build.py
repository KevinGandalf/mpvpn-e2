#!/usr/bin/env python3
"""Builds the packages: scripts/build.py <version> <folder>"""
import gzip, io, os, subprocess, sys, tarfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CPU = {  # name in the file: Go settings
    "arm": {"GOARCH": "arm", "GOARM": "7"},
    "aarch64": {"GOARCH": "arm64"},
    "mips": {"GOARCH": "mipsle", "GOMIPS": "softfloat"},
}
PLUGIN = "usr/lib/enigma2/python/Plugins/Extensions/MPVPN"


def read(*p):
    with open(os.path.join(ROOT, *p), "rb") as f:
        return f.read()


def tgz(files):
    """files: (path, content, mode). Same input, same package."""
    raw, dirs = io.BytesIO(), {"."}
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as t:
        def add(name, data, mode, kind):
            i = tarfile.TarInfo(name)
            i.type, i.mode, i.size, i.uname, i.gname = kind, mode, len(data), "root", "root"
            t.addfile(i, io.BytesIO(data))
        add("./", b"", 0o755, tarfile.DIRTYPE)
        for path, data, mode in files:
            parts = path.split("/")
            for n in range(1, len(parts)):
                d = "./" + "/".join(parts[:n])
                if d not in dirs:
                    dirs.add(d)
                    add(d + "/", b"", 0o755, tarfile.DIRTYPE)
            add("./" + path, data, mode, tarfile.REGTYPE)
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def ar(files):
    out = b"!<arch>\n"
    for name, data in files:
        out += b"%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name.encode(), 0, 0, 0, b"100644", len(data)) + data + b"\n" * (len(data) % 2)
    return out


def control(cpu, version):
    return "\n".join((
        "Package: enigma2-plugin-extensions-mpvpn", "Version: " + version, "Section: extra", "Priority: optional",
        "Architecture: all", "Maintainer: MPVPN <https://mpvpn.dev>", "License: GPL-3.0-only", "Recommends: kernel-module-tun",
        "Description: MPVPN - mehrere WireGuard- und OpenVPN-Tunnel gleichzeitig, mit Kill-Switch (" + cpu + ")", ""))


def build(cpu, version, out):
    os.makedirs(out, exist_ok=True)
    binary = os.path.join(out, "mpvpn-e2-" + cpu)
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -X main.version=" + version, "-o", binary, "./cmd/mpvpn-e2"],
                   cwd=ROOT, check=True, env={**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", **CPU[cpu]})
    with open(binary, "rb") as f:
        prog = f.read()
    data = [("usr/bin/mpvpn-e2", prog, 0o755)]
    data += [("etc/init.d/" + n, read("package/init.d", n), 0o755) for n in ("mpvpn-e2", "mpvpn-e2-lock")]
    data += [(PLUGIN + "/" + n, read("plugin/MPVPN", n), 0o644) for n in sorted(os.listdir(os.path.join(ROOT, "plugin/MPVPN"))) if n.endswith((".py", ".png"))]
    data += [("usr/share/licenses/mpvpn-e2/" + n, read(n), 0o644) for n in ("LICENSE", "THIRD-PARTY.md")]
    need = str(len(prog) // 1024 + 3072).encode()
    ctl = [("control", control(cpu, version).encode(), 0o644)]
    ctl += [(n, read("package", n).replace(b"@ARCH@", cpu.encode()).replace(b"@NEED@", need), 0o755) for n in ("preinst", "postinst", "prerm", "postrm")]
    name = os.path.join(out, "enigma2-plugin-extensions-mpvpn_%s_%s.ipk" % (version, cpu))
    with open(name, "wb") as f:
        f.write(ar([("debian-binary", b"2.0\n"), ("control.tar.gz", tgz(ctl)), ("data.tar.gz", tgz(data))]))
    return "%s  %.1f MB" % (os.path.basename(name), os.path.getsize(name) / 1e6)


if __name__ == "__main__":
    version, out = sys.argv[1], os.path.abspath(sys.argv[2])
    os.makedirs(out, exist_ok=True)
    with ThreadPoolExecutor() as p:
        for line in p.map(lambda c: build(c, version, out), CPU):
            print(line)
