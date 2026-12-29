#!/usr/bin/env python3
"""Builds e2.mpvpn.dev, page and package feed: scripts/site.py <version> <folder> [address]"""
import gzip, hashlib, os, subprocess, sys
import build

version, out = sys.argv[1], os.path.abspath(sys.argv[2])
base = sys.argv[3] if len(sys.argv) > 3 else "https://e2.mpvpn.dev"
name = "enigma2-plugin-extensions-mpvpn_" + version
for cpu in build.CPU:
    d = os.path.join(out, cpu)
    print(build.build(cpu, version, d))
    os.remove(os.path.join(d, "mpvpn-e2-" + cpu))
    ipk = "%s_%s.ipk" % (name, cpu)
    with open(os.path.join(d, ipk), "rb") as f:
        data = f.read()
    text = build.control(cpu, version) + "Filename: %s\nSize: %d\nSHA256sum: %s\n\n" % (ipk, len(data), hashlib.sha256(data).hexdigest())
    for n, b in (("Packages", text.encode()), ("Packages.gz", gzip.compress(text.encode(), mtime=0))):
        with open(os.path.join(d, n), "wb") as f:
            f.write(b)
with open(os.path.join(build.ROOT, "site/index.html"), encoding="utf-8") as f:
    page = f.read()
with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
    f.write(page.replace("@VERSION@", version).replace("@FILE@", name).replace("BASEURL", base))
# GPL-3.0: whoever gets the packages can get the source
subprocess.run(["git", "archive", "--format=tar.gz", "--prefix=mpvpn-e2/", "-o", os.path.join(out, "source.tar.gz"), "HEAD"], cwd=build.ROOT, check=True)
