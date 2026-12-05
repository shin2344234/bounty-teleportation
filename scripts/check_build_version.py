"""Refuse to package a plugin that was built before the version bump.

The 1.0.24 archives shipped a BountyTeleportation.asi that logged itself as
1.0.23. It was linked at 08:54 on 30 November 2026, version.h went to 1.0.24
after that, and sign.ps1 rewrote the plugin at 09:16. Signing moves the
file's modified time, so package.ps1's check that no source is newer than
the plugin passed on a build that predated the bump.

This gate reads what the build itself records instead of the file time:

  - the plugin must hold BT_VERSION from carry/src/version.h as its own
    string, the one mod.cpp writes on the log's first line;
  - the PE header's link time must not be older than any file under the
    sources release.json lists. Signing leaves that field alone.

Exits non-zero on either failure, so package.ps1 stops before zipping.

    py -3 scripts/check_build_version.py
"""

import datetime
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))


def fmt(t):
    return datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")


def main():
    with open(os.path.join(ROOT, "release.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    header = os.path.join(ROOT, cfg["version"]["header"])
    macro = cfg["version"]["macro"]
    asi = os.path.join(ROOT, cfg["dist"], cfg["fileBase"] + ".asi")

    with open(header, encoding="utf-8") as f:
        m = re.search(r'#define\s+%s\s+"([^"]+)"' % re.escape(macro), f.read())
    if not m:
        print("FAIL: no %s in %s" % (macro, header))
        return 1
    version = m.group(1)

    if not os.path.isfile(asi):
        print("FAIL: %s is missing. Run the build first." % asi)
        return 1
    with open(asi, "rb") as f:
        data = f.read()

    bad = 0
    found = sorted({s.decode() for s in re.findall(rb"\x00(\d+\.\d+\.\d+)\x00", data)})
    if ("\x00%s\x00" % version).encode() in data:
        print("ok: the plugin holds version %s" % version)
    else:
        print("FAIL: the plugin does not hold version %s from %s. Version strings in it: %s. Rebuild."
              % (version, os.path.relpath(header, ROOT), ", ".join(found) or "none"))
        bad += 1

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        print("FAIL: %s is not a PE file" % asi)
        return 1
    linked = struct.unpack_from("<I", data, pe + 8)[0]

    newest, newest_path = 0, None
    for src in cfg["sources"]:
        p = os.path.join(ROOT, src)
        paths = [p] if os.path.isfile(p) else [
            os.path.join(d, n) for d, _, names in os.walk(p) for n in names]
        for q in paths:
            t = os.path.getmtime(q)
            if t > newest:
                newest, newest_path = t, q
    # The link time is whole seconds and the file times are not.
    if newest_path and int(newest) > linked:
        print("FAIL: the plugin was linked at %s and %s changed at %s. Rebuild."
              % (fmt(linked), os.path.relpath(newest_path, ROOT), fmt(newest)))
        bad += 1
    else:
        print("ok: the plugin was linked at %s, after every source file" % fmt(linked))

    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
