#!/usr/bin/env python3
"""Writes the server's public key into a running Wow.exe (Wine/Proton) on Linux.

Why this exists: launcher 1.4.1 scans *every* writable region of the client and reads
file-backed and shared mappings too. On a large client that pass takes longer than the
seconds the client leaves before it checks the key, so the store is never reached and the
realm login ends with `server identity check failed regionGroup="8"`. Launcher 1.3.8 only
scanned the anonymous heap (`rw-p`, inode 0) and was fast.

This script does the 1.3.8 scan (small, fast, heap first) and then -- only if that finds
nothing -- the broader scan, region by region, smallest first. It runs next to the game,
so nothing has to be rebuilt.

Usage (Linux, same user that runs the launcher, game already started or about to start):

    python3 forever-keypatch.py --watch

Start it in a terminal *before* you press Play; it waits for the game process, patches the
store as soon as the key table exists and keeps it patched. Key and region group are read
from the launcher's settings.json, so nothing has to be passed by hand.

    python3 forever-keypatch.py --watch --settings ~/.config/forever-launcher-app/settings.json

Exit codes: 0 key written (or already in place), 1 not found, 2 permission, 3 bad input.
"""

import argparse
import json
import os
import struct
import sys
import time
from pathlib import Path

# The key store of the live client: 12 entries, 40 bytes each.
# Written for the report "Launcher 1.4.1 Linux Key Store Scan Fails Under umu-run / Proton".
#   u32 id (1..12), 32-byte Ed25519 key, u8 flag, 3 bytes padding (first one uninitialised).
COUNT = 12
ENTRY = 40
BLOCK = ENTRY * COUNT
FLAGS = bytes([1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1])
CLIENT_EXES = ("wow.exe", "wowb.exe")

CHUNK = 4 * 1024 * 1024
# A region bigger than this is walked last and only when nothing else matched: the store
# has never been seen in a mapping of hundreds of megabytes, and reading one is slow.
HUGE = 512 * 1024 * 1024


def die(text, code=1):
    print(f"error: {text}", file=sys.stderr)
    sys.exit(code)


def settings_paths():
    out = []
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        out.append(Path(xdg) / "forever-launcher-app" / "settings.json")
    out.append(Path.home() / ".config" / "forever-launcher-app" / "settings.json")
    out.append(Path.home() / ".config" / "forever-launcher" / "settings.json")
    return out


def load_settings(explicit):
    candidates = [Path(explicit)] if explicit else settings_paths()
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"warning: {path}: {e}", file=sys.stderr)
            continue
        server = data.get("server") or {}
        key = (server.get("public_key") or "").strip()
        group = server.get("region_group") or 0
        if not key or not group:
            print(f"warning: {path} has no server.public_key / region_group", file=sys.stderr)
            continue
        print(f"settings: {path} (region group {group})")
        return key, int(group)
    return None, None


def key_shaped(key):
    if not any(key):
        return False
    return sum(1 for b in key if 33 <= b <= 126) <= 8


def store_state(block, new_key, group):
    """None when the block is not a key store, else 'original' or 'patched'."""
    if len(block) != BLOCK:
        return None
    seen = set()
    for e in range(COUNT):
        o = e * ENTRY
        if struct.unpack_from("<I", block, o)[0] != e + 1:
            return None
        if block[o + 36] != FLAGS[e] or block[o + 38:o + 40] != b"\x00\x00":
            return None
        key = block[o + 4:o + 36]
        if not key_shaped(key) or key in seen:
            return None
        seen.add(key)
    at = (group - 1) * ENTRY + 4
    return "patched" if block[at:at + 32] == new_key else "original"


def processes():
    """Every process whose argv[0] or mappings name the client, biggest first."""
    me = os.getpid()
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError as e:
        die(f"/proc is not readable: {e}", 2)
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == me:
            continue
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if not cmdline:
            continue
        argv0 = cmdline.split(b"\x00")[0].decode("utf-8", "replace").replace("\\", "/").lower()
        exe = ""
        try:
            exe = os.readlink(f"/proc/{pid}/exe").lower()
        except OSError:
            pass
        mapped = False
        try:
            with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    low = line.rstrip("\n").lower()
                    if any(low.endswith("/" + name) or low.endswith(" " + name) for name in CLIENT_EXES):
                        mapped = True
                        break
        except OSError:
            pass
        hit = (
            any(argv0 == name or argv0.endswith("/" + name) for name in CLIENT_EXES)
            or any(exe == name or exe.endswith("/" + name) for name in CLIENT_EXES)
            or mapped
        )
        if not hit:
            continue
        out.append((rss_pages(pid), pid, argv0))
    out.sort(reverse=True)
    return out


def rss_pages(pid):
    try:
        return int(Path(f"/proc/{pid}/statm").read_text().split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def regions(pid):
    """Writable mappings, parsed into (lo, hi, private, anonymous, name)."""
    out = []
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.split()
                if len(fields) < 5:
                    continue
                span, perms = fields[0], fields[1]
                inode = fields[4]
                name = fields[5] if len(fields) > 5 else ""
                if not perms.startswith("rw") or name.startswith("[v"):
                    continue
                lo_s, _, hi_s = span.partition("-")
                try:
                    lo, hi = int(lo_s, 16), int(hi_s, 16)
                except ValueError:
                    continue
                if hi <= lo:
                    continue
                out.append((lo, hi, perms.endswith("p"), inode == "0", name))
    except OSError:
        return []
    return out


def bands(regs, huge):
    """Heap first: anonymous private, then private file-backed, then shared; small first.

    Regions above `HUGE` are left out unless `huge` is set: the store has never been seen in
    one, and reading hundreds of megabytes every half second is what broke 1.4.1.
    """
    def band(r):
        _, _, private, anonymous, _ = r
        if private and anonymous:
            return 0
        if private:
            return 1
        return 2

    usable = [r for r in regs if huge or r[1] - r[0] <= HUGE]
    skipped = [r for r in regs if not (huge or r[1] - r[0] <= HUGE)]
    usable.sort(key=lambda r: (band(r), r[1] - r[0]))
    return usable, skipped, band


def read_at(fd, addr, size):
    try:
        return os.pread(fd, size, addr)
    except OSError:
        return b""


def scan(fd, regs, new_key, group):
    """Every key store in these regions, as (address, state, region)."""
    found = []
    needle = b"\x01\x00\x00\x00"
    for lo, hi, private, anonymous, name in regs:
        off = lo
        while off < hi:
            take = min(CHUNK, hi - off)
            buf = read_at(fd, off, take)
            if not buf:
                break
            i = buf.find(needle)
            while i >= 0:
                if (off + i) % 4 == 0:
                    array = off + i
                    block = read_at(fd, array, BLOCK)
                    state = store_state(block, new_key, group)
                    if state is not None:
                        found.append((array, state, (lo, hi, private, anonymous, name)))
                i = buf.find(needle, i + 1)
            if take < CHUNK:
                break
            off += CHUNK - BLOCK
    return found


def describe(region):
    lo, hi, private, anonymous, name = region
    kind = "rw-p" if private else "rw-s"
    where = name or ("[anon]" if anonymous else "")
    return f"{lo:#x}-{hi:#x} {kind} {where}".strip()


def write_key(fd, array, group, new_key):
    addr = array + (group - 1) * ENTRY + 4
    try:
        os.pwrite(fd, new_key, addr)
    except OSError as e:
        return f"write refused: {e}"
    back = read_at(fd, addr, 32)
    if back != new_key:
        return "write did not stick"
    return None


def attempt(pid, key_hex, group, huge, quiet=False):
    """One pass over the client. Returns (result, message)."""
    new_key = bytes.fromhex(key_hex)
    if len(new_key) != 32:
        die("the public key in settings.json is not 32 bytes", 3)
    try:
        fd = os.open(f"/proc/{pid}/mem", os.O_RDWR)
    except PermissionError as e:
        return "permission", (
            f"cannot open /proc/{pid}/mem for writing ({e}).\n"
            "  The kernel only allows this when the process is a child of this script or\n"
            "  kernel.yama.ptrace_scope is 0:  sudo sysctl -w kernel.yama.ptrace_scope=0\n"
            "  If umu-run/Proton runs the game in a user namespace, even that is refused -\n"
            "  in that case only a new launcher build can write the key."
        )
    except OSError as e:
        return "permission", f"cannot open /proc/{pid}/mem: {e}"
    try:
        regs, skipped, band = bands(regions(pid), huge)
        if not regs:
            return "missing", f"no writable mapping in pid {pid} (client still loading?)"
        # stage 1: the anonymous heap, where the store sits in 1.3.8 and in every build so far.
        # Only when that finds nothing is the slower broad scan worth its time.
        fast = [r for r in regs if band(r) == 0]
        found = scan(fd, fast, new_key, group)
        broad = False
        if not found and any(band(r) for r in regs):
            broad = True
            found = scan(fd, [r for r in regs if band(r) != 0], new_key, group)
        if not found:
            if not quiet:
                note = f", {len(skipped)} region(s) above {HUGE // 1024 // 1024} MiB skipped (--all)" if skipped else ""
                print(f"pid {pid}: {len(fast)} heap region(s), {len(regs)} writable in total{note}, no key store yet")
            return "missing", "key store not found"
        if broad and not quiet:
            print(f"pid {pid}: store outside the heap - the broad scan found it")
        for array, state, region in found:
            print(f"key store at {array:#x} ({state}) in {describe(region)}")
        writable = [f for f in found if f[2][2]]
        if not writable:
            return "shared", "the store is in a shared mapping - writing it would change the file behind it"
        errors = []
        for array, state, region in writable:
            if state == "patched":
                return "ok", f"key already in place at {array:#x}"
            problem = write_key(fd, array, group, new_key)
            if problem:
                errors.append(f"{array:#x}: {problem}")
            else:
                print(f"key written at {array:#x} (region group {group})")
                return "ok", f"key written at {array:#x}"
        return "missing", "; ".join(errors) or "nothing written"
    finally:
        os.close(fd)


def main():
    ap = argparse.ArgumentParser(description="Write the server's key into the running Wow.exe (Wine/Proton).")
    ap.add_argument("--settings", help="path to the launcher's settings.json")
    ap.add_argument("--key", help="server public key as hex (default: from settings.json)")
    ap.add_argument("--group", type=int, help="region group (default: from settings.json)")
    ap.add_argument("--pid", type=int, help="client pid (default: the biggest Wow.exe)")
    ap.add_argument("--watch", action="store_true", help="keep trying until the key is in place")
    ap.add_argument("--timeout", type=float, default=0, help="give up after this many seconds (0: forever)")
    ap.add_argument("--all", action="store_true", help="also read regions above 512 MiB")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    key_hex, group = args.key, args.group
    if not key_hex or not group:
        found_key, found_group = load_settings(args.settings)
        key_hex = key_hex or found_key
        group = group or found_group
    if not key_hex or not group:
        die("no key/region group: pass --key/--group or --settings", 3)
    if not 2 <= group <= 12 or group == 9:
        die(f"region group {group} is not one the client patches (2..12, not 9)", 3)

    started = time.time()
    announced = set()
    says = {}
    while True:
        procs = [(rss, pid, argv0) for rss, pid, argv0 in processes()
                 if args.pid is None or pid == args.pid]
        if not procs:
            if not args.watch:
                die("no Wow.exe process found - start the game first, or use --watch", 1)
            if not args.quiet:
                print("waiting for Wow.exe ...")
            time.sleep(1)
            continue
        for _, pid, argv0 in procs:
            if pid not in announced and not args.quiet:
                print(f"client: pid {pid} ({argv0})")
                announced.add(pid)
            result, message = attempt(pid, key_hex, group, args.all, args.quiet)
            # the same message every second is noise
            if says.get(pid) != (result, message):
                says[pid] = (result, message)
                if result != "ok":
                    print(f"pid {pid}: {message}")
            if result == "permission":
                print(message, file=sys.stderr)
                sys.exit(2)
            if result == "ok":
                print(f"done: {message}")
                sys.exit(0)
        if not args.watch:
            sys.exit(1)
        if args.timeout and time.time() - started > args.timeout:
            die("timeout: the key store was never found", 1)
        time.sleep(0.5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
