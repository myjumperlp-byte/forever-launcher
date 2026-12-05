//! Linux: the game runs under Wine/Proton; its memory is reached through /proc/<pid>/mem (allowed because the
//! launcher is an ancestor of the game with the default kernel.yama.ptrace_scope = 1).

use super::{Memory, Region};
use std::fs::File;
use std::os::unix::fs::FileExt;

pub struct ProcessMemory {
    pid: u32,
    mem: File,
}

pub fn rss_pages(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/statm"))
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

impl ProcessMemory {
    pub fn open(pid: u32) -> Option<Self> {
        let mem = std::fs::OpenOptions::new().read(true).write(true).open(format!("/proc/{pid}/mem")).ok()?;
        Some(Self { pid, mem })
    }

    pub fn rss(&self) -> u64 {
        rss_pages(self.pid)
    }
}

/// A line of `/proc/<pid>/maps` as a region to scan. Everything the client can write is read: the anonymous heap, the
/// writable data sections of its own mappings and shared ones, because the key store need not sit on the heap.
/// A private read-only page (`r--p`) is read too, so that a store there is reported rather than silently missed; it is
/// never written, the kernel refuses that. Executable and kernel pages (`r-xp`, `[vvar]`, `[vdso]`) hold no client
/// data and are skipped.
///
/// Wine is the reason this is not just inode 0: under Wine/Proton the client's memory - the key store included - is a
/// memfd mapping (`/memfd:wine_anonymous`, or an unnamed mapping whose inode is not 0). It has no file on disk, so it
/// is part of the fast pass and may be written, even when Wine mapped it shared. Only a mapping of a real path
/// (`/games/_forever_/Wow.exe`) is file-backed in that sense.
fn region_from_maps_line(line: &str) -> Option<Region> {
    let mut f = line.split_whitespace();
    let range = f.next()?;
    let perms = f.next()?;
    let _offset = f.next()?;
    let _dev = f.next()?;
    let inode = f.next()?;
    let name = f.next().unwrap_or("");
    // `r--p` is a read-only page of the client: a store there is reported, the write refused. `r-xp`, `r--s` and
    // the kernel pages hold no client table and are skipped.
    let perm = match perms {
        "r--p" => "r--p",
        p if p.starts_with("rw") => {
            if p.ends_with('p') {
                "rw-p"
            } else {
                "rw-s"
            }
        }
        _ => return None,
    };
    if name.starts_with("[v") {
        return None;
    }
    let (lo, hi) = range.split_once('-')?;
    // Wine's own memory: a memfd by name, its heap file in /dev/shm, or an unnamed mapping with an inode of its own
    // ("mapped, no file")
    let scratch = if name.is_empty() { inode != "0" } else { name.contains("memfd") || name.contains("/dev/shm/") };
    Some(Region {
        lo: u64::from_str_radix(lo, 16).ok()?,
        hi: u64::from_str_radix(hi, 16).ok()?,
        perm,
        name: name.to_string(),
        // inode 0 is anonymous memory (the heap); anything else is mapped from something, a file or a memfd
        backed: inode != "0" && !scratch,
        scratch,
    })
}

impl Memory for ProcessMemory {
    fn regions(&self) -> Vec<Region> {
        let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", self.pid)) else { return Vec::new() };
        maps.lines().filter_map(region_from_maps_line).collect()
    }

    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = self.mem.read_at(&mut buf, addr).ok()?;
        if n == 0 {
            return None;
        }
        buf.truncate(n);
        Some(buf)
    }

    fn write(&self, addr: u64, data: &[u8]) -> bool {
        matches!(self.mem.write_at(data, addr), Ok(n) if n == data.len())
    }

    fn alive(&self) -> bool {
        std::path::Path::new(&format!("/proc/{}", self.pid)).exists() && self.rss() > 0
    }

    fn pid(&self) -> u32 {
        self.pid
    }
}

/// Both names the client can have under Wine: the live client since build 70790 is `_forever_\Wow.exe`, the Classic
/// beta it replaced was `_classic_beta_\WowB.exe`. The patcher must not depend on which channel is installed.
const CLIENT_EXES: [&str; 2] = ["wow.exe", "wowb.exe"];

/// A path whose last component is one of the client executables (`/games/_forever_/Wow.exe`), or the bare name.
fn client_path(path: &str) -> bool {
    CLIENT_EXES.iter().any(|name| path == *name || path.ends_with(&format!("/{name}")))
}

fn is_client(pid: u32) -> bool {
    // Wine sets argv[0] to the .exe path; on drives mounted without exec the .exe is not mapped from the file
    let argv0 = std::fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .map(|c| String::from_utf8_lossy(c.split(|b| *b == 0).next().unwrap_or(&[])).replace('\\', "/").to_lowercase())
        .unwrap_or_default();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    if client_path(&argv0) && exe.starts_with("wine") {
        return true;
    }
    std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map(|m| m.lines().any(|l| client_path(&l.trim_end().to_lowercase())))
        .unwrap_or(false)
}

/// Why a Wow.exe process cannot be read, one line per candidate, for `launcher.log`. The patcher writes the server's
/// Ed25519 key into the running game's key store; when the kernel refuses the access (another user namespace, a
/// `kernel.yama.ptrace_scope` above 1, a sandbox), the client keeps Blizzard's key and the game only reports
/// "server identity check failed" about six seconds after the realm connection. Without this line the launcher log
/// cannot tell that refusal apart from a key store the scan did not recognise.
pub fn diagnose() -> Vec<String> {
    let me = std::process::id();
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return vec!["/proc is not readable".to_string()];
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == me {
            continue;
        }
        let argv0 = std::fs::read(format!("/proc/{pid}/cmdline"))
            .ok()
            .map(|c| String::from_utf8_lossy(c.split(|b| *b == 0).next().unwrap_or(&[])).replace('\\', "/").to_lowercase())
            .unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let mapped = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .map(|m| m.lines().any(|l| client_path(&l.trim_end().to_lowercase())))
            .unwrap_or(false);
        if !(client_path(&argv0) || mapped || client_path(&exe)) {
            continue;
        }
        let reason = match std::fs::OpenOptions::new().read(true).write(true).open(format!("/proc/{pid}/mem")) {
            Ok(_) => "memory readable".to_string(),
            Err(e) => e.to_string(),
        };
        out.push(format!("pid {pid}: argv0 \"{argv0}\", exe \"{exe}\" - {reason}"));
    }
    if out.is_empty() {
        out.push("no Wow.exe process in /proc".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_every_region_a_store_can_sit_in() {
        let heap = region_from_maps_line("7f2c2c000000-7f2c2c021000 rw-p 00000000 00:00 0                          [heap]").unwrap();
        assert_eq!((heap.perm, heap.writable()), ("rw-p", true));
        assert!(!heap.backed, "the heap is anonymous memory");
        assert_eq!((heap.lo, heap.hi, heap.name.as_str()), (0x7f2c2c000000, 0x7f2c2c021000, "[heap]"));
        assert_eq!(heap.label(), "0x7f2c2c000000-0x7f2c2c021000 rw-p [heap]");

        // the client's own data section: file-backed, so the old inode-0 filter never read it
        let data = region_from_maps_line(
            "7b4000010000-7b4000030000 rw-p 0002f000 00:2f 1234567                    /games/_forever_/Wow.exe",
        )
        .unwrap();
        assert_eq!(data.perm, "rw-p");
        assert!(data.backed, "a mapping of a file on disk is not part of the fast pass");
        assert!(!data.scratch);
        assert_eq!(data.name, "/games/_forever_/Wow.exe");

        // shared and mapped from a file on disk: read, never written
        let shared = region_from_maps_line(
            "7f2c2d000000-7f2c2d100000 rw-s 00000000 00:01 987                        /games/_forever_/Wow.exe",
        )
        .unwrap();
        assert_eq!(shared.perm, "rw-s");
        assert!(!shared.writable(), "writing it would reach the file behind it");
        assert!(shared.label().contains("rw-s"), "{}", shared.label());

        // Wine's heap file in /dev/shm: Wine's own memory, so it is written even when mapped shared
        let shm = region_from_maps_line(
            "7f2c2d000000-7f2c2d100000 rw-s 00000000 00:01 987                        /dev/shm/wine-heap",
        )
        .unwrap();
        assert!(shm.scratch);
        assert!(shm.writable());

        // Wine's memfd: the client's own memory under Proton, where the key store sits. Not on disk, so it is part
        // of the fast pass and may be written even when Wine mapped it shared.
        let memfd = region_from_maps_line(
            "7f2c2e000000-7f2c2e400000 rw-s 00000000 00:01 1234                       /memfd:wine_anonymous (deleted)",
        )
        .unwrap();
        assert!(memfd.scratch);
        assert_eq!(memfd.perm, "rw-s");
        assert!(!memfd.backed, "a memfd has no file on disk: it belongs to the fast pass");
        assert!(memfd.writable());

        // the same memory without a name: an inode of its own and no path
        let unnamed = region_from_maps_line("7f2c2e400000-7f2c2e800000 rw-p 00000000 00:01 4321").unwrap();
        assert!(unnamed.scratch);
        assert!(!unnamed.backed);
        assert!(unnamed.writable());

        // a read-only page of the client: read, so a store there is reported, but never written
        let read_only = region_from_maps_line("7b4000000000-7b4000010000 r--p 00000000 00:2f 1234567 /games/_forever_/Wow.exe")
            .unwrap();
        assert_eq!(read_only.perm, "r--p");
        assert!(!read_only.writable(), "a r--p page is never written");
        assert!(read_only.label().contains("r--p "), "{}", read_only.label());
        // executable pages are skipped
        assert!(region_from_maps_line("7b4000000000-7b4000010000 r-xp 00000000 00:2f 1234567 /games/_forever_/Wow.exe").is_none());
        // kernel pages carry no client data
        assert!(region_from_maps_line("7ffd00000000-7ffd00001000 rw-p 00000000 00:00 0 [vvar]").is_none());
        assert!(region_from_maps_line("7ffd00001000-7ffd00002000 rw-p 00000000 00:00 0 [vdso]").is_none());
    }
}

/// The game process: the Wow.exe / WowB.exe Wine process using the most memory (the launcher stub uses ~30 MB).
pub fn find_client() -> Option<ProcessMemory> {
    let me = std::process::id();
    let mut best: Option<(u64, u32)> = None;
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        if pid == me || !is_client(pid) {
            continue;
        }
        let rss = rss_pages(pid);
        if best.map_or(true, |(r, _)| rss > r) {
            best = Some((rss, pid));
        }
    }
    best.and_then(|(_, pid)| ProcessMemory::open(pid))
}
