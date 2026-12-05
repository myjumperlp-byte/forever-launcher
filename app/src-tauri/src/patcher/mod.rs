//! Writes the server's public key into the running client's key store.
//!
//! The client keeps 12 Ed25519 public keys (one per region group) in a heap array of 40-byte entries:
//! u32 id (1..12), 32-byte key, u8 flag, 3 bytes padding. The server signs EnterEncryptedMode with the key of
//! `Network.EnterEncryptedModeRegionGroup` (8), so that entry gets the server's key. Same logic as the official
//! forever-launcher-linux.py, except that the first padding byte is ignored (7f on Windows, 00 or 07 under Proton).
//!
//! Blizzard's keys change with client builds, so the table below must not be what the search looks for: the live
//! client since build 1.60.1.70790 ships its own table. The store is found by its entry ids instead - the first id
//! (`01 00 00 00`, 4-byte aligned) marks a candidate, the block behind it has to hold ids 1..12 with twelve different
//! keys that are not text. That is what the official forever-launcher-linux.py does, and it keeps a client update
//! from breaking the start.
//!
//! Under Wine/Proton the store sits in Wine's own memory: a memfd mapping (`/memfd:wine_anonymous`, or an unnamed
//! mapping with an inode of its own), not in the anonymous heap (inode 0) it has on Windows. Launcher 1.3.8 looked
//! at inode 0 alone and so never saw it; 1.4.0/1.4.1 read every region but only recognised a store by Blizzard's
//! keys, or by the shape of the table in regions up to 32 MiB - and Wine's memfd mapping is bigger than that. So the
//! store was never found on Linux. Every writable region is scanned now, with no size limit and without a key to
//! look for, and each hit is logged with its region and distance (`key_store_at`), which tells a store that was
//! never found apart from one that was found and could not be written.
//!
//! Written is every private mapping and Wine's memfd memory (`Region::writable`): a write through a mapping of a file
//! on disk would also reach that file, but a memfd has no file behind it. On Windows the same holds for a section view
//! with no file behind it (pagefile-backed) and for a copy-on-write view; only a view of a file on disk is left alone,
//! and it is reported with that file's path.

#[cfg(not(windows))]
mod lin;
#[cfg(windows)]
mod win;

#[cfg(not(windows))]
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub use lin::{diagnose, find_client, ProcessMemory};
#[cfg(windows)]
pub use win::{find_client, resume, suspend, terminate, ProcessMemory};

use crate::i18n::{t, tf};
use memchr::memmem;
use std::collections::HashSet;
use std::time::{Duration, Instant};

const KNOWN_KEYS: [&str; 12] = [
    "9B0671C815DFF513BFD4A2B26AE1F84EC9106841B2FB620DB65F6ADE7C21AD06",
    "112451B9843C2799E4750AA3D9B9AFABF536A645B863C4ADB2078B932B354E04",
    "A6B858485748BF38BE193517AB90F8DE169EFF0989EA9360DB346A378B0FFE15",
    "50FFDEB807F8FF73A299A16000AA6575C5945BE875ADFC8795374ED3415249AC",
    "9F842D078755647C008E5FE3E12B839A981DE02A1F520CB2545CC04CD2323E0E",
    "B8CC75864D8EF461D8DD6AA7425E2C63C24D3982066B8D773A1549BFE24E05EE",
    "76BB7BBDD9F34E124A4573C3AA227E3C87CC603506697D054F6FDEC342E56EBF",
    "1FD6DD8FA0EC30D39E3F72E755B8A045BDE0F70449DC71008B767C2EAA89FB9F",
    "15D618BD7DB577BD9A8D45769C59E4FC631633BF447398A4B489B4C26FBC03AD",
    "B34EC592D2AC4993F5FFC85B15C3DA9078694051CB224345592AF7136D796C99",
    "9E91586DD4B115AB0568B21959E181F6545910BC5E2F30B8975CA09D7BC3EFCE",
    "769C824A1DADD19AEEFA420414D1732DAF44537F98AA229FC5477BCA55F9D59A",
];
const EXPECTED_FLAGS: [u8; 12] = [1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1];
const ENTRY: usize = 40;
const COUNT: usize = 12;
const BLOCK: usize = ENTRY * COUNT;
const CHUNK: usize = 8 * 1024 * 1024;
/// The first entry's id, little endian: every key store starts with it, so it is the one thing a scan can look for
/// without knowing a key, a key value or where the store is.
const FIRST_ID: [u8; 4] = [1, 0, 0, 0];
/// Pause between two passes while no store is known, and the slower one after `IDLE_AFTER`: a client whose table is
/// never recognised must not keep a core busy for the whole session. A pass is short next to the world server's wait
/// before `SMSG_ENTER_ENCRYPTED_MODE` (`Network.EnterEncryptedModeDelay`), so the store is still found in time.
const SCAN_PAUSE: Duration = Duration::from_millis(250);
const SCAN_PAUSE_IDLE: Duration = Duration::from_secs(2);
const IDLE_AFTER: Duration = Duration::from_secs(60);
/// Pause of the login pass, which only looks at the regions that are new since the last pass: the store the
/// client builds at the login sits in a region that was not there before (a new heap block, a new mapping). The world
/// server sends SMSG_ENTER_ENCRYPTED_MODE only Network.EnterEncryptedModeDelay (1.5 s) after the login, so the key
/// has to be in place well within that window.
const LOGIN_PAUSE: Duration = Duration::from_millis(50);
/// Every writable region that is not a file on disk is scanned at most this often: a store the client builds later
/// *inside* a region that was already there is only found by that pass.
const FULL_SCAN: Duration = Duration::from_secs(1);
/// How long the login pass waits for a store before strict mode gives the start up instead of a silent unpatched
/// login (see `Patcher::watch`).
const LOGIN_WINDOW: Duration = Duration::from_secs(60);

/// A region of the client process a key store can sit in.
#[derive(Clone, Debug, PartialEq)]
pub struct Region {
    pub lo: u64,
    pub hi: u64,
    /// The mapping's permissions as `launcher.log` prints them: `rw-p` (private), `rw-s` (shared) or `r--p`.
    pub perm: &'static str,
    /// The mapped file or kernel name (`/games/_forever_/Wow.exe`, `[heap]`), empty when anonymous.
    pub name: String,
    /// `true` when the mapping is backed by a file on disk (`Wow.exe`). Such a region is read in the second, slower
    /// pass only: see `scan_hot`.
    pub backed: bool,
    /// Memory with no file on disk behind it: Wine's own memory (a memfd or `/dev/shm` mapping under Proton), or on
    /// Windows a pagefile-backed section view or a copy-on-write view. It belongs to the client process and is gone when
    /// it closes, so it may be written even when mapped shared.
    pub scratch: bool,
}

impl Region {
    /// A store here may be written. A shared mapping of a file on disk is only read (the write would reach the file);
    /// Wine's own shared memory is written; an `r--p` page is never written, the kernel refuses it.
    pub fn writable(&self) -> bool {
        match self.perm {
            "rw-p" => true,
            "rw-s" => self.scratch,
            _ => false,
        }
    }

    /// `0x7f…-0x7f… rw-p /games/_forever_/Wow.exe`, for `launcher.log`.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            format!("{:#x}-{:#x} {}", self.lo, self.hi, self.perm)
        } else {
            format!("{:#x}-{:#x} {} {}", self.lo, self.hi, self.perm, self.name)
        }
    }
}

/// Access to another process's memory.
pub trait Memory {
    /// Every region a store can sit in: writable memory (file-backed ones included) and private read-only pages,
    /// which are reported but never written.
    fn regions(&self) -> Vec<Region>;
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>>;
    fn write(&self, addr: u64, data: &[u8]) -> bool;
    fn alive(&self) -> bool;
    fn pid(&self) -> u32;
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Invalid,
    Original,
    Patched,
}

pub enum Event {
    Log(String),
    /// The key is in place in every store that was found: the player can enter the realm.
    Ready,
    /// The key is in place, but a store that was found was not written (see the log line): the player sees
    /// "partly" instead of a success that is not there.
    Warning(String),
    /// The start is given up: no key store within the login window in strict mode (see `Patcher::watch`).
    Failed(String),
    Closed,
}

/// Stops the client while its store is written (Windows). On Linux the game is a Wine process and its store is
/// written without a client that could read Blizzard's key in between (see `scan_hot`), so nothing is stopped there.
#[cfg(windows)]
fn suspend_threads(pid: u32) -> usize {
    suspend(pid)
}

#[cfg(not(windows))]
fn suspend_threads(_: u32) -> usize {
    0
}

/// Runs the client again after `suspend_threads`.
#[cfg(windows)]
fn resume_threads(pid: u32) -> usize {
    resume(pid)
}

#[cfg(not(windows))]
fn resume_threads(_: u32) -> usize {
    0
}

/// One place in the client that holds the key store.
#[derive(Clone, Debug)]
struct Found {
    array: u64,
    state: State,
    /// Recognised by the shape of the table alone, because the client no longer ships the keys below.
    by_structure: bool,
    region: Region,
}

impl Found {
    /// `0x… (+0x… in 0x…-0x… rw-p /path)`, for `launcher.log`.
    fn whereabouts(&self) -> String {
        format!("{:#x} (+{:#x} in {})", self.array, self.array - self.region.lo, self.region.label())
    }
}

pub struct Patcher {
    keys: Vec<[u8; 32]>,
    new_key: [u8; 32],
    group: usize,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

/// An Ed25519 public key as it sits in the store: not zero, and not a readable string.
///
/// The test has to accept keys it has never seen, so it only rejects a block that is entirely printable text: the keys
/// of the shipped table alone have 10 to 17 printable bytes each, and a limit like "at most 8" would have thrown the
/// real table away.
fn key_shaped(key: &[u8]) -> bool {
    key.iter().any(|b| *b != 0) && !key.iter().all(|b| (0x20..0x7f).contains(b))
}

/// What `patch_all` did with the stores a scan found. `patched` holds every store that is verified to carry the
/// server's key now (read back entry by entry); `failed` holds every store that was found but not written, with the
/// reason (`write_refused`, `verify_failed`, `memory_changed`). Reporting the second list is what keeps a client that
/// silently kept Blizzard's key (`verify_failed`) from being counted as patched.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PatchReport {
    pub patched: Vec<u64>,
    pub failed: Vec<(u64, String)>,
}

impl Patcher {
    pub fn new(public_key: &str, region_group: u32) -> Result<Self, String> {
        let new_key = hex32(public_key).ok_or(t("bad_public_key"))?;
        if !(2..=12).contains(&region_group) || region_group == 9 {
            return Err(t("bad_region_group").into());
        }
        Ok(Self { keys: KNOWN_KEYS.iter().map(|k| hex32(k).unwrap()).collect(), new_key, group: region_group as usize })
    }

    /// The state of a 480-byte block, when it is the client's key store.
    ///
    /// The block has to hold twelve entries numbered 1..12, each with a key that is not zero, not text and not one of
    /// the others. Nothing else is required: the flag byte and the three padding bytes behind the key are
    /// uninitialised in the client (7f, 00 and 07 have all been seen under Proton), and comparing them against the
    /// shipped table is what made a client build with its own table unrecognisable. Ids and keys are enough - twelve
    /// different 32-byte blobs at 40-byte strides happen nowhere else.
    ///
    /// Returned with the state: `true` when the block is the store of a build the shipped keys no longer describe.
    /// The shipped table (when it still matches) says the block is known entry by entry, which only shows up in the
    /// log.
    fn state_of_block(&self, block: &[u8]) -> Option<(State, bool)> {
        if block.len() != BLOCK {
            return None;
        }
        let mut seen: HashSet<&[u8]> = HashSet::new();
        for e in 0..COUNT {
            let o = e * ENTRY;
            if u32::from_le_bytes(block[o..o + 4].try_into().unwrap()) != e as u32 + 1 {
                return None;
            }
            let key = &block[o + 4..o + 36];
            if !key_shaped(key) || !seen.insert(key) {
                return None;
            }
        }
        let at = (self.group - 1) * ENTRY + 4;
        let state = if block[at..at + 32] == self.new_key { State::Patched } else { State::Original };
        let shipped = (0..COUNT).all(|e| {
            let o = e * ENTRY;
            let key = &block[o + 4..o + 36];
            let ok = if e == self.group - 1 { key == self.keys[e] || key == self.new_key } else { key == self.keys[e] };
            // block[o + 37] is uninitialised padding: not checked
            ok && block[o + 36] == EXPECTED_FLAGS[e] && block[o + 38..o + 40] == [0, 0]
        });
        Some((state, !shipped))
    }

    /// The state of the store at `array`, read fresh from the client.
    fn state(&self, mem: &dyn Memory, array: u64) -> State {
        mem.read(array, BLOCK).and_then(|raw| self.state_of_block(&raw)).map_or(State::Invalid, |(state, _)| state)
    }

    /// One pass over every writable region.
    fn scan(&self, mem: &dyn Memory) -> Vec<Found> {
        self.scan_regions(mem, &mem.regions())
    }

    /// The pass that finds the store in the time the client gives: everything that is not mapped from a file on
    /// disk - the anonymous heap and Wine's memfd memory, which is where the store sits under Proton. Launcher 1.3.8
    /// scanned the heap alone (inode 0); under Wine that is empty, because Wine keeps the client's memory in a memfd
    /// with an inode of its own, so the store was never looked at. Regions mapped from a real file stay with the
    /// broad pass, which runs after this one had two passes to find the store.
    fn scan_hot(&self, mem: &dyn Memory) -> Vec<Found> {
        let hot: Vec<Region> = mem.regions().into_iter().filter(|r| !r.backed).collect();
        self.scan_regions(mem, &hot)
    }

    /// One pass over the given regions, smallest first: a pass that runs out of time has at least looked at the
    /// likely places.
    ///
    /// Found by the first entry's id, not by a key: the id is the only part of the table that does not change with
    /// the client build. A candidate is checked against the bytes already read - a full key store is 480 bytes, so
    /// it lies in one chunk (the chunks overlap by that much) and a hit costs no extra read.
    fn scan_regions(&self, mem: &dyn Memory, regions: &[Region]) -> Vec<Found> {
        let finder = memmem::Finder::new(&FIRST_ID);
        let mut found: Vec<Found> = Vec::new();
        let mut regions: Vec<&Region> = regions.iter().collect();
        regions.sort_by_key(|r| r.hi - r.lo);
        for region in regions {
            let (lo, hi) = (region.lo, region.hi);
            let mut off = lo;
            let mut misses = 0;
            while off < hi {
                let take = CHUNK.min((hi - off) as usize);
                let Some(buf) = mem.read(off, take) else {
                    // a hole inside the mapping: step over it, do not abandon the rest of the region
                    misses += 1;
                    if misses > 64 {
                        break;
                    }
                    off += 4096;
                    continue;
                };
                misses = 0;
                for i in finder.find_iter(&buf) {
                    if (off + i as u64) % 4 != 0 || i + BLOCK > buf.len() {
                        continue;
                    }
                    if let Some((state, by_structure)) = self.state_of_block(&buf[i..i + BLOCK]) {
                        found.push(Found { array: off + i as u64, state, by_structure, region: region.clone() });
                    }
                }
                if take < CHUNK {
                    break;
                }
                // a store can straddle two chunks
                off += (CHUNK - BLOCK) as u64;
            }
        }
        found.sort_by_key(|f| f.array);
        found.dedup_by_key(|f| f.array);
        found
    }

    fn patch(&self, mem: &dyn Memory, array: u64) -> Result<(), String> {
        let addr = array + ((self.group - 1) * ENTRY + 4) as u64;
        for _ in 0..20 {
            match mem.read(addr, 32) {
                Some(cur) if cur.len() == 32 => {
                    if cur == self.new_key {
                        return Ok(());
                    }
                    if !mem.write(addr, &self.new_key) {
                        return Err(t("write_refused").into());
                    }
                    return match mem.read(addr, 32) {
                        Some(back) if back == self.new_key => Ok(()),
                        _ => Err(t("verify_failed").into()),
                    };
                }
                _ => std::thread::sleep(Duration::from_millis(300)),
            }
        }
        Err(t("memory_changed").into())
    }

    /// Patches every store that still holds a Blizzard key and reports what happened to each one. The client can
    /// keep more than one array (a second copy of the table, or a second install in the same process); every one of
    /// them passed the table check, so writing all of them is safe and beats leaving the client without the key. A
    /// store in a mapping of a file on disk is left alone: the write would reach the file behind it. A store that
    /// was found but could not be written - refused by the mapping, or not holding the server key after the write - is
    /// reported instead of being counted as patched: the client would otherwise still send Blizzard's key.
    fn patch_all(&self, mem: &dyn Memory, stores: &[Found]) -> PatchReport {
        let mut report = PatchReport::default();
        for f in stores.iter().filter(|f| f.region.writable()) {
            if f.state == State::Patched {
                report.patched.push(f.array);
                continue;
            }
            match self.patch(mem, f.array) {
                Ok(()) => report.patched.push(f.array),
                Err(e) => report.failed.push((f.array, e)),
            }
        }
        report
    }

    /// One pass over every region, without watching: Windows calls this while the client is still suspended, so a
    /// key table the client's image already carries is replaced before its first instruction. Returns whether a
    /// store was written.
    #[cfg(windows)]
    pub fn patch_now(&self, mem: &dyn Memory) -> PatchReport {
        let stores = self.scan(mem);
        self.patch_all(mem, &stores)
    }

    /// One pass of the login window: the regions that are new since the last pass, and with `full` every writable
    /// region that is not a file on disk (a store the client builds later inside a region that was already there is
    /// only found by that pass). Every pass remembers the regions it looked at.
    fn login_scan(&self, mem: &dyn Memory, seen: &mut Vec<(u64, u64)>, full: bool) -> Vec<Found> {
        let regions = mem.regions();
        let fresh: Vec<Region> = regions
            .iter()
            .filter(|r| r.writable() && !seen.iter().any(|(lo, hi)| *lo == r.lo && *hi == r.hi))
            .cloned()
            .collect();
        *seen = regions.iter().map(|r| (r.lo, r.hi)).collect();
        let mut found = self.scan_regions(mem, &fresh);
        if full {
            found.extend(self.scan_hot(mem));
            found.sort_by_key(|f| f.array);
            found.dedup_by_key(|f| f.array);
        }
        found
    }

    /// Watches the client until it closes. `switch` may return a better process (Linux: the Wine launcher process
    /// is found before the real game process).
    /// `strict`: give the start up (with a message) when no store was found within `LOGIN_WINDOW`, instead of
    /// leaving a client that can only ever log in with Blizzard's key.
    pub fn watch(&self, mut mem: Box<dyn Memory>, mut switch: impl FnMut(&dyn Memory) -> Option<Box<dyn Memory>>,
                 strict: bool, mut emit: impl FnMut(Event)) {
        // every store patched last: re-read every pass, because the client rebuilds them at every login
        let mut stores: Vec<u64> = Vec::new();
        // a store that fails every pass is logged once, not once per scan (the loop runs up to twenty times a second)
        let mut said_failed: HashSet<u64> = HashSet::new();
        let mut last_switch = Instant::now();
        let started = Instant::now();
        let mut said_waiting = false;
        let mut said_missing = false;
        let mut said_unwritable = false;
        // the regions the login pass already looked at, and when they were scanned the last time
        let mut seen: Vec<(u64, u64)> = Vec::new();
        let mut last_full = Instant::now() - FULL_SCAN;
        let mut restores = 0u32;
        // the first patch of this session, for the summary line the UI shows when the game closes
        let mut patched_ms: Option<u64> = None;
        loop {
            if !mem.alive() {
                if let Some(other) = switch(mem.as_ref()) {
                    mem = other;
                    continue;
                }
                // the session line the UI logs ("patched in X ms, Y restores, closed after Z s")
                if let Some(ms) = patched_ms {
                    emit(Event::Log(tf("session_summary", &[&ms, &restores, &started.elapsed().as_secs()])));
                }
                // what the session did goes to session.log as one JSON line per start (see config::session_log)
                if !stores.is_empty() {
                    crate::config::session_log(&serde_json::json!({
                        "event": "closed",
                        "seconds": started.elapsed().as_secs(),
                        "stores": stores.len(),
                        "restores": restores,
                    }));
                }
                emit(Event::Closed);
                return;
            }
            if !stores.is_empty() {
                // every store is watched, not the first one: a client that rebuilt only one of two arrays must not
                // keep the other one with Blizzard's key
                let mut alive: Vec<u64> = Vec::with_capacity(stores.len());
                for array in stores.drain(..) {
                    match self.state(mem.as_ref(), array) {
                        // the client rebuilt or cleared the entry: patch it again as soon as it is back, not seconds
                        // later - the world server waits only Network.EnterEncryptedModeDelay (1.5 s) after the login
                        State::Patched => {
                            said_failed.remove(&array);
                            alive.push(array);
                        }
                        State::Original => match self.patch(mem.as_ref(), array) {
                            Ok(()) => {
                                said_failed.remove(&array);
                                emit(Event::Log(t("key_restored").into()));
                                restores += 1;
                                alive.push(array);
                            }
                            Err(e) => {
                                if said_failed.insert(array) {
                                    emit(Event::Log(tf("key_write_error", &[&e])));
                                }
                            }
                        },
                        // gone: a rebuilt client frees its old store, the next scan finds the new one
                        State::Invalid => {
                            said_failed.remove(&array);
                        }
                    }
                }
                if alive.is_empty() {
                    emit(Event::Log(t("key_store_freed").into()));
                }
                stores = alive;
                if !stores.is_empty() {
                    std::thread::sleep(SCAN_PAUSE);
                }
                continue;
            }
            if last_switch.elapsed() > Duration::from_secs(5) {
                last_switch = Instant::now();
                if let Some(other) = switch(mem.as_ref()) {
                    emit(Event::Log(tf("game_process", &[&other.pid()])));
                    mem = other;
                }
            }
            // the client builds its key store at the login, and the world server waits 1.5 s after the login
            // (Network.EnterEncryptedModeDelay) for the key: the regions that are new since the last pass are looked
            // at every 50 ms, and every writable region that is not a file on disk once a second (a store built later
            // inside a region that was already there is only found by that pass)
            let full = last_full.elapsed() >= FULL_SCAN;
            if full {
                last_full = Instant::now();
            }
            let found = self.login_scan(mem.as_ref(), &mut seen, full);
            if found.is_empty() {
                if !said_waiting {
                    emit(Event::Log(t("waiting_realm").into()));
                    said_waiting = true;
                }
                if !said_missing && full && started.elapsed() > Duration::from_secs(3) {
                    emit(Event::Log(t("key_store_missing").into()));
                    said_missing = true;
                }
                // strict: a start that never gets a key store could only log in with Blizzard's key, so it is given
                // up with a message instead of a silent unpatched login (nothing the player could do afterwards)
                if strict && started.elapsed() > LOGIN_WINDOW {
                    let message = tf("key_store_abort", &[&LOGIN_WINDOW.as_secs()]);
                    crate::config::log_line(format!("patcher: {message}"));
                    emit(Event::Failed(message));
                    return;
                }
                std::thread::sleep(if started.elapsed() > IDLE_AFTER { SCAN_PAUSE_IDLE } else { LOGIN_PAUSE });
                continue;
            }
            let (writable, unwritable): (Vec<Found>, Vec<Found>) = found.into_iter().partition(|f| f.region.writable());
            if !unwritable.is_empty() && !said_unwritable {
                for f in &unwritable {
                    let key = if f.region.perm == "r--p" { "key_store_readonly" } else { "key_store_shared" };
                    emit(Event::Log(tf(key, &[&f.whereabouts()])));
                }
                said_unwritable = true;
            }
            if writable.is_empty() {
                std::thread::sleep(LOGIN_PAUSE);
                continue;
            }
            // the client is stopped while its store is written and read back, so it cannot read Blizzard's key in
            // between, and the server's key is in place before its first login
            let pid = mem.pid();
            let suspended = suspend_threads(pid);
            let report = self.patch_all(mem.as_ref(), &writable);
            let resumed = resume_threads(pid);
            for f in writable.iter().filter(|f| report.patched.contains(&f.array)) {
                emit(Event::Log(tf("key_store_at", &[&f.whereabouts()])));
            }
            if report.patched.is_empty() {
                // a store that was found but not written is reported, not counted as patched - once per store, not
                // once per scan
                for (array, why) in &report.failed {
                    if said_failed.insert(*array) {
                        emit(Event::Log(tf("key_write_failed_at", &[&format!("{array:#x}"), why])));
                    }
                }
                let why = report.failed.first().map(|(_, e)| e.clone()).unwrap_or_default();
                emit(Event::Log(tf("key_write_retry", &[&why])));
                std::thread::sleep(LOGIN_PAUSE);
                continue;
            }
            let ms = started.elapsed().as_millis() as u64;
            patched_ms.get_or_insert(ms);
            emit(Event::Log(tf("key_store_found", &[&ms])));
            emit(Event::Log(tf("key_store_patched", &[&suspended, &resumed])));
            crate::config::session_log(&serde_json::json!({
                "event": "patched",
                "ms": ms,
                "stores": report.patched.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
                "regions": writable
                    .iter()
                    .filter(|f| report.patched.contains(&f.array))
                    .map(|f| f.region.perm)
                    .collect::<Vec<_>>(),
                "group": self.group,
            }));
            // ready only when every store that was found is written and verified: a store the client kept with
            // Blizzard's key must not be reported as patched
            if report.failed.is_empty() {
                emit(Event::Ready);
            } else {
                let (array, why) = &report.failed[0];
                emit(Event::Warning(tf("key_patch_incomplete", &[&format!("{array:#x}"), why])));
            }
            stores = report.patched;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const BASE: u64 = 0x10_0000;

    /// A fake client: byte `i` at `BASE + i`, and the regions it is made of.
    struct Heap {
        data: RefCell<Vec<u8>>,
        /// (lo, hi, private, read_only, name) as byte offsets into `data`
        regions: Vec<(usize, usize, bool, bool, &'static str)>,
    }

    fn write_store(data: &mut [u8], offset: usize, keys: &[[u8; 32]]) {
        for e in 0..COUNT {
            let o = offset + e * ENTRY;
            data[o..o + 4].copy_from_slice(&(e as u32 + 1).to_le_bytes());
            data[o + 4..o + 36].copy_from_slice(&keys[e]);
            data[o + 36] = EXPECTED_FLAGS[e];
            data[o + 37] = 0x7f; // uninitialised padding byte: not checked
        }
    }

    /// Same store, but with the flag and padding bytes the client leaves behind under Wine.
    fn write_store_with_junk_bytes(data: &mut [u8], offset: usize, keys: &[[u8; 32]], junk: u8) {
        for e in 0..COUNT {
            let o = offset + e * ENTRY;
            data[o..o + 4].copy_from_slice(&(e as u32 + 1).to_le_bytes());
            data[o + 4..o + 36].copy_from_slice(&keys[e]);
            data[o + 36..o + 40].fill(junk);
        }
    }

    impl Heap {
        fn with_stores(keys: &[[u8; 32]]) -> Self {
            let mut data = vec![0u8; 0x1000];
            for offset in [0x100usize, 0x800] {
                write_store(&mut data, offset, keys);
            }
            Self { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "")] }
        }

        /// One store at `offset`, in the given regions.
        fn with_store_in(
            keys: &[[u8; 32]],
            offset: usize,
            regions: Vec<(usize, usize, bool, bool, &'static str)>,
        ) -> Self {
            let mut data = vec![0u8; 0x1000];
            write_store(&mut data, offset, keys);
            Self { data: RefCell::new(data), regions }
        }
    }

    impl Memory for Heap {
        fn regions(&self) -> Vec<Region> {
            self.regions
                .iter()
                .map(|(lo, hi, private, read_only, name)| {
                    // the memfd Wine maps for the client, or a Windows section with no file: not on disk
                    let scratch = name.contains("memfd") || *name == "[mapped]";
                    Region {
                        lo: BASE + *lo as u64,
                        hi: BASE + *hi as u64,
                        perm: if *read_only {
                            "r--p"
                        } else if *private {
                            "rw-p"
                        } else {
                            "rw-s"
                        },
                        name: name.to_string(),
                        backed: name.starts_with('/') && !scratch,
                        scratch,
                    }
                })
                .collect()
        }

        fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
            let data = self.data.borrow();
            let start = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            if start >= data.len() {
                return None;
            }
            Some(data[start..(start + len).min(data.len())].to_vec())
        }

        fn write(&self, addr: u64, bytes: &[u8]) -> bool {
            let mut data = self.data.borrow_mut();
            let Ok(start) = usize::try_from(addr - BASE) else { return false; };
            let end = start + bytes.len();
            if end > data.len() {
                return false;
            }
            data[start..end].copy_from_slice(bytes);
            true
        }

        fn alive(&self) -> bool {
            true
        }

        fn pid(&self) -> u32 {
            1
        }
    }

    fn patcher(key_byte: &str) -> Patcher {
        Patcher::new(&key_byte.repeat(32), 8).unwrap()
    }

    fn shipped_keys() -> Vec<[u8; 32]> {
        KNOWN_KEYS.iter().map(|k| hex32(k).unwrap()).collect()
    }

    fn new_keys(first: u8) -> Vec<[u8; 32]> {
        (0..COUNT).map(|e| [first.wrapping_add(e as u8); 32]).collect()
    }

    #[test]
    fn patches_every_store_the_shipped_table_finds() {
        let p = patcher("AB");
        let heap = Heap::with_stores(&shipped_keys());
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores.iter().all(|f| !f.by_structure), "{stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched, vec![BASE + 0x100, BASE + 0x800], "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");

        let after = p.scan(&heap);
        assert_eq!(after.len(), 2, "{after:?}");
        assert!(after.iter().all(|f| f.state == State::Patched), "{after:?}");
    }

    #[test]
    fn finds_a_table_the_client_ships_itself() {
        // build 71139 no longer ships Blizzard's keys: only the ids of the table are known
        let p = patcher("CD");
        let heap = Heap::with_stores(&new_keys(1));

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores.iter().all(|f| f.by_structure), "{stores:?}");
        assert!(stores.iter().all(|f| f.state == State::Original), "{stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 2, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        let after = p.scan(&heap);
        assert!(after.iter().all(|f| f.state == State::Patched), "{after:?}");
    }

    #[test]
    fn finds_a_table_whose_flag_and_padding_bytes_are_junk() {
        // under Wine the bytes behind the key are whatever was in the memory before: the table must not be
        // rejected because of them
        let p = patcher("CD");
        let mut data = vec![0u8; 0x1000];
        write_store_with_junk_bytes(&mut data, 0x100, &new_keys(0x80), 0x07);
        let heap = Heap { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "")] };

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].state, State::Original, "{stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan(&heap)[0].state, State::Patched);
    }

    #[test]
    fn one_pass_finds_an_old_copy_and_the_live_table() {
        // a leftover copy of an older table (the shipped keys) next to the one the current client build ships: both
        // are found in the same pass
        let p = patcher("EF");
        let keys = new_keys(0x80);
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &shipped_keys());
        write_store(&mut data, 0x800, &keys);
        let heap = Heap { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "")] };

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(!stores[0].by_structure && stores[0].array == BASE + 0x100, "{stores:?}");
        assert!(stores[1].by_structure && stores[1].array == BASE + 0x800, "{stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 2, "{report:?}");
        let after = p.scan(&heap);
        assert!(after.iter().all(|f| f.state == State::Patched), "{after:?}");
    }

    #[test]
    fn the_fast_pass_finds_a_store_on_the_heap() {
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "")]);
        assert_eq!(p.scan_hot(&heap).len(), 1);
    }

    #[test]
    fn the_fast_pass_skips_a_mapping_of_a_file_on_disk() {
        // the client's own data section: read by the broad pass, not by the fast one
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "/games/_forever_/Wow.exe")]);
        assert!(p.scan_hot(&heap).is_empty(), "the fast pass must stay off file-backed mappings");
        assert_eq!(p.scan(&heap).len(), 1);
    }

    #[test]
    fn scans_a_file_backed_region_too() {
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "/games/_forever_/Wow.exe")]);
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].region.name, "/games/_forever_/Wow.exe", "{stores:?}");
        assert!(stores[0].whereabouts().contains("rw-p /games/_forever_/Wow.exe"), "{}", stores[0].whereabouts());

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan(&heap)[0].state, State::Patched);
    }

    #[test]
    fn finds_and_patches_the_store_in_wines_memfd_mapping() {
        // the case this launcher never handled on Linux: under Proton the store sits in Wine's memfd mapping - no
        // inode 0, so not the heap, and out of reach of a scan that only knows Blizzard's keys
        let p = patcher("CD");
        let heap = Heap::with_store_in(
            &new_keys(0x80),
            0x100,
            vec![(0, 0x1000, false, false, "/memfd:wine_anonymous (deleted)")],
        );

        let stores = p.scan_hot(&heap);
        assert_eq!(stores.len(), 1, "the fast pass has to read Wine's own memory: {stores:?}");
        assert!(stores[0].region.writable(), "Wine's memfd may be written: {stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan_hot(&heap)[0].state, State::Patched);
    }

    #[test]
    fn a_shared_mapping_of_a_file_is_read_but_not_written() {
        // 0x0..0x900 private, 0x900..0x1000 shared and mapped from a file on disk: writing there would change it
        let p = patcher("9A");
        let heap = Heap::with_store_in(
            &new_keys(0x80),
            0x980,
            vec![
                (0, 0x900, true, false, "[heap]"),
                (0x900, 0x1000, false, false, "/games/_forever_/Wow.exe"),
            ],
        );

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].region.perm, "rw-s", "{stores:?}");
        assert!(!stores[0].region.writable(), "{stores:?}");
        assert!(stores[0].whereabouts().contains("rw-s "), "{}", stores[0].whereabouts());

        let report = p.patch_all(&heap, &stores);
        assert!(report.patched.is_empty(), "nothing to write: {report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        let after = p.scan(&heap);
        assert_eq!(after[0].state, State::Original, "the file-backed mapping must stay untouched");
    }

    #[test]
    fn a_section_without_a_file_behind_it_is_written() {
        // Windows: the client's table in a pagefile-backed section view (`rw-s`, no file behind it). Launcher 1.4.5
        // reported it and patched only the private copies, which the client then put back to Blizzard's key.
        let p = patcher("9A");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, false, false, "[mapped]")]);

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].region.perm, "rw-s", "{stores:?}");
        assert!(stores[0].region.writable(), "a section with no file may be written: {stores:?}");

        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan(&heap)[0].state, State::Patched);
    }

    #[test]
    fn a_read_only_page_is_reported_but_not_written() {
        // an r--p page on Linux: the store is found and reported, but every write to it is refused
        let p = patcher("9A");
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        let heap = Heap {
            data: RefCell::new(data),
            regions: vec![(0, 0x1000, true, true, "/games/_forever_/Wow.exe")],
        };

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].region.perm, "r--p", "{stores:?}");
        assert!(!stores[0].region.writable(), "{stores:?}");
        assert!(stores[0].whereabouts().contains("r--p "), "{}", stores[0].whereabouts());

        let report = p.patch_all(&heap, &stores);
        assert!(report.patched.is_empty(), "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan(&heap)[0].state, State::Original);
    }

    #[test]
    fn finds_the_store_in_a_mapping_larger_than_the_old_size_limit() {
        // Wine's memfd mapping for the client is far bigger than the 32 MiB the shape check used to stop at
        let p = patcher("CD");
        let size = 40 * 1024 * 1024;
        let offset = size - 0x1000;
        let mut data = vec![0u8; size];
        write_store(&mut data, offset, &new_keys(0x80));
        let heap = Heap {
            data: RefCell::new(data),
            regions: vec![(0, size, false, false, "/memfd:wine_anonymous (deleted)")],
        };

        let stores = p.scan_hot(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].array, BASE + offset as u64, "{stores:?}");
        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert_eq!(p.scan_hot(&heap)[0].state, State::Patched);
    }

    #[test]
    fn a_block_that_only_has_the_first_id_is_not_a_store() {
        // a heap full of the number 1: the marker alone must never be taken for the table
        let p = patcher("CD");
        let data: Vec<u8> = 1u32.to_le_bytes().repeat(0x1000 / 4);
        let heap = Heap { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "")] };
        assert!(p.scan(&heap).is_empty());
    }

    #[test]
    fn the_login_pass_finds_a_store_the_client_builds_later() {
        // the client maps a new region at the login and builds its store there: the 50 ms pass on new regions
        // finds it, the pass right after does not look at it again, the full pass (once a second) does
        let p = patcher("CD");
        let mut heap = Heap { data: RefCell::new(vec![0u8; 0x1000]), regions: vec![(0, 0x1000, true, false, "")] };
        let mut seen = Vec::new();
        assert!(p.login_scan(&heap, &mut seen, false).is_empty());
        {
            let mut data = heap.data.borrow_mut();
            data.resize(0x2000, 0);
            write_store(&mut data, 0x1000, &new_keys(0x80));
        }
        heap.regions.push((0x1000, 0x2000, true, false, ""));
        let found = p.login_scan(&heap, &mut seen, false);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].array, BASE + 0x1000);
        // already looked at: the next 50 ms pass does not see it, the full pass still does
        assert!(p.login_scan(&heap, &mut seen, false).is_empty());
        assert_eq!(p.login_scan(&heap, &mut seen, true).len(), 1);
    }

    #[test]
    fn a_store_found_in_a_late_region_is_patched_within_100_ms() {
        let p = patcher("CD");
        let mut heap = Heap { data: RefCell::new(vec![0u8; 0x1000]), regions: vec![(0, 0x1000, true, false, "")] };
        let mut seen = Vec::new();
        assert!(p.login_scan(&heap, &mut seen, false).is_empty());
        {
            let mut data = heap.data.borrow_mut();
            data.resize(0x2000, 0);
            write_store(&mut data, 0x1000, &new_keys(0x80));
        }
        heap.regions.push((0x1000, 0x2000, true, false, ""));
        let found = p.login_scan(&heap, &mut seen, false);
        let started = Instant::now();
        let report = p.patch_all(&heap, &found);
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(started.elapsed() < Duration::from_millis(100), "{:?}", started.elapsed());
    }

    #[test]
    fn a_store_the_client_puts_back_is_patched_again() {
        let p = patcher("CD");
        let heap = Heap::with_stores(&shipped_keys());
        let stores = p.scan(&heap);
        assert!(p.patch_all(&heap, &stores).failed.is_empty());
        // the client rebuilds its table with Blizzard's key ("server key put back" in launcher.log)
        {
            let mut data = heap.data.borrow_mut();
            write_store(&mut data, 0x100, &shipped_keys());
            write_store(&mut data, 0x800, &shipped_keys());
        }
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores.iter().all(|f| f.state == State::Original), "{stores:?}");
        let report = p.patch_all(&heap, &stores);
        assert_eq!(report.patched.len(), 2, "{report:?}");
        assert!(p.scan(&heap).iter().all(|f| f.state == State::Patched));
    }

    #[test]
    fn a_store_that_cannot_be_written_is_reported() {
        // a client that refuses every write: the store is found, but it must not be counted as patched
        struct Refusing(Heap);
        impl Memory for Refusing {
            fn regions(&self) -> Vec<Region> {
                self.0.regions()
            }
            fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
                self.0.read(addr, len)
            }
            fn write(&self, _: u64, _: &[u8]) -> bool {
                false
            }
            fn alive(&self) -> bool {
                true
            }
            fn pid(&self) -> u32 {
                1
            }
        }
        let p = patcher("CD");
        let heap = Refusing(Heap::with_stores(&shipped_keys()));
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        let report = p.patch_all(&heap, &stores);
        assert!(report.patched.is_empty(), "{report:?}");
        assert_eq!(report.failed.len(), 2, "{report:?}");
    }
}

/// Runs only in the Windows smoke job (`FOREVER_LIVE_TESTS=1`): the strict rule gives a start up with a message
/// when no key store turned up within the real 60 s login window, instead of a silent unpatched login.
#[cfg(all(test, windows))]
mod live {
    use super::*;

    /// A client without any key store: no writable region at all.
    struct Empty;

    impl Memory for Empty {
        fn regions(&self) -> Vec<Region> {
            Vec::new()
        }
        fn read(&self, _: u64, _: usize) -> Option<Vec<u8>> {
            None
        }
        fn write(&self, _: u64, _: &[u8]) -> bool {
            false
        }
        fn alive(&self) -> bool {
            true
        }
        fn pid(&self) -> u32 {
            1
        }
    }

    #[test]
    fn strict_gives_up_after_the_login_window() {
        if std::env::var_os("FOREVER_LIVE_TESTS").is_none() {
            return;
        }
        let patcher = Patcher::new(crate::config::STOCK_PUBLIC_KEY, 8).unwrap();
        let started = std::time::Instant::now();
        let mut failed = None;
        let mut log = Vec::new();
        patcher.watch(Box::new(Empty), |_| None, true, |e| match e {
            Event::Failed(m) => failed = Some(m),
            Event::Log(l) => log.push(l),
            _ => {}
        });
        let seconds = started.elapsed().as_secs();
        println!("smoke strict: gave the start up after {seconds} s: {failed:?}");
        for line in &log {
            println!("smoke strict log: {line}");
        }
        let message = failed.expect("strict did not give the start up");
        assert!(message.contains("60"), "{message}");
        assert!((59..=90).contains(&seconds), "{seconds} s");
    }
}
