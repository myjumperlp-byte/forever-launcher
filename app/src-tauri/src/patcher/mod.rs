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
use std::sync::Mutex;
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
/// server sends SMSG_ENTER_ENCRYPTED_MODE only Network.EnterEncryptedModeDelay (6000 ms, see
/// `SERVER_ENTER_ENCRYPTED_DELAY_MS`) after the login, so the key has to be in place well within that window.
const LOGIN_PAUSE: Duration = Duration::from_millis(50);
/// Every writable region that is not a file on disk is scanned at most this often: a store the client builds later
/// *inside* a region that was already there is only found by that pass.
const FULL_SCAN: Duration = Duration::from_secs(1);
/// How long the login pass waits for a store before strict mode gives the start up instead of a silent unpatched
/// login (see `Patcher::watch`).
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
/// The world server's wait before it sends `SMSG_ENTER_ENCRYPTED_MODE`: `worldserver.conf` says 10000 ms, but the
/// start log loads `worldserver.conf.d/zzz-local.conf` after it, where it is 6000 ms - that is the value in effect.
const SERVER_ENTER_ENCRYPTED_DELAY_MS: u64 = 6000;
/// How often one store is read, written and read back, and the pause between two attempts. Three tries 100 ms apart
/// keep one store well under half a second, far inside the server's 6000 ms.
const PATCH_ATTEMPTS: u32 = 3;
const PATCH_RETRY: Duration = Duration::from_millis(100);
/// The budget of one `patch_all` call, not of one store: once it is used up the stores left are reported as
/// `budget_exhausted` instead of holding the suspended client for seconds.
const PATCH_BUDGET: Duration = Duration::from_millis(2000);
/// Windows sections with no file behind them are only reported, not written: launcher 1.4.6 wrote them, and a crash
/// after such a start correlates with it without proving it (see `BERICHT-Launcher-1.4.0-bis-1.4.8-2026-12-06.md`,
/// crash 2). The A/B build can flip this to `true`. Wine's memfd mapping on Linux is not a Windows section and is
/// written as before.
pub(crate) const WRITE_SHARED_SECTION: bool = false;
/// The one reason that is policy, not a failure: a section without a file behind it. `unwritable_reason` returns it
/// and `Region::report_only` compares against it, so the two cannot drift apart.
const REPORT_ONLY_REASON: &str = "shared_section_report_only";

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

    /// Why a store here is not written: the value `PatchReport::unwritable` or `report_only` and the UI show next to
    /// the address, so a start says *why* it is incomplete instead of only that it is.
    pub fn unwritable_reason(&self) -> &'static str {
        match (self.perm, self.scratch, self.name.as_str()) {
            ("r--p", _, _) => "read_only",
            ("rw-s", false, "[mapped]") => REPORT_ONLY_REASON,
            ("rw-s", false, _) => "shared_file",
            _ => "not_writable",
        }
    }

    /// Whether the policy leaves this store alone on purpose (`shared_section_report_only`): a section without a file
    /// behind it is the one 1.4.6 wrote before the crash (report 11.4, 14). Reported, not written - and not a failure,
    /// so it must not hold `Ready` back.
    pub fn report_only(&self) -> bool {
        self.unwritable_reason() == REPORT_ONLY_REASON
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

/// Where the memory of a committed, writable Windows region comes from. Free of the Windows constant names, so the
/// classification the section policy depends on is compiled and tested on every host.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum SectionKind {
    /// The client's own image (`MEM_IMAGE`): `rw-p`, written.
    Image,
    /// A section view (`MEM_MAPPED`): written only when the write stays inside the client.
    Section,
    /// Private memory (`MEM_PRIVATE`): `rw-p`, written.
    Private,
}

/// `perm`, `name`, `backed` and `scratch` of one committed, writable Windows region, as the rest of the patcher reads
/// them. `path` is the file behind a section view, `None` for pagefile-backed memory.
///
/// A section with no file behind it is report-only (see `WRITE_SHARED_SECTION`); a copy-on-write view keeps its write
/// inside the client and stays writable. Tested here instead of in `win.rs`, so the policy is covered on every host.
#[cfg(any(windows, test))]
fn classify(kind: SectionKind, copy_on_write: bool, path: Option<String>) -> (&'static str, String, bool, bool) {
    match kind {
        SectionKind::Image => ("rw-p", "[image]".to_string(), false, false),
        SectionKind::Section => match path {
            Some(path) if !copy_on_write => ("rw-s", path, true, false),
            Some(path) => ("rw-s", path, false, true),
            None => ("rw-s", "[mapped]".to_string(), false, WRITE_SHARED_SECTION),
        },
        SectionKind::Private => ("rw-p", String::new(), false, false),
    }
}

/// Access to another process's memory.
pub trait Memory {
    /// Every region a store can sit in: writable memory (file-backed ones included) and private read-only pages,
    /// which are reported but never written.
    fn regions(&self) -> Vec<Region>;
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>>;
    fn write(&self, addr: u64, data: &[u8]) -> bool;
    /// Gives up the right to write for the rest of the session. Windows closes the handle that carries
    /// `PROCESS_VM_WRITE` and opens a read-only one; a platform with no long-lived handle has nothing to do. The
    /// watcher calls this once the login window is over, so no later write can reach the running client.
    fn close_write(&mut self) {}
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
    /// A store that was found was not written (see the log line): the player sees "partly" instead of a success
    /// that is not there. `Ready` follows once every store the passes find is written and read back.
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

/// Whether `patch` stops the client itself. `lib.rs` starts the game suspended, writes the key table it ships and
/// resumes it (`AlreadySuspended`); `watch` only stops it around the write and read-back, so the client runs again
/// between two attempts and between two stores.
#[derive(Clone, Copy, PartialEq, Debug)]
enum PatchMode {
    AlreadySuspended,
    SuspendPerWrite,
}

/// Stops the client for the write and starts it again on every path out of `patch`, an early `return` included: the
/// game must never be left frozen because a write was refused or ran out of budget.
struct SuspendGuard {
    pid: u32,
    stopped: bool,
    suspended: usize,
    resumed: usize,
}

impl SuspendGuard {
    fn new(pid: u32, mode: PatchMode) -> Self {
        let stopped = mode == PatchMode::SuspendPerWrite;
        let suspended = if stopped { suspend_threads(pid) } else { 0 };
        Self { pid, stopped, suspended, resumed: 0 }
    }

    fn resume(&mut self) {
        if self.stopped {
            self.resumed = resume_threads(self.pid);
            self.stopped = false;
        }
    }
}

impl Drop for SuspendGuard {
    fn drop(&mut self) {
        self.resume();
    }
}

/// What one `Patcher::patch` did: the counters go to `launcher.log` and `session.log`, so a slow or failing patch can
/// be told from a scan that did not find the store.
struct PatchOutcome {
    attempts: u32,
    suspended: usize,
    resumed: usize,
    suspend_ms: u64,
    result: Result<(), String>,
}

impl PatchOutcome {
    fn new() -> Self {
        // no attempt at all (a store that is already patched) is not an error
        Self { attempts: 0, suspended: 0, resumed: 0, suspend_ms: 0, result: Err(t("memory_changed").into()) }
    }
}

/// What one pass over the found stores does next, from the report alone. `Ready` is not decided here: it is
/// `PatchReport::complete()` alone, so a store the mapping does not allow to write can never end as a success.
#[derive(Debug, PartialEq)]
enum Next {
    /// Log the pass and watch what is written now (`Ready` if the report is complete).
    Continue,
    /// A write was refused: report it and try again on the next pass.
    Retry,
    /// `strict`, the login window is over, and every store found is one the mapping does not allow to write.
    GiveUp,
}

/// Pause before the next login pass: 50 ms while the client is still starting, the slow one after `IDLE_AFTER`, so
/// a client that never builds a store does not keep a core busy for the rest of the session.
fn login_pause(started: Instant) -> Duration {
    if started.elapsed() > IDLE_AFTER {
        SCAN_PAUSE_IDLE
    } else {
        LOGIN_PAUSE
    }
}

fn next_step(report: &PatchReport, strict: bool, elapsed: Duration, found: usize) -> Next {
    // a patched store is not a write: the pass carries on and only `complete()` may call it a success
    if !report.patched.is_empty() {
        return Next::Continue;
    }
    // every store the pass found is one that cannot be written (nothing was refused and nothing written). A store the
    // policy leaves alone counts here too: a start whose only store is report-only can never be `Ready`, so strict
    // still gives it up instead of scanning for the rest of the session
    let unwritten = report.unwritable.len() + report.report_only.len();
    let all_unwritable = unwritten > 0 && unwritten == found;
    if strict && all_unwritable && elapsed > LOGIN_WINDOW {
        return Next::GiveUp;
    }
    // a store that cannot be written is in `failed` too, but it is no refused write: retrying it could never
    // succeed, so only the remaining entries ask for a retry
    let refused = report.failed.iter().any(|(array, _)| {
        !report.unwritable.iter().any(|u| u.array == *array)
            && !report.report_only.iter().any(|u| u.array == *array)
    });
    if refused {
        Next::Retry
    } else {
        Next::Continue
    }
}

/// One place in the client that holds the key store. Whether the table was recognised by its shape alone
/// (`state_of_block`'s second value) is only of interest to the tests, so it is not carried here.
#[derive(Clone, Debug)]
struct Found {
    array: u64,
    state: State,
    region: Region,
}

impl Found {
    /// `0x… (+0x… in 0x…-0x… rw-p /path)`, for `launcher.log`.
    fn whereabouts(&self) -> String {
        format!("{:#x} (+{:#x} in {})", self.array, self.array - self.region.lo, self.region.label())
    }
}

/// A store `patch_now` wrote while the client was still suspended, with the 480 bytes that were there before the
/// write: the template a table the client rebuilds at the login may have been copied from (`rebuild_dump`).
#[derive(Clone, Debug)]
struct Prestart {
    pid: u32,
    array: u64,
    region: Region,
    before: Vec<u8>,
}

pub struct Patcher {
    keys: Vec<[u8; 32]>,
    new_key: [u8; 32],
    group: usize,
    /// The stores `patch_now` patched before the start, for the rebuild dump. Empty unless `FOREVER_DUMP_STORES` is
    /// set, and emptied on every start, so it never grows across sessions.
    prestart: Mutex<Vec<Prestart>>,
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

/// A store this session patched no longer carries the server key: what it holds now, its region and the image copy
/// `patch_now` patched before the start go to `store-dump.log` (Experiment 1 in
/// `BERICHT-Launcher-1.4.0-bis-1.4.8-2026-12-06.md`). On by default in this test build - it is the one thing the next
/// crash report cannot do without - and costs two 480-byte reads and a file write per rebuilt store.
/// `FOREVER_DUMP_STORES=0` turns it off.
fn dump_stores() -> bool {
    std::env::var_os("FOREVER_DUMP_STORES").map_or(true, |v| v != "0")
}

/// How many rebuilds one session dumps: a store the client resets on every pass would otherwise write a file of
/// megabyte size at the pass rate.
const DUMP_LIMIT: u32 = 8;

/// What this test build does: it patches before the login and then never writes into the client again. The reported
/// crash follows the re-patch by seconds (report 11.6), so the re-patch is off - in V3 with no switch at all, because
/// a variable left over from the earlier A/B selected the other arm and made a test run look like a failure of the
/// test. The first patch is unchanged.
const WRITEBACK_DEFAULT: bool = false;

/// The build tag `launcher.log` and `session.log` carry: `v1.4.12` is the stable build and every test build alike, so
/// the tag is the only thing a copied log (or a screenshot) can be sorted by.
const BUILD_TAG: &str = "test4";

/// The re-patch of a store the client sets back after the login. No value turns it on: the switch only ever removes
/// writes, and this build removed them for good.
fn writeback_enabled(_value: Option<&str>) -> bool {
    WRITEBACK_DEFAULT
}

/// `FOREVER_WRITEBACK` was set (and is not `0`): said once per start, so nobody believes the variable still selects
/// the 1.4.12 behaviour.
fn writeback_asked_for(value: Option<&str>) -> bool {
    value.is_some_and(|v| v != "0")
}

/// `480` bytes as 30 lines of `0000  01 02 …  |................|`, for `store-dump.log`.
fn hex_block(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4);
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", i * 16));
        for b in chunk {
            out.push_str(&format!("{:02x} ", *b));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        out.extend(chunk.iter().map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' }));
        out.push_str("|\n");
    }
    out
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

/// `0x…` of the first byte that differs, `-` when both blocks are equal.
fn first_difference(a: &[u8], b: &[u8]) -> String {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(i) => format!("{i:#x}"),
        None if a.len() == b.len() => "-".to_string(),
        None => format!("{:#x} (length)", a.len().min(b.len())),
    }
}

/// A store that was found and not written, with the reason (`read_only`, `shared_file`,
/// `shared_section_report_only`, `not_writable`) and its region, so the log and the UI can say why.
#[derive(Clone, Debug, PartialEq)]
pub struct Unpatched {
    pub array: u64,
    pub reason: String,
    pub region: String,
}

/// What `patch_all` did with the stores a scan found. `patched` holds every store that is verified to carry the
/// server's key now (read back entry by entry); `failed` holds every store that was found but not written, with the
/// reason (`write_refused`, `verify_failed`, `memory_changed`, `budget_exhausted`); `unwritable` holds every store the
/// mapping does not allow to write. Reporting the last two lists is what keeps a client that silently kept
/// Blizzard's key, or kept it in a store we never wrote, from being counted as patched. `report_only` holds the stores
/// the policy leaves alone: found and named, neither a success nor a failure.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PatchReport {
    pub patched: Vec<u64>,
    pub failed: Vec<(u64, String)>,
    pub unwritable: Vec<Unpatched>,
    /// A store in a section without a file behind it (`shared_section_report_only`): the launcher would have written it
    /// if the policy allowed it, so it is kept apart from `unwritable` and does not block `Ready` (report 14: 1.4.9
    /// never reached `Ready` because every start found one).
    pub report_only: Vec<Unpatched>,
    /// Stores this pass actually wrote (a store that was already patched is not written again): the watcher logs a
    /// patch event only when this is not zero, so a store it may not write does not write a line every pass.
    pub written: u32,
    /// Read/write attempts over all stores, and how long `patch_all` took.
    pub attempts: u32,
    pub elapsed_ms: u64,
    pub suspended: usize,
    pub resumed: usize,
    pub suspend_ms: u64,
}

impl PatchReport {
    /// The one condition for `Event::Ready`: this pass found stores and every one of them that could be written is
    /// written and read back. `patched` alone is not enough - a store the mapping does not allow to write
    /// (`unwritable`), or one that kept Blizzard's key (`failed`), must never look like a finished patch. A store the
    /// policy leaves alone (`report_only`) is no failure: it is named in the log and the session file, but it does not
    /// hold `Ready` back.
    pub fn complete(&self) -> bool {
        !self.patched.is_empty() && self.failed.is_empty() && self.unwritable.is_empty()
    }
}

impl Patcher {
    pub fn new(public_key: &str, region_group: u32) -> Result<Self, String> {
        let new_key = hex32(public_key).ok_or(t("bad_public_key"))?;
        if !(2..=12).contains(&region_group) || region_group == 9 {
            return Err(t("bad_region_group").into());
        }
        Ok(Self {
            keys: KNOWN_KEYS.iter().map(|k| hex32(k).unwrap()).collect(),
            new_key,
            group: region_group as usize,
            prestart: Mutex::new(Vec::new()),
        })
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

    /// Whether the block at `array` is still the table the client ships itself, entry by entry, or memory that only
    /// looks like one. `state_of_block`'s second value is `true` for a build whose keys the shipped ones no longer
    /// describe, so it is inverted here: this is the question the log has to answer before a re-patch is trusted.
    /// `None`: the block is no longer a key store at all.
    fn shipped_at(&self, mem: &dyn Memory, array: u64) -> Option<bool> {
        mem.read(array, BLOCK)
            .and_then(|raw| self.state_of_block(&raw))
            .map(|(_, other)| !other)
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
                    if let Some((state, _)) = self.state_of_block(&buf[i..i + BLOCK]) {
                        found.push(Found { array: off + i as u64, state, region: region.clone() });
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

    /// Writes the server's key into one store: read, write, read back, at most `PATCH_ATTEMPTS` times and never past
    /// `deadline`. The client is stopped only for the write (`SuspendPerWrite`); `patch_now` passes `AlreadySuspended`,
    /// because `lib.rs` stopped the client before its first instruction and starts it again afterwards. Twenty tries at
    /// 300 ms (up to 6 s under a suspended client) is what this replaces.
    fn patch(&self, mem: &dyn Memory, array: u64, mode: PatchMode, deadline: Instant) -> PatchOutcome {
        let addr = array + ((self.group - 1) * ENTRY + 4) as u64;
        let mut out = PatchOutcome::new();
        for attempt in 0..PATCH_ATTEMPTS {
            if attempt > 0 {
                if Instant::now() >= deadline {
                    out.result = Err(t("budget_exhausted").into());
                    return out;
                }
                std::thread::sleep(PATCH_RETRY);
            }
            out.attempts += 1;
            let Some(cur) = mem.read(addr, 32).filter(|c| c.len() == 32) else { continue };
            if cur == self.new_key {
                out.result = Ok(());
                return out;
            }
            if Instant::now() >= deadline {
                out.result = Err(t("budget_exhausted").into());
                return out;
            }
            let started = Instant::now();
            let mut guard = SuspendGuard::new(mem.pid(), mode);
            let written = mem.write(addr, &self.new_key);
            let back = if written { mem.read(addr, 32) } else { None };
            guard.resume();
            out.suspend_ms += started.elapsed().as_millis() as u64;
            out.suspended += guard.suspended;
            out.resumed += guard.resumed;
            if !written {
                out.result = Err(t("write_refused").into());
                return out;
            }
            if back.as_deref() == Some(&self.new_key[..]) {
                out.result = Ok(());
                return out;
            }
            // the client put its own key back between write and read-back: try again, the next attempt is the last
            out.result = Err(t("verify_failed").into());
        }
        out
    }

    /// Patches every store that still holds a Blizzard key and reports what happened to each one. The client can
    /// keep more than one array (a second copy of the table, or a second install in the same process); every one of
    /// them passed the table check, so writing all of them is safe and beats leaving the client without the key. A
    /// store in a mapping of a file on disk is left alone: the write would reach the file behind it. A store that
    /// was found but could not be written - refused by the mapping, or not holding the server key after the write - is
    /// reported instead of being counted as patched: the client would otherwise still send Blizzard's key. Stores the
    /// mapping does not allow to write are reported too, with the reason: `unwritable` when it is a failure
    /// (`read_only`, `shared_file`, `not_writable`), `report_only` when the policy leaves it alone
    /// (`shared_section_report_only`). A store that already carries the key is patched wherever it sits - the scan
    /// verified it entry by entry - and only a store without the key that cannot be written is reported.
    fn patch_all(&self, mem: &dyn Memory, stores: &[Found], mode: PatchMode) -> PatchReport {
        let started = Instant::now();
        let deadline = started + PATCH_BUDGET;
        let mut report = PatchReport::default();
        for f in stores {
            // the key is already where it belongs: the scan verified the table entry by entry, so there is nothing to
            // write - and this has to be decided before the region, or a report-only section holding the key would be
            // reported as incomplete and hold `Ready` back while nothing is missing
            if f.state == State::Patched {
                report.patched.push(f.array);
                continue;
            }
            // a store the mapping does not allow to write is reported, not filtered away: it is found, so leaving it
            // out of the report is what let `Ready` stand for a client that kept Blizzard's key there
            if !f.region.writable() {
                let entry = Unpatched {
                    array: f.array,
                    reason: f.region.unwritable_reason().into(),
                    region: f.region.label(),
                };
                // a store that does not carry the key yet is named, not counted as a failure when the policy leaves it
                // alone: `complete()` decides on `unwritable` alone, so the report-only section cannot hold `Ready`
                // back (a store that already carries the key was taken above)
                if f.region.report_only() {
                    report.report_only.push(entry);
                } else {
                    // named in `failed` as well: "found and not written" is the fact a caller must not miss - in
                    // 1.4.8 such a store was in neither list, so `Ready` stood for a client that kept Blizzard's key.
                    // `next_step` and the watcher keep the entry out of the retry and out of the "write refused"
                    // line: a retry could never succeed here
                    report.failed.push((entry.array, entry.reason.clone()));
                    report.unwritable.push(entry);
                }
                continue;
            }
            // the budget belongs to this call: the stores left are named, not written after the deadline
            if Instant::now() >= deadline {
                report.failed.push((f.array, t("budget_exhausted").into()));
                continue;
            }
            let out = self.patch(mem, f.array, mode, deadline);
            report.attempts += out.attempts;
            report.suspended += out.suspended;
            report.resumed += out.resumed;
            report.suspend_ms += out.suspend_ms;
            match out.result {
                Ok(()) => {
                    report.patched.push(f.array);
                    report.written += 1;
                }
                Err(e) => report.failed.push((f.array, e)),
            }
        }
        report.elapsed_ms = started.elapsed().as_millis() as u64;
        report
    }

    /// One pass over every region, without watching: Windows calls this while the client is still suspended, so a
    /// key table the client's image already carries is replaced before its first instruction. No store in the image
    /// is a normal start (the client builds its table at the login), so an empty report is not an error - `lib.rs`
    /// warns about `failed` and `unwritable` only.
    /// `test` as well as `windows`: the pass `lib.rs` runs on a suspended client is compiled (and its call into
    /// `keep_prestart` checked) on every host, not only in the Windows build.
    #[cfg(any(windows, test))]
    pub fn patch_now(&self, mem: &dyn Memory) -> PatchReport {
        let stores = self.scan(mem);
        // Experiment 1: keep what is there now, before the write
        if dump_stores() {
            self.keep_prestart(mem, &stores);
        }
        self.patch_all(mem, &stores, PatchMode::AlreadySuspended)
    }

    /// Keep what is in the stores `patch_now` is about to write, for `rebuild_dump`: only a store this pass writes (one
    /// that already carries our key has no "before our write"), and a new start does not keep the previous list.
    /// `test` as well as `windows`, so the recording is compiled and tested on every host.
    #[cfg(any(windows, test))]
    fn keep_prestart(&self, mem: &dyn Memory, stores: &[Found]) {
        let mut kept = self.prestart.lock().unwrap_or_else(|e| e.into_inner());
        kept.clear();
        for f in stores.iter().filter(|f| f.region.writable() && f.state == State::Original) {
            if let Some(before) = mem.read(f.array, BLOCK) {
                kept.push(Prestart { pid: mem.pid(), array: f.array, region: f.region.clone(), before });
            }
        }
    }

    /// Experiment 1 (`FOREVER_DUMP_STORES`): the store at `array`, which this session patched, reads Blizzard's key
    /// again. The text has what it holds now, the region it sits in, the image copy `patch_now` patched before the
    /// start and the two comparisons the experiment asks for: does the rebuild hold the shipped bytes again, and does
    /// it match the copy we wrote? `None` when the store cannot be read.
    fn rebuild_dump(&self, mem: &dyn Memory, array: u64) -> Option<String> {
        let now = mem.read(array, BLOCK)?;
        let region = mem
            .regions()
            .into_iter()
            .find(|r| r.lo <= array && array < r.hi)
            .map_or_else(|| "unknown".to_string(), |r| r.label());
        let mut out = format!("=== rebuild at {array:#x}\nregion of the store: {region}\nstore now:\n");
        out.push_str(&hex_block(&now));
        // the copy `patch_now` wrote before the start, but only from the process it patched: addresses of another
        // process say nothing about this one
        let kept: Vec<Prestart> = self.prestart.lock().map(|k| k.clone()).unwrap_or_default();
        let mut compared = 0u32;
        for p in kept.iter().filter(|p| p.pid == mem.pid()) {
            let copy = mem.read(p.array, BLOCK);
            out.push_str(&format!(
                "prestart image copy at {:#x} in {} ({}):\n",
                p.array,
                p.region.label(),
                if p.array == array { "the store's own address" } else { "patched before the start" }
            ));
            match &copy {
                Some(bytes) => out.push_str(&hex_block(bytes)),
                None => out.push_str("  (not readable now)\n"),
            }
            out.push_str(&format!(
                "compare: store now == image copy now: {}\n",
                yes_no(copy.as_deref() == Some(now.as_slice()))
            ));
            out.push_str(&format!(
                "compare: store now == bytes before our write: {} (first difference at {})\n",
                yes_no(p.before == now),
                first_difference(&p.before, &now)
            ));
            compared += 1;
        }
        if compared == 0 {
            out.push_str("prestart: no image copy recorded for this process\n");
        }
        Some(out)
    }

    /// Write `rebuild_dump` to `store-dump.log` next to `session.log`, plus one line to `launcher.log`, so a start with
    /// the switch on can be found without reading the dump.
    fn dump_rebuild(&self, mem: &dyn Memory, array: u64) {
        use std::io::Write;
        match self.rebuild_dump(mem, array) {
            Some(text) => match crate::config::log_file("store-dump.log", false) {
                Some(mut file) => {
                    let _ = writeln!(file, "{text}");
                    crate::config::log_line(format!("dump: store {array:#x} rebuilt, wrote store-dump.log"));
                }
                None => crate::config::log_line(format!(
                    "dump: store {array:#x} rebuilt, store-dump.log could not be opened"
                )),
            },
            None => crate::config::log_line(format!("dump: store {array:#x} rebuilt, but it cannot be read")),
        }
    }

    /// One pass of the login window: the regions that are new since the last pass, and with `full` every writable
    /// region that is not a file on disk (a store the client builds later inside a region that was already there is
    /// only found by that pass). Every pass remembers the regions it looked at.
    fn login_scan(&self, mem: &dyn Memory, seen: &mut Vec<(u64, u64)>, full: bool) -> Vec<Found> {
        let regions = mem.regions();
        // only the part of a writable region this pass has not looked at yet: a heap that keeps growing is otherwise
        // read from top to bottom every 250 ms (tens of megabytes each time), and that is CPU the client needs to
        // build the store it logs in with
        let fresh: Vec<Region> = regions
            .iter()
            .filter(|r| r.writable())
            .filter_map(|r| {
                let from = seen.iter().find(|(lo, _)| *lo == r.lo).map_or(r.lo, |(_, hi)| *hi);
                (from < r.hi).then(|| Region { lo: from, ..r.clone() })
            })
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
        let mut said_unwritable: HashSet<u64> = HashSet::new();
        // Experiment 1 (`FOREVER_DUMP_STORES`): read the switch once, not at every pass, and keep a session from
        // writing the same dump at the pass rate
        let dumps = dump_stores();
        let mut dumps_done = 0u32;
        // the re-patch: off in this build, read once so a session cannot change sides halfway. A variable left over
        // from the earlier A/B is named in the log instead of silently selecting the other arm
        let writeback_value = std::env::var("FOREVER_WRITEBACK").ok();
        let writeback = writeback_enabled(writeback_value.as_deref());
        if writeback_asked_for(writeback_value.as_deref()) {
            crate::config::log_line("patcher: FOREVER_WRITEBACK ignored, this build never re-patches");
        }
        crate::config::log_line(format!(
            "patcher: writeback=off, write window closes with the first patch (test build {BUILD_TAG})"
        ));
        // the one line a copied journal carries: the version alone cannot tell this build from the stable 1.4.12, so
        // the tag here is what a screenshot (and the report made from it) can be sorted by
        emit(Event::Log("Testbuild V4: no write after the first patch".into()));
        // the login window: open until the first verified patch, then closed for good. `said_late` keeps a store the
        // client builds after it from writing the same line every pass
        let mut write_open = true;
        let mut said_late: HashSet<u64> = HashSet::new();
        // the regions the login pass already looked at, and when they were scanned the last time
        let mut seen: Vec<(u64, u64)> = Vec::new();
        let mut last_full = Instant::now() - FULL_SCAN;
        let mut restores = 0u32;
        // writes the test build did not make: a store the client set back after the first patch, counted per pass so
        // a session says how often the re-patch would have run. The line itself is written once per store
        let mut suppressed = 0u32;
        let mut said_reverted: HashSet<u64> = HashSet::new();
        // the first patch of this session, for the summary line the UI shows when the game closes
        let mut patched_ms: Option<u64> = None;
        // the wait the key has to be in place for, and the budget the patch may use: one line per start, so a slow
        // patch can be told from a slow start
        crate::config::log_line(format!(
            "timing: server_enter_encrypted_delay_ms={SERVER_ENTER_ENCRYPTED_DELAY_MS} source=zzz-local.conf patch_budget_ms={}",
            PATCH_BUDGET.as_millis()
        ));
        loop {
            if !mem.alive() {
                if let Some(other) = switch(mem.as_ref()) {
                    mem = other;
                    if !write_open {
                        mem.close_write();
                    }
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
                        "build": BUILD_TAG,
                        "seconds": started.elapsed().as_secs(),
                        "stores": stores.len(),
                        "restores": restores,
                        "writeback": writeback,
                        "writeback_suppressed": suppressed,
                    }));
                }
                emit(Event::Closed);
                return;
            }
            // the stores patched last are watched one by one: a store the client sets back is repaired in the same
            // pass, without reading the whole process again - a full scan every 50 ms for a whole session would cost
            // far more than the 32 bytes per store this reads. A store the mapping does not allow to write was
            // reported by the pass that found it, and `Ready` is only claimed for a complete report.
            if !stores.is_empty() {
                // every store is watched, not the first one: a client that rebuilt only one of two arrays must not
                // keep the other one with Blizzard's key
                let mut alive: Vec<u64> = Vec::with_capacity(stores.len());
                for array in stores.drain(..) {
                    match self.state(mem.as_ref(), array) {
                        // the client rebuilt or cleared the entry: patch it again as soon as it is back, not seconds
                        // later - the world server waits only Network.EnterEncryptedModeDelay (6000 ms) after the login
                        State::Patched => {
                            said_failed.remove(&array);
                            alive.push(array);
                        }
                        State::Original => {
                            // the store we patched no longer carries the server key: dump what it holds and what the
                            // image copy holds before anything overwrites the evidence (Experiment 1, report 11.5)
                            if dumps && dumps_done < DUMP_LIMIT {
                                dumps_done += 1;
                                self.dump_rebuild(mem.as_ref(), array);
                            }
                            // Test build: the client set the entry back after the login and the launcher leaves it as
                            // it is. Read and noted, never written - the reported crash follows a write here by
                            // seconds - and after the write window closed a write is refused no matter what
                            if !writeback || !write_open {
                                suppressed += 1;
                                if said_reverted.insert(array) {
                                    // is the address still the client's own table, or memory that only looks like one?
                                    // `shipped=no` is the answer a re-patch would have to fear: the 32 bytes there are
                                    // not the keys the client ships, so the block may be reused memory. The mapping is
                                    // asked once per store, because `regions()` walks the whole address space
                                    let shipped = self.shipped_at(mem.as_ref(), array);
                                    let perm = mem
                                        .regions()
                                        .into_iter()
                                        .find(|r| r.lo <= array && array < r.hi)
                                        .map_or("gone", |r| r.perm);
                                    crate::config::log_line(format!(
                                        "patcher: writeback off, store {array:#x} no longer carries the server key \
                                         (t={}s, perm={perm}, shipped={})",
                                        started.elapsed().as_secs(),
                                        yes_no(shipped == Some(true))
                                    ));
                                    crate::config::session_log(&serde_json::json!({
                                        "event": "store_reverted",
                                        "build": BUILD_TAG,
                                        "address": format!("{array:#x}"),
                                        "perm": perm,
                                        "shipped": shipped,
                                        "seconds": started.elapsed().as_secs(),
                                    }));
                                }
                                alive.push(array);
                                continue;
                            }
                            match self
                                .patch(mem.as_ref(), array, PatchMode::SuspendPerWrite, Instant::now() + PATCH_BUDGET)
                                .result
                            {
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
                            }
                        }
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
                    if !write_open {
                        mem.close_write();
                    }
                }
            }
            // the client builds its key store at the login, and the world server waits 6000 ms after the login
            // (Network.EnterEncryptedModeDelay) for the key: the regions that are new since the last pass are looked
            // at every 50 ms, and every writable region that is not a file on disk once a second (a store built later
            // inside a region that was already there is only found by that pass)
            let full = last_full.elapsed() >= FULL_SCAN;
            if full {
                last_full = Instant::now();
            }
            let found = self.login_scan(mem.as_ref(), &mut seen, full);
            // a full pass looks at every region that may hold a store, so a store it does not find is gone: its
            // notice is dropped and comes again when the store does
            if full {
                let current: HashSet<u64> = found.iter().map(|f| f.array).collect();
                said_failed.retain(|a| current.contains(a));
                said_unwritable.retain(|a| current.contains(a));
            }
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
                std::thread::sleep(login_pause(started));
                continue;
            }
            // after the first verified patch the write window is closed and the write handle is gone: a store the
            // client builds at a later address is read and named, never written. It goes into `stores` so the loop
            // watches it at the store rate instead of scanning the whole process for the rest of the session
            if !write_open {
                for f in &found {
                    if said_late.insert(f.array) {
                        emit(Event::Log(tf("key_store_late", &[&f.whereabouts()])));
                        crate::config::log_line(format!(
                            "patcher: write window closed, store {} left unwritten",
                            f.whereabouts()
                        ));
                    }
                    if !stores.contains(&f.array) {
                        stores.push(f.array);
                    }
                }
                std::thread::sleep(SCAN_PAUSE);
                continue;
            }
            // the client is stopped only for the write and started again right after it (see `SuspendGuard`), so a
            // failing or slow store cannot hold it frozen for the length of the budget
            let report = self.patch_all(mem.as_ref(), &found, PatchMode::SuspendPerWrite);
            for f in found.iter().filter(|f| report.patched.contains(&f.array)) {
                emit(Event::Log(tf("key_store_at", &[&f.whereabouts()])));
                said_unwritable.remove(&f.array);
            }
            // a store that was found and not written is reported with address and reason - once per address, not on
            // every pass - and the session says "partly" instead of a success that is not there. A store this pass
            // counted as patched (it already carried the key) is not reported here: it is complete wherever it sits
            let mut incomplete: Option<(u64, String)> = None;
            for f in found.iter().filter(|f| !f.region.writable() && !report.patched.contains(&f.array)) {
                if said_unwritable.insert(f.array) {
                    // the lines a start up to 1.4.8 wrote for a read-only page and for a mapping of a file on disk stay,
                    // so an old log and a new one can be compared. A section without a file behind it (the new
                    // report-only case) has no such line and is named by its reason below
                    match f.region.perm {
                        "r--p" => emit(Event::Log(tf("key_store_readonly", &[&f.whereabouts()]))),
                        "rw-s" if f.region.backed => emit(Event::Log(tf("key_store_shared", &[&f.whereabouts()]))),
                        _ => {}
                    }
                    let reason = f.region.unwritable_reason().to_string();
                    emit(Event::Log(tf("key_store_unwritable", &[&f.whereabouts(), &reason])));
                    // a store the policy leaves alone is reported, not warned about: it does not hold `Ready` back
                    if !f.region.report_only() {
                        incomplete = Some((f.array, reason));
                    }
                }
            }
            for (array, why) in &report.failed {
                // a store that cannot be written is listed in `failed` too but is named by its own line above
                // (`key_store_unwritable`), with the reason of the mapping, not of a write
                if report.unwritable.iter().any(|u| u.array == *array)
                    || report.report_only.iter().any(|u| u.array == *array)
                {
                    continue;
                }
                if said_failed.insert(*array) {
                    emit(Event::Log(tf("key_write_failed_at", &[&format!("{array:#x}"), why])));
                }
                incomplete.get_or_insert((*array, why.clone()));
            }
            if let Some((array, why)) = &incomplete {
                emit(Event::Warning(tf("key_patch_incomplete", &[&format!("{array:#x}"), why])));
            }
            match next_step(&report, strict, started.elapsed(), found.len()) {
                Next::GiveUp => {
                    // only stores that cannot be written (a read-only page, a mapping of a file on disk, or a section
                    // the policy leaves alone), and the login window is over: the start is given up instead of
                    // scanning for the rest of the session. Address and reason come from this pass's report, not from
                    // the line that may have been written on an earlier pass
                    if let Some(first) = report.unwritable.first().or_else(|| report.report_only.first()) {
                        let message = tf(
                            "key_store_abort_unwritable",
                            &[&LOGIN_WINDOW.as_secs(), &format!("{:#x}", first.array), &first.reason],
                        );
                        crate::config::log_line(format!("patcher: {message}"));
                        emit(Event::Failed(message));
                        return;
                    }
                }
                Next::Retry => {
                    let why = report.failed[0].1.clone();
                    emit(Event::Log(tf("key_write_retry", &[&why])));
                    std::thread::sleep(LOGIN_PAUSE);
                    continue;
                }
                Next::Continue if report.patched.is_empty() => {
                    // nothing was refused, only stores we may not write: nothing to retry
                    std::thread::sleep(login_pause(started));
                    continue;
                }
                Next::Continue => {}
            }
            // only a pass that wrote something is a patch event: a store the client keeps patched (or one we may not
            // write) would otherwise write the same line - and a session.log entry - once a second
            if report.written > 0 {
                let ms = started.elapsed().as_millis() as u64;
                patched_ms.get_or_insert(ms);
                emit(Event::Log(tf("key_store_found", &[&ms])));
                emit(Event::Log(tf("key_store_patched", &[&report.suspended, &report.resumed])));
                crate::config::log_line(format!(
                    "patcher: stores_found={} patched={} written={} failed={} unwritable={} report_only={} \
                     attempts={} patch_ms={} budget_ms={} suspend_ms={}",
                    found.len(),
                    report.patched.len(),
                    report.written,
                    report.failed.len(),
                    report.unwritable.len(),
                    report.report_only.len(),
                    report.attempts,
                    report.elapsed_ms,
                    PATCH_BUDGET.as_millis(),
                    report.suspend_ms
                ));
                crate::config::session_log(&serde_json::json!({
                    "event": "patched",
                    "ms": ms,
                    "stores": report.patched.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
                    "regions": found
                        .iter()
                        .filter(|f| report.patched.contains(&f.array))
                        .map(|f| f.region.perm)
                        .collect::<Vec<_>>(),
                    "group": self.group,
                    "attempts": report.attempts,
                    "written": report.written,
                    "patch_ms": report.elapsed_ms,
                    "budget_ms": PATCH_BUDGET.as_millis() as u64,
                    "suspend_ms": report.suspend_ms,
                    "stores_found": found.len(),
                    "stores_patched": report.patched.len(),
                    "stores_failed": report.failed.len(),
                    "stores_unwritable": report.unwritable.len(),
                    "stores_report_only": report.report_only.len(),
                    "shared_policy": if WRITE_SHARED_SECTION { "write" } else { "report_only" },
                }));
            }
            // ready only when every store that was found is written and verified: a store we may not write, or one
            // the client kept with Blizzard's key, must not be reported as patched
            if report.complete() {
                emit(Event::Ready);
                // the login window ends here: the key is in place and verified, so the right to write is given up
                // before the client reaches the realm. `close_write` shuts the `PROCESS_VM_WRITE` handle
                if write_open {
                    write_open = false;
                    mem.close_write();
                    crate::config::log_line(format!(
                        "patcher: write window closed after the first patch, write handle released (test build {BUILD_TAG})"
                    ));
                    emit(Event::Log(t("key_write_closed").into()));
                }
            }
            stores = report.patched;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const BASE: u64 = 0x10_0000;

    /// V3 removes the re-patch for good: no value of `FOREVER_WRITEBACK` brings it back, because a variable left over
    /// from the earlier A/B did exactly that and made a test run look like a failure of the test.
    #[test]
    fn writeback_is_off_and_no_value_turns_it_on() {
        assert!(
            !WRITEBACK_DEFAULT,
            "the test build must not re-patch by default"
        );
        assert!(!writeback_enabled(None));
        assert!(!writeback_enabled(Some("0")));
        assert!(!writeback_enabled(Some("1")));
        assert!(!writeback_enabled(Some("yes")));
        // the variable is still noticed, so the log can say it was ignored
        assert!(!writeback_asked_for(None));
        assert!(!writeback_asked_for(Some("0")));
        assert!(writeback_asked_for(Some("1")));
    }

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
                    // Wine's memfd for the client (no file on disk, always written), or a Windows section with no
                    // file behind it (written only while `WRITE_SHARED_SECTION` is on)
                    let scratch = name.contains("memfd") || name.contains("/dev/shm/") || (*name == "[mapped]" && WRITE_SHARED_SECTION);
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

    /// `state_of_block` at a byte offset of `heap`: the state, and whether the table was recognised by its shape alone.
    fn state_at(p: &Patcher, heap: &Heap, offset: usize) -> (State, bool) {
        p.state_of_block(&heap.data.borrow()[offset..offset + BLOCK]).unwrap()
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
        assert_eq!(state_at(&p, &heap, 0x100), (State::Original, false));
        assert_eq!(state_at(&p, &heap, 0x800), (State::Original, false));

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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
        assert!(stores.iter().all(|f| f.state == State::Original), "{stores:?}");
        assert_eq!(state_at(&p, &heap, 0x100), (State::Original, true));
        assert_eq!(state_at(&p, &heap, 0x800), (State::Original, true));

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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
        assert_eq!(stores[0].array, BASE + 0x100, "{stores:?}");
        assert_eq!(state_at(&p, &heap, 0x100), (State::Original, false));
        assert_eq!(stores[1].array, BASE + 0x800, "{stores:?}");
        assert_eq!(state_at(&p, &heap, 0x800), (State::Original, true));

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(p.scan_hot(&heap)[0].state, State::Patched);
    }

    #[test]
    fn the_memfd_store_is_written_next_to_a_read_only_copy() {
        // Proton/umu: Wine keeps the live table in its memfd (written); an older copy sits in a read-only page of the
        // image (reported). The key has to land in the memfd, and the session must not claim `Ready` while a copy it
        // cannot write is still there.
        let p = patcher("CD");
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        write_store(&mut data, 0x980, &new_keys(0x10));
        let heap = Heap {
            data: RefCell::new(data),
            regions: vec![
                (0, 0x900, true, true, "/games/_forever_/Wow.exe"),
                (0x900, 0x1000, false, false, "/memfd:wine_anonymous (deleted)"),
            ],
        };

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores[1].region.writable(), "Wine's memfd may be written: {stores:?}");

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert_eq!(report.patched, vec![BASE + 0x980], "the memfd store is written: {report:?}");
        assert_eq!(report.written, 1, "{report:?}");
        assert_eq!(report.unwritable.len(), 1, "{report:?}");
        assert_eq!(report.unwritable[0].reason, "read_only");
        assert!(!report.complete(), "the read-only copy was not written");

        let after = p.scan(&heap);
        assert_eq!(after[0].state, State::Original, "the read-only page stays untouched");
        assert_eq!(after[1].state, State::Patched, "the memfd carries the server key");
    }

    #[test]
    fn a_rebuild_dump_shows_the_store_its_region_the_image_copy_and_both_comparisons() {
        // Experiment 1: the client rebuilt a store we patched. The dump has to show the bytes it holds now, the region
        // it sits in, the copy `patch_now` wrote before the start and whether the rebuild holds the shipped bytes
        // again - that last answer is what tells "came from the image template" from "came from somewhere else".
        let p = patcher("CD");
        let shipped = new_keys(0x80);
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &shipped);
        // the store `patch_now` found in the image, already carrying the server key after the pre-start write
        write_store(&mut data, 0x800, &new_keys(0x10));
        let heap = Heap { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "/games/_forever_/Wow.exe")] };
        let before = heap.read(BASE + 0x100, BLOCK).expect("the store is readable");
        p.prestart.lock().unwrap().push(Prestart {
            pid: heap.pid(),
            array: BASE + 0x800,
            region: heap.regions()[0].clone(),
            before: before.clone(),
        });

        let dump = p.rebuild_dump(&heap, BASE + 0x100).expect("the store is readable");
        assert!(dump.contains("=== rebuild at 0x100100"), "{dump}");
        assert!(dump.contains("region of the store: 0x100000-0x101000 rw-p /games/_forever_/Wow.exe"), "{dump}");
        assert!(dump.contains("prestart image copy at 0x100800 in 0x100000-0x101000 rw-p"), "{dump}");
        // the rebuild holds exactly the bytes that were there before the pre-start write: the shipped table
        assert!(dump.contains("compare: store now == bytes before our write: yes (first difference at -)"), "{dump}");
        // and not the copy we wrote, so the client did not copy from that address
        assert!(dump.contains("compare: store now == image copy now: no"), "{dump}");
        // a full store is 480 bytes: 30 hex lines, the last one starting at 0x1d0
        assert!(dump.contains("01d0  "), "the whole store is printed: {dump}");
        assert!(!dump.contains("01e0  "), "and not more: {dump}");
    }

    #[test]
    fn the_pass_before_the_start_writes_the_image_store() {
        // `patch_now` is what lib.rs runs while the client is suspended: one scan, one write, no waiting. Compiled on
        // every host, so a change here cannot break only the Windows build.
        let p = patcher("AB");
        let heap = Heap::with_stores(&new_keys(0x80));
        let report = p.patch_now(&heap);
        assert_eq!(report.patched.len(), 2, "{report:?}");
        assert_eq!(report.written, 2, "{report:?}");
        assert!(report.complete(), "{report:?}");
    }

    #[test]
    fn the_prestart_copies_are_kept_for_the_rebuild_dump() {
        // what the pre-start pass keeps is exactly the store it will write: a store that already carries the server key
        // is not written, so it has no "before our write" to compare a later rebuild with
        // `new_keys(0x10)` carries 0x17 in the group's own entry, so this patcher sees it as already written
        let p = patcher("17");
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        write_store(&mut data, 0x800, &new_keys(0x10));
        let heap = Heap { data: RefCell::new(data), regions: vec![(0, 0x1000, true, false, "[image]")] };
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert_eq!(stores[1].state, State::Patched, "the second store already carries our key: {stores:?}");

        p.keep_prestart(&heap, &stores);
        let kept = p.prestart.lock().unwrap().clone();
        assert_eq!(kept.len(), 1, "only the store the pass writes is kept: {kept:?}");
        assert_eq!(kept[0].array, BASE + 0x100);
        assert_eq!(kept[0].pid, heap.pid());
        assert_eq!(kept[0].before, heap.read(BASE + 0x100, BLOCK).unwrap(), "the bytes before the write");
        assert_eq!(kept[0].region.lo, BASE);

        // a new start must not compare with the previous one's image
        p.keep_prestart(&heap, &[]);
        assert!(p.prestart.lock().unwrap().is_empty());
    }

    #[test]
    fn a_rebuild_dump_without_a_prestart_copy_says_so() {
        // Linux has no `patch_now`, and Windows has no pre-start store when the client builds its table only at the
        // login: the dump still names the store, and says why there is nothing to compare
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "[heap]")]);
        let dump = p.rebuild_dump(&heap, BASE + 0x100).expect("the store is readable");
        assert!(dump.contains("prestart: no image copy recorded for this process"), "{dump}");
        assert!(!dump.contains("compare:"), "nothing to compare: {dump}");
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

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert!(report.patched.is_empty(), "nothing to write: {report:?}");
        // found and not written: named in `failed` as well, so a caller cannot miss it. It is no refused write, so
        // the pass must carry on instead of retrying a store that can never be written
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert_eq!(report.failed[0].1, "shared_file", "{report:?}");
        assert_eq!(report.unwritable.len(), 1, "{report:?}");
        assert_eq!(report.unwritable[0].reason, "shared_file");
        // strict, only a store that can never be written, after the window: the start is given up (1.4.8 kept
        // scanning); inside the window the pass keeps watching instead
        assert_eq!(next_step(&report, true, LOGIN_WINDOW + Duration::from_secs(1), 1), Next::GiveUp, "{report:?}");
        assert_eq!(next_step(&report, true, Duration::from_secs(1), 1), Next::Continue, "{report:?}");
        assert!(!report.complete(), "{report:?}");
        let after = p.scan(&heap);
        assert_eq!(after[0].state, State::Original, "the file-backed mapping must stay untouched");
    }

    #[test]
    fn a_report_only_store_that_already_carries_the_key_is_patched() {
        // the other half of the report-only question: a section without a file behind it whose table already holds
        // the server's key. Nothing is left to write, and the scan verified the table entry by entry - so this store
        // must count as patched and must not keep `Ready` away while the key is in place.
        let p = patcher("9A");
        let mut keys = new_keys(0x80);
        keys[p.group - 1] = [0x9A; 32];
        let heap = Heap::with_store_in(&keys, 0x100, vec![(0, 0x1000, false, false, "[mapped]")]);

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].state, State::Patched, "the table already carries the key: {stores:?}");
        assert!(!stores[0].region.writable(), "{stores:?}");
        assert!(stores[0].region.report_only(), "{stores:?}");

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert_eq!(report.patched, vec![BASE + 0x100], "the key is in place: {report:?}");
        assert!(report.report_only.is_empty(), "not incomplete, nothing is missing: {report:?}");
        assert!(report.unwritable.is_empty(), "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(report.written, 0, "nothing was written: {report:?}");
        assert!(report.complete(), "nothing left to write: {report:?}");
    }

    /// Counts the bytes a scan reads, so a pass can be held against the part of a region it is supposed to look at.
    struct Counting {
        heap: Heap,
        bytes: Cell<u64>,
    }

    impl Memory for Counting {
        fn regions(&self) -> Vec<Region> {
            self.heap.regions()
        }
        fn read(&self, array: u64, len: usize) -> Option<Vec<u8>> {
            self.bytes.set(self.bytes.get() + len as u64);
            self.heap.read(array, len)
        }
        fn write(&self, array: u64, bytes: &[u8]) -> bool {
            self.heap.write(array, bytes)
        }
        fn alive(&self) -> bool {
            true
        }
        fn pid(&self) -> u32 {
            self.heap.pid()
        }
    }

    #[test]
    fn a_scan_pass_reads_only_the_part_of_a_region_that_is_new() {
        // the heap the client builds its store in grows all the time. Reading the whole region every 250 ms kept the
        // patcher busy while the client needed the CPU - start 14:48:28 found its store only after 50 s, and the
        // regions were small enough to have been looked at in the first seconds.
        let p = patcher("AB");
        let counting = Counting { heap: Heap::with_stores(&new_keys(0x80)), bytes: Cell::new(0) };
        let mut seen = Vec::new();
        let first = p.login_scan(&counting, &mut seen, false);
        assert_eq!(first.len(), 2, "{first:?}");
        let read_first = counting.bytes.get();
        assert!(read_first > 0, "{read_first}");

        let second = p.login_scan(&counting, &mut seen, false);
        assert!(second.is_empty(), "nothing new in unchanged regions: {second:?}");
        assert_eq!(counting.bytes.get(), read_first, "an unchanged region is not read again");

        // the same region, one page longer: only the new tail is read, and the store in the old part is not looked
        // at again (the once-a-second full pass covers a store that appears there)
        let mut data = vec![0u8; 0x2000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        let grown = Counting {
            heap: Heap { data: RefCell::new(data), regions: vec![(0, 0x2000, true, false, "")] },
            bytes: Cell::new(0),
        };
        let third = p.login_scan(&grown, &mut seen, false);
        assert!(third.is_empty(), "the store sits in the part already read: {third:?}");
        assert_eq!(grown.bytes.get(), 0x1000, "only the new tail is read");
    }

    /// A client that lives for exactly one `watch` pass and is gone on the next check, so the watcher returns through
    /// its `Closed` path instead of looping for the 60 s `LOGIN_WINDOW`.
    struct OnePass {
        heap: Heap,
        checks: Cell<u32>,
    }

    impl Memory for OnePass {
        fn regions(&self) -> Vec<Region> {
            self.heap.regions()
        }
        fn read(&self, array: u64, len: usize) -> Option<Vec<u8>> {
            self.heap.read(array, len)
        }
        fn write(&self, array: u64, bytes: &[u8]) -> bool {
            self.heap.write(array, bytes)
        }
        fn alive(&self) -> bool {
            let n = self.checks.get();
            self.checks.set(n + 1);
            n == 0
        }
        fn pid(&self) -> u32 {
            self.heap.pid()
        }
    }

    /// When each scan pass began, and how far apart they were (`regions()` is the first thing a pass does).
    #[derive(Default)]
    struct PacedStats {
        calls: Cell<u32>,
        last: Cell<Option<Instant>>,
        gaps: RefCell<Vec<Duration>>,
    }

    struct Paced {
        heap: Heap,
        stats: std::rc::Rc<PacedStats>,
    }

    impl Memory for Paced {
        fn regions(&self) -> Vec<Region> {
            if let Some(t) = self.stats.last.get() {
                self.stats.gaps.borrow_mut().push(t.elapsed());
            }
            self.stats.last.set(Some(Instant::now()));
            self.heap.regions()
        }
        fn read(&self, array: u64, len: usize) -> Option<Vec<u8>> {
            self.heap.read(array, len)
        }
        fn write(&self, array: u64, bytes: &[u8]) -> bool {
            self.heap.write(array, bytes)
        }
        fn alive(&self) -> bool {
            // the loop asks once per pass, before it scans
            let n = self.stats.calls.get();
            self.stats.calls.set(n + 1);
            n < 2
        }
        fn pid(&self) -> u32 {
            self.heap.pid()
        }
    }

    #[test]
    fn a_pass_that_wrote_nothing_waits_before_the_next_scan() {
        // start 14:48:28: the `[mapped]` store is found after one second and no pass ever writes it, so the loop only
        // keeps this pace because the pass without a patch waits (`next_step` -> `Next::Continue if
        // patched.is_empty()`, `sleep(login_pause)`). v1.4.7/v1.4.8 had the same wait in their `writable.is_empty()`
        // branch; f305e90 moved it behind `next_step`. Without it the loop would scan back to back for the whole
        // 50 s, because `stores` stays empty and `found` never becomes empty either.
        let p = patcher("AB");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, false, false, "[mapped]")]);
        let stats = std::rc::Rc::new(PacedStats::default());
        p.watch(Box::new(Paced { heap, stats: stats.clone() }), |_| None, false, |_| {});

        let gaps = stats.gaps.borrow();
        assert!(gaps.len() >= 1, "the watcher must scan twice to show a pause: {gaps:?}");
        let longest = gaps.iter().max().copied().unwrap_or_default();
        assert!(longest >= Duration::from_millis(40), "a pass that wrote nothing must wait: {gaps:?}");
    }

    #[test]
    fn the_watcher_does_not_report_a_patched_store_as_incomplete() {
        // the filter fix, end to end through `watch`: a store that already carries the key is `patched`, so the
        // watcher must neither name it `key_store_unwritable` nor warn about it - before the fix a `rw-s`/`[mapped]`
        // store with the key got both the `key_store_at` and the `key_store_unwritable` line in the same pass
        let p = patcher("9A");
        let mut keys = new_keys(0x80);
        keys[p.group - 1] = [0x9A; 32];

        // `login_scan` only looks at writable regions and at regions without a file behind them, so a read-only page
        // never reaches this filter - the reachable case is the `rw-s`/`[mapped]` section, and that is the one here
        let heap = Heap::with_store_in(&keys, 0x100, vec![(0, 0x1000, false, false, "[mapped]")]);
        assert_eq!(p.scan(&heap)[0].state, State::Patched);

        let mut ready = false;
        let mut warnings = Vec::new();
        let mut logs = Vec::new();
        let mem = OnePass { heap, checks: Cell::new(0) };
        p.watch(Box::new(mem), |_| None, false, |e| match e {
            Event::Ready => ready = true,
            Event::Warning(m) => warnings.push(m),
            Event::Log(m) => logs.push(m),
            _ => {}
        });

        assert!(ready, "the key is in place, so the session says so: {logs:?}");
        assert!(warnings.is_empty(), "nothing is missing: {warnings:?}");
        assert!(
            !logs.iter().any(|l| l.contains("shared_section_report_only")),
            "a patched store is not named as unwritable: {logs:?}"
        );
    }

    #[test]
    fn a_shared_section_is_reported_but_is_no_failure() {
        // Windows: the client's table in a pagefile-backed section view (`rw-s`, no file behind it). 1.4.6 wrote it;
        // since the policy it is only reported. Found and named, but not a failure - a start that has nothing else
        // must still not report `Ready`, because nothing was written.
        let p = patcher("9A");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, false, false, "[mapped]")]);

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 1, "{stores:?}");
        assert_eq!(stores[0].region.perm, "rw-s", "{stores:?}");
        assert!(!stores[0].region.writable(), "a section with no file is report-only: {stores:?}");
        assert!(stores[0].region.report_only(), "{stores:?}");
        assert_eq!(stores[0].region.unwritable_reason(), "shared_section_report_only");

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert!(report.patched.is_empty(), "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(report.unwritable.is_empty(), "the policy is not a failure: {report:?}");
        assert_eq!(report.report_only.len(), 1, "{report:?}");
        assert_eq!(report.report_only[0].reason, "shared_section_report_only");
        assert!(!report.complete(), "nothing was written: {report:?}");
        assert_eq!(p.scan(&heap)[0].state, State::Original, "nothing may be written there");
    }

    #[test]
    fn only_a_read_only_store_is_reported_not_ready() {
        let p = patcher("9A");
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        let heap = Heap {
            data: RefCell::new(data),
            regions: vec![(0, 0x1000, true, true, "/games/_forever_/Wow.exe")],
        };

        let report = p.patch_all(&heap, &p.scan(&heap), PatchMode::AlreadySuspended);
        assert!(report.patched.is_empty(), "{report:?}");
        assert_eq!(report.unwritable.len(), 1, "{report:?}");
        assert_eq!(report.unwritable[0].reason, "read_only");
        assert!(!report.complete());
    }

    #[test]
    fn a_private_store_next_to_a_report_only_section_is_ready() {
        // a private store and a section the policy leaves alone: the private one is written and read back, the
        // section is named in the report - every store that could be written is written, so the session says `Ready`
        let p = patcher("9A");
        let mut data = vec![0u8; 0x1000];
        write_store(&mut data, 0x100, &new_keys(0x80));
        write_store(&mut data, 0x980, &new_keys(0x10));
        let heap = Heap {
            data: RefCell::new(data),
            regions: vec![(0, 0x800, true, false, ""), (0x800, 0x1000, false, false, "[mapped]")],
        };

        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert_eq!(report.patched, vec![BASE + 0x100], "{report:?}");
        assert!(report.unwritable.is_empty(), "the policy is not a failure: {report:?}");
        assert_eq!(report.report_only.len(), 1, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(report.complete(), "every writable store is written: {report:?}");
    }

    #[test]
    fn all_private_stores_are_a_complete_patch() {
        let p = patcher("AB");
        let heap = Heap::with_stores(&new_keys(0x80));
        let report = p.patch_all(&heap, &p.scan(&heap), PatchMode::AlreadySuspended);
        assert_eq!(report.patched.len(), 2, "{report:?}");
        assert!(report.failed.is_empty() && report.unwritable.is_empty(), "{report:?}");
        assert!(report.complete(), "{report:?}");
        assert_eq!(report.attempts, 2, "one read/write per store: {report:?}");
        assert_eq!(report.written, 2, "{report:?}");
    }

    #[test]
    fn a_second_pass_over_a_patched_store_writes_nothing() {
        // the watcher keeps scanning while a store it may not write is known: a store that is already patched must not
        // count as a write, or every pass would log a patch event (and a session.log line) again
        let p = patcher("AB");
        let heap = Heap::with_stores(&new_keys(0x80));
        let first = p.patch_all(&heap, &p.scan(&heap), PatchMode::AlreadySuspended);
        assert_eq!(first.written, 2, "{first:?}");
        let second = p.patch_all(&heap, &p.scan(&heap), PatchMode::AlreadySuspended);
        assert_eq!(second.patched.len(), 2, "{second:?}");
        assert_eq!(second.written, 0, "an already patched store is not written again: {second:?}");
        assert_eq!(second.attempts, 0, "and not read for a write either: {second:?}");
    }

    /// A report for `next_step`: `patched` written stores, `failed` refused ones and `unwritable` stores the mapping
    /// does not allow to write (a read-only page or a mapping of a file on disk).
    fn report(patched: usize, failed: usize, unwritable: usize) -> PatchReport {
        report_with(patched, failed, unwritable, 0)
    }

    /// Like `report`, plus `report_only` stores the policy leaves alone (a section without a file behind it).
    fn report_with(patched: usize, failed: usize, unwritable: usize, report_only: usize) -> PatchReport {
        let unpatched = |i: usize, reason: &str| Unpatched {
            array: BASE + i as u64 * 0x800,
            reason: reason.into(),
            region: "rw-s [mapped]".into(),
        };
        PatchReport {
            patched: (0..patched).map(|i| BASE + i as u64 * 0x800).collect(),
            failed: (0..failed).map(|i| (BASE + i as u64 * 0x800, "write_refused".to_string())).collect(),
            unwritable: (0..unwritable).map(|i| unpatched(i, "read_only")).collect(),
            report_only: (0..report_only).map(|i| unpatched(i, "shared_section_report_only")).collect(),
            ..PatchReport::default()
        }
    }

    #[test]
    fn only_a_complete_report_is_ready() {
        // `Ready` is emitted from `complete()` alone; the decision only says whether the pass carries on, retries or
        // gives up, so a complete pass must carry on and an incomplete one must not be complete
        let after = LOGIN_WINDOW + Duration::from_secs(1);
        let complete = report(2, 0, 0);
        assert!(complete.complete(), "{complete:?}");
        assert_eq!(next_step(&complete, true, after, 2), Next::Continue);
        // one store written, one the policy leaves alone: every store that could be written is written
        let mixed = report_with(1, 0, 0, 1);
        assert!(mixed.complete(), "{mixed:?}");
        assert_eq!(next_step(&mixed, true, after, 2), Next::Continue);
        // one store written, one that cannot be written (a read-only page): not complete
        let blocked = report(1, 0, 1);
        assert!(!blocked.complete(), "{blocked:?}");
        assert_eq!(next_step(&blocked, true, after, 2), Next::Continue);
        // a store that kept Blizzard's key
        let refused = report(0, 1, 0);
        assert!(!refused.complete(), "{refused:?}");
        assert_eq!(next_step(&refused, true, after, 1), Next::Retry);
    }

    #[test]
    fn strict_gives_up_on_only_unwritable_stores_after_the_window() {
        let after = LOGIN_WINDOW + Duration::from_secs(1);
        // a read-only page and a section the policy leaves alone: neither can ever be written
        for shared in [report(0, 0, 1), report_with(0, 0, 0, 1)] {
            assert_eq!(next_step(&shared, true, after, 1), Next::GiveUp, "{shared:?}");
            // before the window the pass keeps watching instead of aborting the start
            assert_eq!(next_step(&shared, true, Duration::from_secs(1), 1), Next::Continue, "{shared:?}");
            // not strict: watch for the rest of the session, never `Ready`
            assert_eq!(next_step(&shared, false, after, 1), Next::Continue, "{shared:?}");
        }
        // one writable store next to it: the start is not given up
        for mixed in [report(1, 0, 1), report_with(1, 0, 0, 1)] {
            assert_ne!(next_step(&mixed, true, after, 2), Next::GiveUp, "{mixed:?}");
        }
        // nothing found at all is the other abort (no key store), not this one
        assert_eq!(next_step(&report(0, 0, 0), true, after, 0), Next::Continue);
    }

    #[test]
    fn a_section_without_a_file_is_reported_only() {
        // Windows: pagefile-backed memory the client allocated itself. 1.4.6 wrote it; the policy only reports it now
        let (perm, name, backed, scratch) = classify(SectionKind::Section, false, None);
        assert_eq!((perm, name.as_str(), backed, scratch), ("rw-s", "[mapped]", false, WRITE_SHARED_SECTION));
        let region = Region { lo: BASE, hi: BASE + 0x1000, perm, name, backed, scratch };
        assert!(!region.writable(), "a section with no file behind it is report-only");
        assert!(region.report_only(), "the policy leaves it alone on purpose");
        assert_eq!(region.unwritable_reason(), "shared_section_report_only");
    }

    #[test]
    fn a_section_of_a_file_on_disk_stays_shared_and_read_only() {
        let path = "\\Device\\HarddiskVolume3\\games\\_forever_\\Wow.exe".to_string();
        let (perm, name, backed, scratch) = classify(SectionKind::Section, false, Some(path.clone()));
        assert_eq!((perm, name.as_str(), backed, scratch), ("rw-s", path.as_str(), true, false));
        let region = Region { lo: BASE, hi: BASE + 0x1000, perm, name, backed, scratch };
        assert!(!region.writable(), "a write would reach the file behind it");
        assert!(!region.report_only(), "a file behind it is a failure, not a policy");
        assert_eq!(region.unwritable_reason(), "shared_file");
    }

    #[test]
    fn a_copy_on_write_section_stays_writable() {
        let path = "\\Device\\HarddiskVolume3\\games\\_forever_\\Wow.exe".to_string();
        let (perm, name, backed, scratch) = classify(SectionKind::Section, true, Some(path.clone()));
        assert_eq!((perm, name.as_str(), backed, scratch), ("rw-s", path.as_str(), false, true));
        let region = Region { lo: BASE, hi: BASE + 0x1000, perm, name, backed, scratch };
        assert!(region.writable(), "the write stays inside the client");
    }

    #[test]
    fn an_image_and_private_memory_are_written() {
        let (perm, name, backed, scratch) = classify(SectionKind::Image, false, None);
        assert_eq!((perm, name.as_str(), backed, scratch), ("rw-p", "[image]", false, false));
        let (perm, name, backed, scratch) = classify(SectionKind::Private, false, None);
        assert_eq!((perm, name.as_str(), backed, scratch), ("rw-p", "", false, false));
    }

    #[test]
    fn the_patch_budget_stays_inside_the_servers_wait() {
        assert_eq!(PATCH_ATTEMPTS, 3);
        assert_eq!(PATCH_RETRY, Duration::from_millis(100));
        assert_eq!(PATCH_BUDGET, Duration::from_millis(2000));
        // the pauses of one store have to fit in the budget ...
        assert!(PATCH_RETRY * (PATCH_ATTEMPTS - 1) < PATCH_BUDGET);
        // ... and the budget has to stay well inside Network.EnterEncryptedModeDelay (zzz-local.conf: 6000 ms)
        assert!((PATCH_BUDGET.as_millis() as u64) < SERVER_ENTER_ENCRYPTED_DELAY_MS);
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

        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert!(report.patched.is_empty(), "{report:?}");
        // the three things 1.4.8 got wrong, end to end through `patch_all`: the store is named as not written
        // (`failed`), `complete()` is false (`Ready` stays away), and `strict` gives the start up after the window
        assert_eq!(report.failed.len(), 1, "{report:?}");
        assert_eq!(report.failed[0].1, "read_only", "{report:?}");
        assert_eq!(report.unwritable.len(), 1, "{report:?}");
        assert_eq!(report.unwritable[0].reason, "read_only");
        assert!(!report.complete(), "{report:?}");
        let after = LOGIN_WINDOW + Duration::from_secs(1);
        assert_eq!(next_step(&report, true, after, 1), Next::GiveUp, "{report:?}");
        assert_eq!(next_step(&report, false, after, 1), Next::Continue, "{report:?}");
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
        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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
        let report = p.patch_all(&heap, &found, PatchMode::AlreadySuspended);
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(report.patched.len(), 1, "{report:?}");
        assert!(started.elapsed() < Duration::from_millis(100), "{:?}", started.elapsed());
    }

    #[test]
    fn a_store_the_client_puts_back_is_patched_again() {
        let p = patcher("CD");
        let heap = Heap::with_stores(&shipped_keys());
        let stores = p.scan(&heap);
        assert!(p.patch_all(&heap, &stores, PatchMode::AlreadySuspended).failed.is_empty());
        // the client rebuilds its table with Blizzard's key ("server key put back" in launcher.log)
        {
            let mut data = heap.data.borrow_mut();
            write_store(&mut data, 0x100, &shipped_keys());
            write_store(&mut data, 0x800, &shipped_keys());
        }
        let stores = p.scan(&heap);
        assert_eq!(stores.len(), 2, "{stores:?}");
        assert!(stores.iter().all(|f| f.state == State::Original), "{stores:?}");
        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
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
        let report = p.patch_all(&heap, &stores, PatchMode::AlreadySuspended);
        assert!(report.patched.is_empty(), "{report:?}");
        assert_eq!(report.failed.len(), 2, "{report:?}");
        assert!(report.unwritable.is_empty(), "a write the mapping allows, refused by the client: {report:?}");
        assert!(!report.complete(), "{report:?}");
        assert_eq!(report.attempts, 2, "one refused write per store: {report:?}");
    }

    /// A client whose store cannot be read for the first `blind` reads (the region is mapped, the page is not there
    /// yet) and is readable afterwards.
    struct Blind {
        heap: Heap,
        blind: Cell<u32>,
    }

    impl Memory for Blind {
        fn regions(&self) -> Vec<Region> {
            self.heap.regions()
        }
        fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
            if self.blind.get() > 0 {
                self.blind.set(self.blind.get() - 1);
                return None;
            }
            self.heap.read(addr, len)
        }
        fn write(&self, addr: u64, data: &[u8]) -> bool {
            self.heap.write(addr, data)
        }
        fn alive(&self) -> bool {
            true
        }
        fn pid(&self) -> u32 {
            1
        }
    }

    #[test]
    fn patch_attempts_are_bounded_and_the_third_read_succeeds() {
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "")]);
        let mem = Blind { heap, blind: Cell::new(2) };
        let started = Instant::now();
        let out = p.patch(&mem, BASE + 0x100, PatchMode::AlreadySuspended, started + PATCH_BUDGET);
        assert!(out.result.is_ok(), "{:?}", out.result);
        assert_eq!(out.attempts, 3, "two blind reads, then the write");
        assert!(started.elapsed() < PATCH_BUDGET, "{:?}", started.elapsed());
        assert_eq!(p.scan(&mem)[0].state, State::Patched);
    }

    #[test]
    fn a_store_that_never_becomes_readable_stops_after_three_attempts() {
        let p = patcher("CD");
        let heap = Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "")]);
        let mem = Blind { heap, blind: Cell::new(u32::MAX) };
        let started = Instant::now();
        let out = p.patch(&mem, BASE + 0x100, PatchMode::AlreadySuspended, started + PATCH_BUDGET);
        assert!(out.result.is_err(), "{:?}", out.result);
        assert_eq!(out.attempts, PATCH_ATTEMPTS, "twenty tries at 300 ms is what this replaces");
        assert!(started.elapsed() < PATCH_BUDGET, "{:?}", started.elapsed());
    }

    #[test]
    fn a_refused_write_resumes_the_client() {
        // the suspend guard has to start the client again on the error path. The real suspend is Windows-only, so the
        // counters are 0 on this host - but they must match on every path that stopped the client (Windows CI)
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
        let mem = Refusing(Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "")]));
        let out = p.patch(&mem, BASE + 0x100, PatchMode::SuspendPerWrite, Instant::now() + PATCH_BUDGET);
        assert!(out.result.is_err(), "{:?}", out.result);
        assert_eq!(out.resumed, out.suspended, "the guard resumes on the error path");
        // a client that is already suspended is not stopped a second time
        let out = p.patch(&Refusing(Heap::with_store_in(&new_keys(0x80), 0x100, vec![(0, 0x1000, true, false, "")])),
                          BASE + 0x100, PatchMode::AlreadySuspended, Instant::now() + PATCH_BUDGET);
        assert_eq!((out.suspended, out.resumed), (0, 0), "patch_now's caller suspends");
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
