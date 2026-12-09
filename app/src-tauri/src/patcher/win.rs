//! Windows: ReadProcessMemory / WriteProcessMemory on the Wow.exe (or WowB.exe) process started by the launcher.
//!
//! The key store is not necessarily in the heap: the client's own .data section is MEM_IMAGE, and under some clients a
//! section view is MEM_MAPPED. Every committed region whose pages can be written is read, not only MEM_PRIVATE pages with
//! PAGE_READWRITE - a store in the image was invisible to launcher 1.4.3 and earlier.
//!
//! A section view is only written when the write stays inside the client: a copy-on-write view does. A view of a file on
//! disk is read and reported with the file's path - 1.4.5 wrote neither, and the log of a Windows client showed its table
//! in such a view while the private copies it patched were put back to Blizzard's key afterwards. A pagefile-backed
//! section (the client's own arena, `[mapped]`) was written since 1.4.6; it is behind `WRITE_SHARED_SECTION` now and only
//! reported by default, because a crash after such a start correlates with it (see the report, crash 2).

use super::{classify, Memory, Region, SectionKind};
use std::ffi::c_void;
use windows::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, K32GetMappedFileNameW, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, OpenThread, ResumeThread, SuspendThread, TerminateProcess,
    PROCESS_QUERY_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    THREAD_SUSPEND_RESUME,
};

pub struct ProcessMemory {
    pid: u32,
    handle: HANDLE,
}

unsafe impl Send for ProcessMemory {}

impl Drop for ProcessMemory {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

impl ProcessMemory {
    pub fn open(pid: u32) -> Option<Self> {
        let access = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION;
        let handle = unsafe { OpenProcess(access, false, pid) }.ok()?;
        Some(Self { pid, handle })
    }

    pub fn rss(&self) -> u64 {
        let mut c = PROCESS_MEMORY_COUNTERS::default();
        unsafe {
            if GetProcessMemoryInfo(self.handle, &mut c, std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32).is_ok() {
                return c.WorkingSetSize as u64 / 4096;
            }
        }
        0
    }
}

/// The file behind a section view (`\Device\HarddiskVolume…\…\Wow.exe`), or None for a section with no file behind it
/// (pagefile-backed memory the client allocated itself).
fn mapped_file(handle: HANDLE, base: usize) -> Option<String> {
    let mut buf = [0u16; 1024];
    let n = unsafe { K32GetMappedFileNameW(handle, base as *const c_void, &mut buf) };
    if n == 0 {
        return None;
    }
    let len = (n as usize).min(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

impl Memory for ProcessMemory {
    fn regions(&self) -> Vec<Region> {
        let mut out = Vec::new();
        let mut addr: usize = 0;
        loop {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            let n = unsafe {
                VirtualQueryEx(self.handle, Some(addr as *const c_void), &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>())
            };
            if n == 0 {
                break;
            }
            let base = info.BaseAddress as usize;
            if info.State == MEM_COMMIT {
                // the key store need not sit in the heap: read the client's own .data section (MEM_IMAGE) and section
                // views (MEM_MAPPED) too, whenever their pages can be written
                let p = info.Protect.0;
                let copy_on_write = p & (PAGE_WRITECOPY.0 | PAGE_EXECUTE_WRITECOPY.0) != 0;
                let writable = p
                    & (PAGE_READWRITE.0 | PAGE_WRITECOPY.0 | PAGE_EXECUTE_READWRITE.0 | PAGE_EXECUTE_WRITECOPY.0)
                    != 0;
                if writable {
                    // a view of a file on disk would carry the write into that file: read it, report its path, never
                    // write it. A section with no file behind it (pagefile-backed) or a copy-on-write view keeps the
                    // write inside the client, so the store in it is written like a private one.
                    // the policy itself lives in `patcher::classify` (tested on every host); here only what Windows
                    // says about the region is turned into the kind it describes
                    let kind = match info.Type {
                        MEM_IMAGE => SectionKind::Image,
                        MEM_MAPPED => SectionKind::Section,
                        _ => SectionKind::Private,
                    };
                    // the file behind the view is only asked for a section: an image carries its path but is not
                    // mapped from a data file
                    let path = if info.Type == MEM_MAPPED { mapped_file(self.handle, base) } else { None };
                    let (perm, name, backed, scratch) = classify(kind, copy_on_write, path);
                    out.push(Region {
                        lo: base as u64,
                        hi: (base + info.RegionSize) as u64,
                        perm,
                        name,
                        // the fast pass stays off a view of a file: it is big and the store is almost never in it
                        backed,
                        scratch,
                    });
                }
            }
            let next = base.saturating_add(info.RegionSize);
            if next <= addr {
                break;
            }
            addr = next;
        }
        out
    }

    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let mut got = 0usize;
        unsafe {
            let _ = ReadProcessMemory(self.handle, addr as *const c_void, buf.as_mut_ptr() as *mut c_void, len, Some(&mut got));
        }
        if got == 0 {
            return None;
        }
        buf.truncate(got);
        Some(buf)
    }

    fn write(&self, addr: u64, data: &[u8]) -> bool {
        let mut written = 0usize;
        unsafe {
            WriteProcessMemory(self.handle, addr as *const c_void, data.as_ptr() as *const c_void, data.len(), Some(&mut written)).is_ok()
                && written == data.len()
        }
    }

    /// The login window is over: the handle that carries `PROCESS_VM_WRITE` is closed here, and a read-only handle
    /// takes its place, so the watcher can still read the client and see it close. From here on no write can reach the
    /// running client, not even by mistake.
    fn close_write(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
        let access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        self.handle = match unsafe { OpenProcess(access, false, self.pid) } {
            Ok(handle) => handle,
            Err(_) => {
                crate::config::log_line("patcher: read-only handle refused, the watcher stops".to_string());
                HANDLE(std::ptr::null_mut())
            }
        };
    }

    fn alive(&self) -> bool {
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.handle, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32 }
    }

    fn pid(&self) -> u32 {
        self.pid
    }
}

/// Resumes every thread of the client, which `game::spawn` started with `CREATE_SUSPENDED`: its image (and any key
/// table the client ships) is mapped before the first instruction, so the server key can be written before the client
/// reads it. Returns how many threads were resumed (0: already running, or gone).
pub fn resume(pid: u32) -> usize {
    let mut resumed = 0;
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) else { return 0 };
        let mut entry = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut ok = Thread32First(snap, &mut entry).is_ok();
        while ok {
            if entry.th32OwnerProcessID == pid {
                if let Ok(thread) = OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) {
                    if ResumeThread(thread) != u32::MAX {
                        resumed += 1;
                    }
                    let _ = CloseHandle(thread);
                }
            }
            ok = Thread32Next(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    resumed
}

/// Suspends every thread of the client, the mirror of `resume`: the store the client builds at the login is written
/// while the client is stopped (see `Patcher::watch`), so it cannot read Blizzard's key in between. Returns how many
/// threads were suspended (0: already stopped, or gone).
pub fn suspend(pid: u32) -> usize {
    let mut suspended = 0;
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) else { return 0 };
        let mut entry = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut ok = Thread32First(snap, &mut entry).is_ok();
        while ok {
            if entry.th32OwnerProcessID == pid {
                if let Ok(thread) = OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) {
                    if SuspendThread(thread) != u32::MAX {
                        suspended += 1;
                    }
                    let _ = CloseHandle(thread);
                }
            }
            ok = Thread32Next(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    suspended
}

/// Ends the client: strict mode gives a start up that never got a key store (see `Patcher::watch`).
pub fn terminate(pid: u32) -> bool {
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_TERMINATE, false, pid) else { return false };
        let ok = TerminateProcess(handle, 1).is_ok();
        let _ = CloseHandle(handle);
        ok
    }
}

/// The running client (Wow.exe, or WowB.exe for the old channel) using the most memory.
pub fn find_client() -> Option<ProcessMemory> {
    let mut best: Option<(u64, ProcessMemory)> = None;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut entry).is_ok();
        while ok {
            let len = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            // the live client is Wow.exe since build 70790, the Classic beta was WowB.exe: both are patched
            if name.eq_ignore_ascii_case("Wow.exe") || name.eq_ignore_ascii_case("WowB.exe") {
                if let Some(p) = ProcessMemory::open(entry.th32ProcessID) {
                    let rss = p.rss();
                    if best.as_ref().map_or(true, |(r, _)| rss > *r) {
                        best = Some((rss, p));
                    }
                }
            }
            ok = Process32NextW(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    best.map(|(_, p)| p)
}
