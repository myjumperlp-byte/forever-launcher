//! Game preparation and start: WTF config, Launch Options\WoW (auto-login), WowB.exe -launcherlogin.
//! macOS starts a copy of the game app instead: see macos.rs.

use crate::config::Settings;
use crate::i18n::tf;
use std::path::Path;
#[cfg(not(target_os = "macos"))]
use std::process::{Child, Command};
#[cfg(target_os = "linux")]
use std::process::Stdio;

pub const WTF_NAME: &str = "ForeverLauncher.wtf";
/// The client's own settings file, next to the one it is started with.
const BASE_WTF: &str = "Config.wtf";
/// The client can keep keybinds, macros and interface settings on the server instead of in its WTF folder. This
/// server stores no such copy, and the client does not treat an empty answer as "nothing here": on every login it
/// renames `bindings-cache.wtf` to `bindings-cache.old` and writes a cache with the defaults, so a player's binds
/// are gone after each login and rebinding cannot win - deleted cache files included. These cvars keep the client
/// on its own files. `synchronizeSettings` covers the interface settings that go with them.
const LOCAL_UI_SETTINGS: [&str; 4] = ["synchronizeConfig", "synchronizeBindings", "synchronizeMacros", "synchronizeSettings"];
/// Where the client reads the login ticket. The live client is the Battle.net product `wowf`, the Classic beta was
/// `WoW`; both are written because each client only reads its own one.
#[cfg(not(target_os = "macos"))]
const LAUNCH_OPTIONS: [&str; 2] = [
    r"Software\Blizzard Entertainment\Battle.net\Launch Options\WoW",
    r"Software\Blizzard Entertainment\Battle.net\Launch Options\WoWF",
];

/// WTF/Config.wtf and WTF/ForeverLauncher.wtf: the portal and the client's own language, set before every start.
///
/// The client saves its settings when it closes and writes `SET portal "EU"` back, so both files are set again on
/// every start. The language is read from the client itself on every start (`installed_languages`): a saved
/// `textLocale` of an older client install - the German value an older launcher forced on an English client - is
/// replaced by what this install actually has, and `audioLocale` is only written for a language the client has as
/// voice. Both files stay writable: the client also saves keybinds and macros into the WTF folder, and a read-only
/// file there made it drop those writes (players got their keybinds reset after every loading screen). The portal
/// is rewritten before each start either way, so the game cannot end up at Blizzard. Keybinds and macros are also
/// pinned to these files (`LOCAL_UI_SETTINGS`): this server keeps no copy of them, and a client that asks for one
/// rewrites the player's cache with defaults on every login.
pub fn write_wtf(settings: &Settings) -> Result<(), String> {
    let dir = Path::new(&settings.game_dir).join("WTF");
    std::fs::create_dir_all(&dir).map_err(|e| tf("wtf_folder", &[&e]))?;
    // a read-only WTF (or a read-only bindings-cache.wtf inside it) is what silently kills keybinds, see
    // `make_writable`
    let freed = make_writable(&dir);
    if freed > 0 {
        crate::config::log_line(format!(
            "wtf: {freed} read-only item(s) made writable (the client cannot save keybinds otherwise)"
        ));
    }
    let languages = crate::config::installed_languages(Path::new(&settings.game_dir));
    // the installed language wins over the saved one; without `.build.info` the saved value is all we know
    let text = languages
        .text_locale(&settings.locale)
        .or_else(|| (!settings.locale.is_empty()).then(|| settings.locale.clone()));
    // a voice language the client does not have cannot be used: the client keeps its own audio choice
    let audio = text.as_deref().and_then(|t| languages.speech_locale(t));
    // both stay writable: the client saves settings, keybinds and macros there
    write_portal(&dir, settings, BASE_WTF, text.as_deref(), audio.as_deref())?;
    write_portal(&dir, settings, WTF_NAME, text.as_deref(), audio.as_deref())
}

/// The client saves keybinds, macros and interface settings into its WTF folder and drops every write it cannot make.
/// A read-only `WTF`, or a single read-only `bindings-cache.wtf` inside it, therefore leaves the player with the
/// defaults: the binds look right until the next loading screen and are gone afterwards - and a player who never
/// restarts the client sees it "reset itself" in the middle of the session. Older launcher builds made the folder
/// read-only on purpose, and a game folder copied from a read-only source keeps the flag.
///
/// Every start clears that flag (Windows attribute, Unix mode) down to the character folders and returns how many
/// entries had to be changed, for `launcher.log`.
pub(crate) fn make_writable(dir: &Path) -> usize {
    let mut changed = 0;
    let mut stack = vec![dir.to_path_buf()];
    // WTF/Account/<account>/<realm>/<character> is the deepest place a setting can sit
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() && stack.len() < 8 {
                stack.push(path.clone());
            }
            if !meta.permissions().readonly() {
                continue;
            }
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(if meta.is_dir() { 0o755 } else { 0o644 });
            }
            if std::fs::set_permissions(&path, perms).is_ok() {
                changed += 1;
            }
        }
    }
    changed
}

fn write_portal(
    dir: &Path,
    settings: &Settings,
    name: &str,
    text: Option<&str>,
    audio: Option<&str>,
) -> Result<(), String> {
    let path = dir.join(name);
    let shown = path.display().to_string();
    // an earlier start, or an older launcher, may have left the file read-only
    set_mode(&path, 0o644);
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let mut wanted: Vec<(&str, String)> = vec![("portal", settings.server.portal.clone())];
    // the portal is always ours, the voice language only when we write it - a leftover one is removed, because a
    // forced language the client does not have is what made English clients talk German
    let mut replaced = vec!["portal", "audioLocale"];
    // keybinds, macros and interface settings stay in this file, never on the server (see LOCAL_UI_SETTINGS).
    // Forced on every start like the portal, so a client that switched it on again cannot take them away.
    for key in LOCAL_UI_SETTINGS {
        wanted.push((key, "0".to_string()));
        replaced.push(key);
    }
    if let Some(t) = text {
        wanted.push(("textLocale", t.to_string()));
        replaced.push("textLocale");
    }
    if let Some(a) = audio {
        wanted.push(("audioLocale", a.to_string()));
    }
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !replaced.iter().any(|k| l.starts_with(&format!("SET {k} "))))
        .map(str::to_string)
        .collect();
    for (k, v) in wanted {
        lines.push(format!("SET {k} \"{v}\""));
    }
    std::fs::write(&path, lines.join("\r\n") + "\r\n").map_err(|e| format!("{shown} : {e}"))?;
    // read back: a portal that did not make it into the file must not be discovered by the game
    let back = std::fs::read_to_string(&path).map_err(|e| format!("{shown} : {e}"))?;
    let want_line = format!("SET portal \"{}\"", settings.server.portal);
    if !back.lines().any(|l| l.trim() == want_line) {
        return Err(tf("wtf_not_written", &[&shown]));
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

/// Windows has no mode bits: "Read-only" in the file properties is the attribute, and an older launcher or Blizzard's
/// own support advice can leave it set. Clear it before writing, on every platform.
#[cfg(not(unix))]
fn set_mode(path: &Path, mode: u32) {
    let _ = mode;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

/// Stores the login ticket where the client reads it with -launcherlogin.
#[cfg(windows)]
pub fn write_launch_options(_settings: &Settings, portal: &str, ticket: &str, game_account: &str) -> Result<(), String> {
    use windows::core::HSTRING;
    use windows::Win32::System::Registry::*;
    let blob = crate::dpapi::protect(ticket.as_bytes())?;
    for path in LAUNCH_OPTIONS {
        unsafe {
            let mut key = HKEY::default();
            // KEY_READ as well: the self-test below reads the value back with RegQueryValueExW, which a
            // KEY_WRITE handle is not allowed to do (found by the Windows smoke, 1.4.7)
            RegCreateKeyExW(HKEY_CURRENT_USER, &HSTRING::from(path), 0, None, REG_OPTION_NON_VOLATILE, KEY_WRITE | KEY_READ, None, &mut key, None)
                .ok()
                .map_err(|e| tf("registry", &[&e]))?;
            let set_str = |name: &str, value: &str| {
                let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
                RegSetValueExW(key, &HSTRING::from(name), 0, REG_SZ, Some(bytes)).ok()
            };
            let r = set_str("CONNECTION_STRING", portal)
                .and_then(|_| set_str("GAME_ACCOUNT", game_account))
                .and_then(|_| RegSetValueExW(key, &HSTRING::from("WEB_TOKEN"), 0, REG_BINARY, Some(&blob)).ok());
            // self-test: the ticket is read back and decrypted again, so a value that did not end up in the
            // registry (or that the game cannot decrypt) is named here instead of a client that cannot log in
            let broken = r.is_ok() && !ticket_read_back(key, ticket, &blob);
            let _ = RegCloseKey(key);
            r.map_err(|e| tf("registry", &[&e]))?;
            if broken {
                return Err(tf("ticket_broken", &[&path]));
            }
        }
    }
    Ok(())
}

/// Reads the ticket back from the registry and decrypts it: same value, same user, same entropy. A half-written
/// REG_BINARY, the ticket of another Windows user or one protected with other entropy is what only this read-back
/// tells apart - before a client that cannot log in.
#[cfg(windows)]
unsafe fn ticket_read_back(
    key: windows::Win32::System::Registry::HKEY,
    ticket: &str,
    blob: &[u8],
) -> bool {
    use windows::core::HSTRING;
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_VALUE_TYPE};
    let name = HSTRING::from("WEB_TOKEN");
    let mut kind = REG_VALUE_TYPE::default();
    let mut len = 0u32;
    if RegQueryValueExW(key, &name, None, Some(&mut kind), None, Some(&mut len)).is_err() || len == 0 {
        return false;
    }
    let mut buf = vec![0u8; len as usize];
    if RegQueryValueExW(key, &name, None, Some(&mut kind), Some(buf.as_mut_ptr()), Some(&mut len)).is_err() {
        return false;
    }
    buf.truncate(len as usize);
    buf == blob && crate::dpapi::unprotect(&buf).map(|plain| plain == ticket.as_bytes()).unwrap_or(false)
}

/// The registry file body: the launch options of both products, and Wine's crash dialog switched off. A crashed
/// client then exits instead of leaving a winedbg process that waits for a click it will never get.
#[cfg(target_os = "linux")]
fn launch_options_reg(portal: &str, ticket: &str, game_account: &str) -> Vec<u8> {
    use crate::dpapi::{wine, WEB_TOKEN_ENTROPY};
    let blob = wine::protect(ticket.as_bytes(), wine::PROTON_USER, &WEB_TOKEN_ENTROPY);
    let hexdata: Vec<String> = blob.iter().map(|b| format!("{b:02x}")).collect();
    let section = |path: &str| {
        format!(
            "[HKEY_CURRENT_USER\\{path}]\r\n\"WEB_TOKEN\"=hex:{}\r\n\"GAME_ACCOUNT\"=\"{game_account}\"\r\n\"CONNECTION_STRING\"=\"{portal}\"\r\n",
            hexdata.join(",")
        )
    };
    // Wine's crash dialog is switched off in the same file: a crashed client must exit, not leave a winedbg
    // waiting for a click it will never get - that is what filled players' memory
    let content = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n{}\r\n{}\r\n[HKEY_CURRENT_USER\\Software\\Wine\\WineDbg]\r\n\"ShowCrashDialog\"=dword:00000000\r\n",
        section(LAUNCH_OPTIONS[0]),
        section(LAUNCH_OPTIONS[1])
    );
    // regedit files are UTF-16 LE with a BOM; Wine sees the Linux file system as Z:
    let mut bytes = vec![0xFF, 0xFE];
    for u in content.encode_utf16() {
        bytes.extend(u.to_le_bytes());
    }
    bytes
}

/// Linux: the same values in the prefix registry, through `reg import` (the Wine DPAPI blob is built here).
#[cfg(target_os = "linux")]
pub fn write_launch_options(settings: &Settings, portal: &str, ticket: &str, game_account: &str) -> Result<(), String> {
    let bytes = launch_options_reg(portal, ticket, game_account);
    // the same ticket as last time needs no second Wine session: its own start is expensive enough
    use sha1::{Digest, Sha1};
    let digest = hex::encode(Sha1::digest(&bytes));
    let stamp = crate::config::config_dir().join("launch-options.sha1");
    if std::fs::read_to_string(&stamp).map(|s| s.trim() == digest.as_str()).unwrap_or(false) {
        return Ok(());
    }
    let dir = crate::config::config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join("launch-options.reg");
    std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
    let wine_path = format!("Z:{}", file.to_string_lossy().replace('/', "\\"));
    let res = crate::system::run_in_prefix(settings, &["reg", "import", &wine_path]);
    let _ = std::fs::remove_file(&file);
    if res.is_ok() {
        let _ = std::fs::write(&stamp, digest);
    }
    res
}

#[cfg(windows)]
pub fn spawn(settings: &Settings) -> Result<Child, String> {
    use std::os::windows::process::CommandExt;
    // CREATE_SUSPENDED: the image - and any key table the client ships in it - is mapped before the first
    // instruction runs, so the patcher writes the server key before the client can read Blizzard's. lib.rs resumes
    // the client once that pass ran (and resumes it on any early return, so it can never stay frozen).
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    Command::new(settings.exe())
        .args(["-launcherlogin", "-config", WTF_NAME])
        .current_dir(&settings.game_dir)
        .creation_flags(CREATE_SUSPENDED)
        .spawn()
        .map_err(|e| tf("launch_failed", &[&crate::config::LIVE_EXE, &e]))
}

#[cfg(target_os = "linux")]
pub fn spawn(settings: &Settings) -> Result<Child, String> {
    // the folder exists and is marked with the runner that creates it, before Wine is asked to look at it
    crate::system::prepare_prefix(settings)?;
    let (runner, mut env) = crate::system::runner(settings)?;
    // no debug output (it costs memory and floods game.log), and a 64-bit prefix when one is created now;
    // Wine's crash dialog is switched off with the launch options
    env.push(("WINEDEBUG".into(), "-all".into()));
    env.push(("WINEARCH".into(), "win64".into()));
    let mut cmd: Vec<String> = runner;
    cmd.push(settings.exe().to_string_lossy().into_owned());
    cmd.extend(["-launcherlogin", "-config", WTF_NAME].map(String::from));
    let l = &settings.linux;
    if l.gamescope && crate::system::which("gamescope") {
        // gamescope starts its own Xwayland with a US keyboard unless told otherwise
        let (layout, variant) = l.keyboard.split_once('+').unwrap_or((l.keyboard.as_str(), ""));
        if !layout.is_empty() {
            env.push(("XKB_DEFAULT_LAYOUT".into(), layout.into()));
        }
        if !variant.is_empty() {
            env.push(("XKB_DEFAULT_VARIANT".into(), variant.into()));
        }
        let mut wrapped = vec!["gamescope".to_string()];
        wrapped.extend(l.gamescope_args.split_whitespace().map(String::from));
        wrapped.push("--".into());
        wrapped.extend(cmd);
        cmd = wrapped;
    }
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]).envs(env).current_dir(&settings.game_dir);
    // its own process group: when the game ends or crashes, the whole Wine tree goes with it instead of leaving
    // a wineserver, conhost.exe and winedbg behind (see end_session in lib.rs)
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // started from the desktop there is no terminal: every message umu or Proton prints would be lost, so the
    // output of this start goes to game.log next to settings.json (fresh file per start)
    if let Some(log) = crate::config::log_file("game.log", true) {
        crate::config::log_line(format!("game: {} (output in game.log)", cmd.join(" ")));
        if let Ok(also) = log.try_clone() {
            command.stdout(Stdio::from(also)).stderr(Stdio::from(log));
        }
    }
    crate::system::clean_env(&mut command)
        .spawn()
        .map_err(|e| tf("launch_failed", &[&cmd[0], &e]))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// UTF-16 LE with the regedit BOM back to text.
    fn decode(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    }

    #[test]
    fn launch_options_reg_has_both_products_and_no_crash_dialog() {
        let bytes = launch_options_reg("trinity.actual.battle.net:48989", "ticket", "WoW1");
        let text = decode(&bytes);
        assert!(text.starts_with("Windows Registry Editor Version 5.00"));
        assert!(text.contains(r"Launch Options\WoW"));
        assert!(text.contains(r"Launch Options\WoWF"));
        assert!(text.contains("CONNECTION_STRING\"=\"trinity.actual.battle.net:48989\""));
        assert!(text.contains("GAME_ACCOUNT\"=\"WoW1\""));
        // a crashed client must exit instead of waiting in a winedbg dialog
        assert!(text.contains("ShowCrashDialog\"=dword:00000000"));
    }
}

/// The WTF files are the place the client's language is decided from: these tests pin that a stale value cannot
/// survive and that no voice language is forced on a client that does not have it.
#[cfg(test)]
mod wtf_tests {
    use super::*;

    /// A live client install whose `.build.info` carries these tags, plus the settings that point at it.
    fn settings(name: &str, tags: &str, locale: &str) -> Settings {
        let root = std::env::temp_dir().join(format!("forever-launcher-wtf-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let game = root.join(crate::config::LIVE_DIR);
        std::fs::create_dir_all(&game).unwrap();
        if !tags.is_empty() {
            let header = "Branch!STRING:0|Tags!STRING:0|Version!STRING:0|Product!STRING:0";
            std::fs::write(root.join(".build.info"), format!("{header}\neu|{tags}||wowf\n")).unwrap();
        }
        Settings { game_dir: game.to_string_lossy().into_owned(), locale: locale.into(), ..Default::default() }
    }

    /// The WTF file as written, with what an older launcher left in it.
    fn configure(settings: &Settings, body: &[&str]) -> String {
        let dir = Path::new(&settings.game_dir).join("WTF");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(BASE_WTF), body.join("\r\n") + "\r\n").unwrap();
        write_wtf(settings).unwrap();
        let text = std::fs::read_to_string(dir.join(BASE_WTF)).unwrap();
        let _ = std::fs::remove_dir_all(Path::new(&settings.game_dir).parent().unwrap());
        text
    }

    #[test]
    fn an_english_client_is_not_given_german_text_or_voice() {
        // the player's launcher still carries deDE, the client installed since then is English
        let settings = settings("english", "Windows x86_64 EU? enUS text?:Windows x86_64 EU? enUS speech?", "deDE");
        let text = configure(&settings, &["SET textLocale \"deDE\"", "SET audioLocale \"deDE\"", "SET portal \"EU\""]);
        assert!(text.contains("SET textLocale \"enUS\""), "{text}");
        assert!(text.contains("SET audioLocale \"enUS\""), "{text}");
        assert!(!text.contains("deDE"), "{text}");
    }

    #[test]
    fn a_german_client_keeps_german_text_and_voice() {
        let settings = settings("german", "OSX x86_64 EU? deDE text?:OSX x86_64 EU? deDE speech?", "enUS");
        let text = configure(&settings, &["SET portal \"EU\""]);
        assert!(text.contains("SET textLocale \"deDE\""), "{text}");
        assert!(text.contains("SET audioLocale \"deDE\""), "{text}");
    }

    #[test]
    fn no_voice_language_is_written_when_the_client_has_none() {
        // English text, no English voices installed: the client keeps its own audio setting
        let settings = settings("no-voice", "Windows x86_64 EU? enUS text?", "deDE");
        let text = configure(&settings, &["SET audioLocale \"deDE\"", "SET portal \"EU\""]);
        assert!(text.contains("SET textLocale \"enUS\""), "{text}");
        assert!(!text.contains("audioLocale"), "{text}");
    }

    #[test]
    fn without_build_info_the_saved_language_stays() {
        let settings = settings("unknown", "", "deDE");
        let text = configure(&settings, &["SET portal \"EU\""]);
        assert!(text.contains("SET textLocale \"deDE\""), "{text}");
        assert!(!text.contains("audioLocale"), "{text}");
    }

    /// The client must not fetch its keybinds from the server: it would replace the player's cache with defaults on
    /// every login (the reason a player's binds did not survive rebinding). A value an older start left behind is
    /// replaced, not duplicated.
    #[test]
    fn keybinds_stay_in_the_local_files() {
        let settings = settings("synchronize", "Windows x86_64 EU? enUS text?", "enUS");
        let text = configure(
            &settings,
            &["SET portal \"EU\"", "SET synchronizeBindings \"1\"", "SET synchronizeMacros \"1\""],
        );
        for key in LOCAL_UI_SETTINGS {
            assert!(text.lines().any(|l| l.trim() == format!("SET {key} \"0\"")), "{key} missing in {text}");
            assert_eq!(text.matches(&format!("SET {key} ")).count(), 1, "{key} duplicated in {text}");
        }
        assert!(!text.contains("synchronizeBindings \"1\""), "{text}");
    }

    #[test]
    fn the_portal_is_always_written() {
        let settings = settings("portal", "Windows x86_64 EU? enUS text?", "enUS");
        let text = configure(&settings, &["SET portal \"EU\"", "SET gxWindow \"1\""]);
        assert!(text.contains("SET portal \"trinity.actual.battle.net\""), "{text}");
        // settings the launcher does not own stay as the client wrote them
        assert!(text.contains("SET gxWindow \"1\""), "{text}");
    }
}

/// Runs only in the Windows smoke job (`FOREVER_LIVE_TESTS=1`): the DPAPI self-test a real start does - the
/// ticket is protected, written to the registry and read back decrypted, exactly as `write_launch_options` does.
#[cfg(all(test, windows))]
mod live {
    #[test]
    fn dpapi_and_registry_self_test() {
        if std::env::var_os("FOREVER_LIVE_TESTS").is_none() {
            return;
        }
        let ticket = "TC-0123456789ABCDEF0123456789ABCDEF01234567";
        let result = super::write_launch_options(
            &crate::config::Settings::default(),
            "127.0.0.1:48989",
            ticket,
            "WoW1",
        );
        println!("smoke: dpapi protect -> registry -> read back -> unprotect: {result:?}");
        assert!(result.is_ok(), "{result:?}");
    }
}
