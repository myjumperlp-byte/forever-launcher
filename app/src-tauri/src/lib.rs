mod api;
mod ca;
mod config;
// macOS: only the entropy is used (see macos.rs); the rest is kept for its tests
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod dpapi;
mod game;
mod i18n;
#[cfg(target_os = "macos")]
mod macos;
// macOS: the game may not reach private addresses, so it is pointed at loopback and relayed from there
#[cfg(target_os = "macos")]
mod relay;
// macOS: no external memory patch (see macos.rs); kept for its tests
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod patcher;
mod realm;
mod system;
mod update;

use config::{Session, Settings};
use i18n::{t, tf};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
#[cfg(not(target_os = "macos"))]
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

#[cfg(windows)]
pub use system::admin_setup;

struct AppState {
    settings: Mutex<Settings>,
    playing: AtomicBool,
    /// This start crossed a login epoch: the password is asked for once (cleared by a successful login).
    forced_login: AtomicBool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    settings: Settings,
    email: Option<String>,
    /// Address of the session a new login epoch dropped: prefills the login form.
    prefill_email: Option<String>,
    /// Why the password is asked for again, until the first login since the new epoch happened.
    login_notice: Option<String>,
    platform: &'static str,
    version: &'static str,
    locales: &'static [&'static str],
    runners: Vec<(String, String)>,
    game_found: bool,
    game_version: Option<String>,
    /// The file the launcher starts: what the notice above the Play button names when it is missing.
    game_exe: Option<String>,
    playing: bool,
    /// The client build and the one the realm runs, when they differ: shown above the Play button, not enforced.
    build_mismatch: Option<BuildMismatch>,
    /// The client's Cache folder, offered once for clearing (the player confirms first, see `clear_client_cache`).
    cache_offer: Option<config::CacheOffer>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BuildMismatch {
    installed: String,
    expected: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct GameEvent {
    kind: &'static str,
    message: String,
}

fn emit(app: &AppHandle, kind: &'static str, message: impl Into<String>) {
    let message = message.into();
    // the UI shows it and launcher.log keeps it: a start that fails in the game - a key store the patcher never
    // found, a key it could not write - has to be readable afterwards without a screen
    log_line(format!("{kind}: {message}"));
    let _ = app.emit("game", GameEvent { kind, message });
}

/// One line in launcher.log (same folder as settings.json): what was written where and how the start went,
/// so a wrong portal or a missing macOS permission can be read without a terminal.
fn log_line(message: impl AsRef<str>) {
    config::log_line(message);
}

fn runners() -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        let mut r = system::list_protons();
        r.push((t("wine_system").into(), "wine".into()));
        r
    }
    #[cfg(not(target_os = "linux"))]
    Vec::new()
}

#[tauri::command]
fn get_state(state: State<AppState>) -> Snapshot {
    let settings = state.settings.lock().unwrap().clone();
    let email = Session::load().map(|s| s.email);
    Snapshot {
        game_found: settings.game_found(),
        game_version: config::installed_version(&settings.resolved_game_dir()),
        game_exe: (!settings.game_dir.is_empty()).then(|| settings.exe().to_string_lossy().into_owned()),
        prefill_email: email.clone().or_else(config::prefill_email),
        login_notice: state.forced_login.load(Ordering::SeqCst).then(|| t("login_after_migration").to_string()),
        email,
        platform: if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" },
        version: env!("CARGO_PKG_VERSION"),
        locales: config::LOCALES,
        runners: runners(),
        playing: state.playing.load(Ordering::SeqCst),
        build_mismatch: settings
            .client_build_mismatch(&realm::accepted())
            .map(|(installed, expected)| BuildMismatch { installed, expected }),
        cache_offer: config::cache_offer(&settings),
        settings,
    }
}

#[tauri::command]
fn save_settings(state: State<AppState>, settings: Settings) -> Result<(), String> {
    let mut settings = settings;
    if settings.server.portal.is_empty() {
        settings.server = Default::default();
    }
    // someone who picked the install root: keep the channel folder the game is started from
    if !settings.game_dir.trim().is_empty() {
        settings.game_dir = settings.resolved_game_dir().to_string_lossy().into_owned();
    }
    settings.save().map_err(|e| e.to_string())?;
    *state.settings.lock().unwrap() = settings;
    Ok(())
}

/// Clears the client's `Cache` folder - only after the player confirmed it in the UI, and only once per install
/// root (see `config::clear_cache_once`). Never called at start: a clear at every start would cost the player the
/// client's indexed data each time.
#[tauri::command]
fn clear_client_cache(state: State<AppState>) -> Result<Option<usize>, String> {
    let settings = state.settings.lock().unwrap().clone();
    match config::clear_cache_once(&settings) {
        Ok(Some(entries)) => {
            log_line(format!("cache: cleared ({entries} entries)"));
            Ok(Some(entries))
        }
        Ok(None) => {
            log_line("cache: already cleared for this folder");
            Ok(None)
        }
        Err(e) => {
            // a failure here is a warning for the player, never a reason a start would not happen
            log_line(format!("cache: not cleared ({e})"));
            Err(e)
        }
    }
}

/// Language of the messages sent by the Rust side (the UI resolves "system language" itself).
#[tauri::command]
fn set_language(language: String) {
    i18n::set(&language);
}

/// Language installed with the client in that folder (to preselect it).
#[tauri::command]
fn detect_locale(game_dir: String) -> Option<String> {
    config::installed_locale(&config::game_dir(std::path::Path::new(&game_dir)))
}

/// The folder the game really starts from: the picked one, or the `_forever_` / `_classic_beta_` folder inside it,
/// so a player who picks "World of Warcraft" does not keep a folder that holds no Wow.exe.
#[tauri::command]
fn resolve_game_dir(game_dir: String) -> String {
    config::game_dir(std::path::Path::new(&game_dir)).to_string_lossy().into_owned()
}

#[tauri::command]
async fn login(state: State<'_, AppState>, email: String, password: String) -> Result<String, String> {
    let server = state.settings.lock().unwrap().server.clone();
    ca::refresh(&server).await;
    let api = api::Api::new(&server).await?;
    let ticket = api.login(email.trim(), &password).await?;
    let token = api.remember(&ticket).await?;
    let check = api.launcher_login(&token.token).await?;
    Session { email: check.email.clone(), token: token.token, expires: token.expires }
        .save()
        .map_err(|e| tf("session_save", &[&e]))?;
    // the login epoch is satisfied: the notice and the prefill of the dropped session are done
    state.forced_login.store(false, Ordering::SeqCst);
    config::forget_prefill_email();
    Ok(check.email.to_lowercase())
}

#[tauri::command]
async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    if let Some(s) = Session::load() {
        let server = state.settings.lock().unwrap().server.clone();
        if let Ok(api) = api::Api::new(&server).await {
            api.forget(&s.token).await;
        }
    }
    Session::clear();
    Ok(())
}

#[derive(Serialize)]
struct Status {
    online: bool,
}

#[tauri::command]
async fn server_status(state: State<'_, AppState>) -> Result<Status, String> {
    let s = state.settings.lock().unwrap().server.clone();
    // Only the bnetserver is probed, and over TLS: a bare TCP connect to the world port would take one of the
    // server's Network.ConnectionsPerIp slots, and a login that just failed leaves its sockets open - the retry
    // players then make is refused because of the check that was meant to help them.
    Ok(Status { online: api::login_open(&s).await })
}

/// Newest published launcher build, when it is newer than this one.
#[tauri::command]
async fn check_update() -> Result<Option<update::UpdateInfo>, String> {
    update::check().await
}

/// Reads the client builds the realm accepts (see `realm`), then the UI asks `get_state` again: the banner above
/// the Play button follows that list, so it does not stay up for a client the realm runs.
#[tauri::command]
async fn check_client() -> Vec<String> {
    realm::refresh().await
}

/// Downloads the newest build so that the restart puts it in place. Returns the version.
#[tauri::command]
async fn install_update() -> Result<String, String> {
    update::install().await
}

/// Starts the launcher again; a just downloaded update is swapped in on the way (one restart, not two).
#[tauri::command]
fn relaunch() {
    update::apply_pending();
    update::restart();
}

#[tauri::command]
async fn news(state: State<'_, AppState>) -> Result<Vec<api::NewsItem>, String> {
    let website = state.settings.lock().unwrap().server.website.clone();
    if website.is_empty() {
        return Ok(Vec::new());
    }
    api::news(&website).await
}

#[tauri::command]
async fn checks(state: State<'_, AppState>) -> Result<system::Checks, String> {
    let settings = state.settings.lock().unwrap().clone();
    ca::refresh(&settings.server).await;
    tokio::task::spawn_blocking(move || system::check(&settings)).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn repair(state: State<'_, AppState>) -> Result<system::Checks, String> {
    let settings = state.settings.lock().unwrap().clone();
    ca::refresh(&settings.server).await;
    tokio::task::spawn_blocking(move || {
        system::repair(&settings)?;
        Ok(system::check(&settings))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Linux: ends the Wine session of the prefix right now. Returns the number of processes that were attached,
/// so the player sees that something actually happened.
#[tauri::command]
fn cleanup_wine(state: State<AppState>) -> Result<usize, String> {
    #[cfg(target_os = "linux")]
    {
        let prefix = state.settings.lock().unwrap().linux.prefix.clone();
        let (before, kb) = system::wine_processes(&prefix);
        system::wineserver_kill(&prefix);
        let (after, _) = system::wine_processes(&prefix);
        log_line(format!("wine: cleanup, {before} processes ({} MiB) before, {after} after", kb / 1024));
        Ok(before)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state;
        Err(t("linux_only").into())
    }
}

/// Linux: moves the prefix aside (nothing deleted) so the next start creates a fresh one.
#[tauri::command]
fn reset_prefix(state: State<AppState>) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        if state.playing.load(Ordering::SeqCst) {
            return Err(t("already_running").into());
        }
        let settings = state.settings.lock().unwrap().clone();
        let backup = system::reset_prefix(&settings)?;
        log_line(format!("prefix: reset, old prefix kept at {backup}"));
        Ok(backup)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state;
        Err(t("linux_only").into())
    }
}

#[tauri::command]
async fn play(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    if state.playing.swap(true, Ordering::SeqCst) {
        return Err(t("already_running").into());
    }
    let settings = state.settings.lock().unwrap().clone();
    let result = start(&app, settings).await;
    if result.is_err() {
        state.playing.store(false, Ordering::SeqCst);
    }
    result
}

async fn start(app: &AppHandle, settings: Settings) -> Result<(), String> {
    if !settings.game_found() {
        return Err(tf("game_not_found", &[&settings.exe().to_string_lossy()]));
    }
    // A different build is only noted, never a refusal: the realm also accepts slightly newer clients
    // (Realm.AlsoAcceptBuilds), and after an automatic Battle.net update the player cannot go back anyway.
    if let Some((installed, expected)) = settings.client_build_mismatch(&realm::accepted()) {
        log_line(format!("client: build {installed}, the realm runs {expected} (starting anyway)"));
    }
    let session = Session::load().ok_or(t("login_first"))?;
    emit(app, "step", t("step_connecting"));
    // the server may have regenerated its certificates since this launcher was built
    ca::refresh(&settings.server).await;
    // The CA has to be in place *before* the check below: the handshake verifies against the store the CA is
    // installed into, and a fresh PC has it in neither. Installing first is what turns a start that fails before
    // it ever reached the game into one prompt (report 1.4.11, B1).
    let ca_settings = settings.clone();
    let renewed = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let renewed = system::ensure_ca(&ca_settings)?;
        log_line(if renewed { "ca: trust renewed" } else { "ca: already trusted" });
        Ok(renewed)
    })
    .await
    .map_err(|e| e.to_string())??;
    // the certificate the client will see is checked here (chain, name, expiry), before the client is started
    emit(app, "step", t("step_tls"));
    if let Some(days) = ca::preflight(&settings.server).await? {
        // the client still accepts it: a certificate that runs out soon is renewed in time, not a refusal
        if ca::expiry_is_warning(days) {
            emit(app, "warn", tf("cert_expiring", &[&days]));
        }
    }
    let api = api::Api::new(&settings.server).await?;
    let login = match api.launcher_login(&session.token).await {
        Err(e) if e == "expired" => {
            Session::clear();
            return Err(t("session_expired").into());
        }
        other => other?,
    };

    emit(app, "step", t("step_preparing"));
    let s = settings.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        // the game account the login answer names. Guessing "WoW1" when the server lists none only turned that into
        // a disconnect after the realm, so a missing account is an error the player can act on instead
        let account = login
            .game_accounts
            .first()
            .map(|a| a.name.clone())
            .ok_or_else(|| t("no_game_account").to_string())?;
        // macOS blocks the game's connections to the server's private address (Local Network privacy, no packet
        // leaves the machine); loopback is always allowed, so the client connects there and the launcher relays
        #[cfg(target_os = "macos")]
        let portal = format!("127.0.0.1:{}", s.server.bnet_port);
        #[cfg(not(target_os = "macos"))]
        let portal = format!("{}:{}", s.server.portal, s.server.bnet_port);
        log_line(format!("play: portal {portal}, game account {account}, ticket {} characters", login.login_ticket.len()));
        game::write_wtf(&s)?;
        log_line("wtf: portal set in Config.wtf and ForeverLauncher.wtf");
        #[cfg(not(target_os = "macos"))]
        game::write_launch_options(&s, &portal, &login.login_ticket, &account)?;
        #[cfg(target_os = "macos")]
        macos::write_launch_options(&portal, &login.login_ticket, &account)?;
        log_line("launch options: written and read back");
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())??;
    if renewed {
        emit(app, "log", t("cert_renewed"));
    }
    launch(app, settings).await
}

/// macOS: re-signed copy of the game with keypatch.dylib, followed through the library's log.
#[cfg(target_os = "macos")]
async fn launch(app: &AppHandle, settings: Settings) -> Result<(), String> {
    let (a, s) = (app.clone(), settings.clone());
    let copy = tokio::task::spawn_blocking(move || macos::prepare_copy(&s, |m| emit(&a, "step", m)))
        .await
        .map_err(|e| e.to_string())??;
    // the login and the world port are relayed from 127.0.0.1, so the game never talks to the private address
    let relay = relay::Relay::start(&settings.server.address, &[settings.server.bnet_port, settings.server.world_port])?;
    log_line(format!(
        "relay: {:?} -> {}",
        relay.ports(),
        settings.server.address
    ));
    emit(app, "step", t("step_launching"));
    log_line(format!("start: {}", copy.display()));
    let (child, log) = macos::spawn(&settings, &copy)?;
    let app = app.clone();
    std::thread::spawn(move || {
        // the relay has to live as long as the game: dropped when this thread ends, i.e. when the game closed
        emit(&app, "running", t("running"));
        match macos::watch(child, &log, |kind, m| emit(&app, kind, m)) {
            Ok(()) => emit(&app, "closed", t("closed")),
            Err(e) => emit(&app, "error", e),
        }
        drop(relay);
        log_line("relay: stopped");
        app.state::<AppState>().playing.store(false, Ordering::SeqCst);
    });
    Ok(())
}

/// Windows, Linux: the game is started, then the patcher writes the key into its memory.
#[cfg(not(target_os = "macos"))]
async fn launch(app: &AppHandle, settings: Settings) -> Result<(), String> {
    emit(app, "step", t("step_launching"));
    #[cfg(target_os = "linux")]
    {
        // nothing is playing at this point, so a Wine session still in the prefix is a leftover
        let prefix = settings.linux.prefix.clone();
        let (left, kb) = system::wine_processes(&prefix);
        if left > 0 {
            log_line(format!("wine: {left} leftover processes ({} MiB) in the prefix, ending them first", kb / 1024));
            system::wineserver_kill(&prefix);
        }
    }
    let patcher = patcher::Patcher::new(&settings.server.public_key, settings.server.region_group)?;
    let strict = settings.strict;
    let started = std::time::Instant::now();
    // the installed client build goes to session.log, so a report can name it next to the start it came from
    let client_build = config::installed_version(&settings.resolved_game_dir());
    let mut child = game::spawn(&settings)?;
    #[cfg(windows)]
    let mut suspended = SuspendedClient::new(child.id());
    #[cfg(target_os = "linux")]
    let session = settings.clone();
    let app = app.clone();
    let reaper_app = app.clone();
    std::thread::spawn(move || {
        // reap the started process (on Linux it is umu-run / gamescope, which may exit early)
        let child_pid = child.id();
        std::thread::spawn(move || {
            let status = child.wait();
            let seconds = started.elapsed().as_secs();
            let code = status.as_ref().ok().and_then(|s| s.code());
            // exit code and session time go to session.log, next to the patcher's own lines (see patcher/mod.rs)
            crate::config::session_log(&serde_json::json!({
                "event": "exit",
                "code": code,
                "seconds": seconds,
                "client": client_build,
            }));
            #[cfg(windows)]
            let message = match code {
                Some(code) => tf("session_exit", &[&code, &seconds]),
                None => tf("session_closed", &[&seconds]),
            };
            #[cfg(not(windows))]
            let message = {
                let _ = code;
                tf("session_closed", &[&seconds])
            };
            emit(&reaper_app, "session", message);
        });
        let first = wait_for_client(child_pid);
        match first {
            Some(mem) => {
                #[cfg(windows)]
                {
                    // the client is still suspended: its image is mapped, so a key table it ships is patched before
                    // the first instruction. Then it runs; the watcher below takes over for a store it builds at the
                    // login (that one is written while the client is stopped again)
                    let report = patcher.patch_now(&mem);
                    suspended.resume();
                    log_line(if report.patched.is_empty() {
                        "patcher: no key store in the image, patching after start"
                    } else {
                        "patcher: key written before the client started"
                    });
                    // no store in the image is a normal start (the client builds its table at the login), so only a
                    // store that was found and not written is worth a warning - with its reason, not just the address
                    if let Some((array, why)) = report.failed.first() {
                        emit(&app, "warn", tf("key_patch_incomplete", &[&format!("{array:#x}"), why]));
                    } else if let Some(f) = report.unwritable.first() {
                        emit(&app, "warn", tf("key_patch_incomplete", &[&format!("{:#x}", f.array), &f.reason]));
                    }
                }
                emit(&app, "running", t("running"));
                patcher.watch(
                    Box::new(mem),
                    |cur| {
                        let other = patcher::find_client()?;
                        let better = !cur.alive() || other.rss() > (current_rss(cur) * 2).max(50 * 1024);
                        (other_pid(&other) != cur.pid() && better).then(|| Box::new(other) as Box<dyn patcher::Memory>)
                    },
                    strict,
                    |ev| match ev {
                        patcher::Event::Log(m) => emit(&app, "log", m),
                        patcher::Event::Ready => emit(&app, "ready", t("ready")),
                        // ready only for a complete patch: a store the client kept must not look patched
                        patcher::Event::Warning(m) => emit(&app, "warn", m),
                        patcher::Event::Failed(m) => {
                            emit(&app, "error", m);
                            // strict: the client can never log in with the server's key, so it is ended instead
                            // of an unpatched login it could do nothing with
                            #[cfg(windows)]
                            let _ = patcher::terminate(child_pid);
                        }
                        patcher::Event::Closed => {}
                    },
                );
                emit(&app, "closed", t("closed"));
            }
            None => emit(&app, "error", t("not_started")),
        }
        #[cfg(target_os = "linux")]
        end_session(&session, child_pid);
        app.state::<AppState>().playing.store(false, Ordering::SeqCst);
    });
    Ok(())
}

use tauri::Manager;

/// Linux: the game is gone. End the process group it was started in and the Wine session of the prefix, so a
/// closed (or crashed) client leaves nothing behind. Only that group and that prefix - never a pattern kill.
#[cfg(target_os = "linux")]
fn end_session(settings: &Settings, pgid: u32) {
    let group = format!("-{pgid}");
    let _ = std::process::Command::new("kill").args(["-TERM", &group]).status();
    std::thread::sleep(Duration::from_millis(500));
    let _ = std::process::Command::new("kill").args(["-KILL", &group]).status();
    system::wineserver_kill(&settings.linux.prefix);
}

/// The client `game::spawn` started suspended. Dropping this resumes it, so no early return (or panic) can leave
/// the game frozen before its first instruction.
#[cfg(windows)]
struct SuspendedClient(Option<u32>);

#[cfg(windows)]
impl SuspendedClient {
    fn new(pid: u32) -> Self {
        Self(Some(pid))
    }

    fn resume(&mut self) {
        if let Some(pid) = self.0.take() {
            let threads = patcher::resume(pid);
            log_line(format!("game: resumed ({threads} thread(s))"));
        }
    }
}

#[cfg(windows)]
impl Drop for SuspendedClient {
    fn drop(&mut self) {
        self.resume();
    }
}

#[cfg(not(target_os = "macos"))]
fn other_pid(m: &patcher::ProcessMemory) -> u32 {
    use patcher::Memory;
    m.pid()
}

#[cfg(not(target_os = "macos"))]
fn current_rss(m: &dyn patcher::Memory) -> u64 {
    patcher::ProcessMemory::open(m.pid()).map(|p| p.rss()).unwrap_or(0)
}

#[cfg(not(target_os = "macos"))]
fn wait_for_client(child_pid: u32) -> Option<patcher::ProcessMemory> {
    #[cfg(windows)]
    if let Some(m) = patcher::ProcessMemory::open(child_pid) {
        return Some(m);
    }
    let _ = child_pid;
    for i in 0..180 {
        if let Some(m) = patcher::find_client() {
            return Some(m);
        }
        // the game is up long before this: a process that is there but cannot be opened (ptrace refused) would
        // otherwise stay invisible until the 3 minutes are over, and the only message left is the client's
        #[cfg(target_os = "linux")]
        if i == 9 {
            for line in patcher::diagnose() {
                log_line(format!("patcher: {line}"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = i;
        std::thread::sleep(Duration::from_secs(1));
    }
    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let settings = Settings::load();
    // every log line carries date, version, client build, pid and session id: fixed before the first line, so the
    // `update:`/`auth:`/`patcher:` lines of one start can be matched against a crash report
    config::init_log_context(config::installed_version(&settings.resolved_game_dir()));
    // before the window: a downloaded update is swapped in and the new build takes over. The noUpdate setting
    // pins the running build (one that kept changing on its own left players with four builds a day)
    if !settings.no_update {
        update::apply_pending();
    }
    // version and client build in launcher.log (the UI shows the version above the Play button): a report can name
    // the build it came from
    config::log_line(format!(
        "launcher: {} ({}), client build {}",
        env!("CARGO_PKG_VERSION"),
        if settings.no_update { "no update" } else { "update allowed" },
        settings
            .client_build_mismatch(&realm::accepted())
            .map(|(installed, _)| installed)
            .unwrap_or_else(|| "unknown".into()),
    ));
    // session.log starts with the start itself, not only with the first patch: the file then names the settings the
    // start ran with (strict or not, update pinned or not) next to the patch and exit lines
    config::session_log(&serde_json::json!({
        "event": "start",
        "strict": settings.strict,
        "no_update": settings.no_update,
        "game_dir": settings.game_dir,
    }));
    // a new login epoch drops the saved token once: the player types the password, which is what makes the server
    // store the 64-byte Battle.net key again
    let forced_login = config::enforce_auth_epoch();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(AppState {
            settings: Mutex::new(settings),
            playing: AtomicBool::new(false),
            forced_login: AtomicBool::new(forced_login),
        })
        .invoke_handler(tauri::generate_handler![
            get_state, save_settings, set_language, detect_locale, resolve_game_dir, login, logout, server_status, news, checks, repair, play,
            check_update, install_update, relaunch, check_client, cleanup_wine, reset_prefix, clear_client_cache
        ])
        .build(tauri::generate_context!())
        .expect("error while running Forever Launcher");
    app.run(|handle, event| {
        // the window is closing for good: a Wine session the game left behind would stay until the reboot
        if let tauri::RunEvent::Exit = event {
            #[cfg(target_os = "linux")]
            {
                let prefix = handle.state::<AppState>().settings.lock().unwrap().linux.prefix.clone();
                system::wineserver_kill(&prefix);
            }
            let _ = handle;
        }
    });
}
