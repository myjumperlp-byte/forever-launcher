//! Settings (game folder, language, Linux runner...), server definition and the saved login session.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Public half of the Ed25519 key built into stock TrinityCore (used by the forever branch too).
pub const STOCK_PUBLIC_KEY: &str = "02596F0D0C061A8B30745988FD72C59E29EC367FB0F341F28E0F08D037BAFC69";
/// Public certificate of the server's private CA (never the key).
pub const CA_PEM: &str = include_str!(concat!(env!("OUT_DIR"), "/forever_root_ca.crt"));

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Server {
    pub name: String,
    /// Host name the client and the certificate use.
    pub portal: String,
    /// Where that host name really is (IP or DNS name of the server).
    pub address: String,
    pub bnet_port: u16,
    pub rest_port: u16,
    pub world_port: u16,
    pub public_key: String,
    pub region_group: u32,
    pub website: String,
}

/// A build-time setting (FOREVER_SERVER_ADDRESS...), set by GitHub Actions from the repository variables.
fn built_in(value: Option<&'static str>, default: &str) -> String {
    value.filter(|v| !v.trim().is_empty()).unwrap_or(default).trim().to_string()
}

/// A build-time port (FOREVER_BNET_PORT...), for servers published through a tunnel with its own ports.
fn built_in_port(value: Option<&'static str>, default: u16) -> u16 {
    value.and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

/// Your server, from the FOREVER_SERVER_NAME / FOREVER_SERVER_ADDRESS / FOREVER_WEBSITE variables at build time.
/// Players can still change them in Settings > Server (advanced).
impl Default for Server {
    fn default() -> Self {
        Self {
            name: built_in(option_env!("FOREVER_SERVER_NAME"), "Forever"),
            portal: "trinity.actual.battle.net".into(),
            address: built_in(option_env!("FOREVER_SERVER_ADDRESS"), "127.0.0.1"),
            // one playit tunnel, three consecutive ports (48989 bnet, 48990 login REST, 48991 world)
            bnet_port: built_in_port(option_env!("FOREVER_BNET_PORT"), 48989),
            rest_port: built_in_port(option_env!("FOREVER_REST_PORT"), 48990),
            world_port: built_in_port(option_env!("FOREVER_WORLD_PORT"), 48991),
            public_key: STOCK_PUBLIC_KEY.into(),
            region_group: 8,
            website: built_in(option_env!("FOREVER_WEBSITE"), ""),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LinuxSettings {
    /// Proton folder (run through umu-run) or "wine".
    pub runner: String,
    pub prefix: String,
    pub gamescope: bool,
    pub gamescope_args: String,
    pub keyboard: String,
}

impl Default for LinuxSettings {
    fn default() -> Self {
        Self {
            runner: String::new(),
            prefix: home().join("Games/forever-wow").to_string_lossy().into_owned(),
            gamescope: false,
            gamescope_args: "-f".into(),
            keyboard: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub server: Server,
    /// The client's channel folder: `_forever_` (Wow.exe) or `_classic_beta_` (WowB.exe); the game .app on macOS.
    pub game_dir: String,
    /// textLocale / audioLocale, e.g. frFR.
    pub locale: String,
    /// Launcher language: fr, en, es, pt, or empty for the system language.
    pub language: String,
    pub linux: LinuxSettings,
    /// Give up a start that has no key store after the login window, instead of a silent unpatched login (see
    /// `patcher::Patcher::watch`).
    pub strict: bool,
    /// Keep the running build: a downloaded update waits until this setting is turned off again (see `update`).
    pub no_update: bool,
}

// `#[serde(default)]` fills a missing field with the type's own default, so `strict` would be `false` without this
// impl - an old settings.json would silently turn the gate off again.
impl Default for Settings {
    fn default() -> Self {
        Self {
            server: Server::default(),
            game_dir: String::new(),
            locale: String::new(),
            language: String::new(),
            linux: LinuxSettings::default(),
            strict: true,
            no_update: false,
        }
    }
}

/// Login kept between launches: the 30-day launcher token of the bnetserver, never the password.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub email: String,
    pub token: String,
    pub expires: u64,
}

/// Login epoch of this build. A build that raises it drops the saved 30-day token once, so every player makes one
/// full password login: that is what makes the server store the 64-byte Battle.net session key again (patch 0012,
/// see forever_docker/docs/session-key-column-split-2026-11-30.md). Raise it only together with such a change.
pub const AUTH_EPOCH: u32 = 1;

pub const LOCALES: &[&str] = &["frFR", "enUS", "enGB", "deDE", "esES", "esMX", "itIT", "ptBR", "ruRU", "koKR", "zhCN", "zhTW"];

pub fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir().unwrap_or_else(home).join("forever-launcher-app")
}

/// The client's cache folder: inside the client folder, next to `WTF` and `Interface`. On every install this
/// launcher starts, the resolved game folder *is* that client folder - `write_wtf` writes `game_dir/WTF` for the
/// same reason - so the cache is `game_dir/Cache` and never a `Cache` beside the channel folder.
///
/// Clearing it is a support step, not maintenance: the client rebuilds it, and clearing it at every start costs the
/// player the indexed data each time. So the launcher only *offers* it, deletes it after the player confirmed, and
/// remembers in `cache-cleared.json` that this client folder had its cache cleared once.
pub fn cache_dir_of(game_dir: &Path) -> PathBuf {
    game_dir.join(CACHE_DIR)
}

pub const CACHE_DIR: &str = "Cache";
const CACHE_CLEARED_FILE: &str = "cache-cleared.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CacheCleared {
    /// The client folder the cleared cache belonged to.
    pub game_dir: String,
    pub at: u64,
}

/// What `get_state` offers the UI: how many files the cache holds. An object, not the bare number, so an empty
/// cache (`0`) is still an offer and not "nothing to do".
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheOffer {
    pub entries: usize,
}

/// True when this client folder has had no cache clearing yet. A missing or unreadable marker counts as "not
/// cleared": the offer is only a question, so a wrong `true` costs one confirmation while a wrong `false` would
/// hide the step forever.
pub fn should_offer_cache(marker: Option<&str>, game_dir: &Path) -> bool {
    match marker.and_then(|text| serde_json::from_str::<CacheCleared>(text).ok()) {
        Some(done) => normalize(Path::new(&done.game_dir)) != normalize(game_dir),
        None => true,
    }
}

fn normalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn cache_marker() -> Option<String> {
    std::fs::read_to_string(config_dir().join(CACHE_CLEARED_FILE)).ok()
}

/// `Cache` in `game_dir`: a real directory, exactly that name, exactly that parent, never a symlink. A symlink would
/// make the delete follow it out of the game folder.
pub fn is_cache_dir(dir: &Path, game_dir: &Path) -> bool {
    dir.file_name().map(|n| n == CACHE_DIR).unwrap_or(false)
        && dir.parent() == Some(game_dir)
        && std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
}

fn count_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => count_files(&e.path()),
            _ => 1,
        })
        .sum()
}

/// The offer for the UI, if this install has a cache that was not cleared yet.
pub fn cache_offer(settings: &Settings) -> Option<CacheOffer> {
    let game = settings.resolved_game_dir();
    if !should_offer_cache(cache_marker().as_deref(), &game) {
        return None;
    }
    let dir = cache_dir_of(&game);
    if !is_cache_dir(&dir, &game) {
        return None;
    }
    Some(CacheOffer { entries: count_files(&dir) })
}

/// Deletes `<game dir>/Cache` and records it - only when no marker for this client folder exists yet.
/// `Ok(None)` means it was cleared before for this folder. An error leaves the client's files alone.
pub fn clear_cache_once(settings: &Settings) -> Result<Option<usize>, String> {
    clear_cache_once_in(&config_dir(), settings)
}

pub fn clear_cache_once_in(config: &Path, settings: &Settings) -> Result<Option<usize>, String> {
    let game = settings.resolved_game_dir();
    let marker = std::fs::read_to_string(config.join(CACHE_CLEARED_FILE)).ok();
    if !should_offer_cache(marker.as_deref(), &game) {
        return Ok(None);
    }
    let dir = cache_dir_of(&game);
    if !is_cache_dir(&dir, &game) {
        return Err(format!("no Cache folder in {}", game.display()));
    }
    let entries = count_files(&dir);
    // a read-only file stops `remove_dir_all` on Windows (a copied install can carry the attribute): the same
    // treatment `game::write_wtf` gives WTF
    let _ = crate::game::make_writable(&dir);
    std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let done = CacheCleared {
        game_dir: game.to_string_lossy().into_owned(),
        at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    write_private(&config.join(CACHE_CLEARED_FILE), &serde_json::to_vec(&done).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(Some(entries))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// A log file in the launcher's folder (`fresh`: truncated first), or None when it cannot be opened.
pub fn log_file(name: &str, fresh: bool) -> Option<std::fs::File> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if fresh {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    opts.open(dir.join(name)).ok()
}

/// What every log line carries, fixed once per process: the launcher version, the client build, the pid and a session
/// id. Without the id, a crash report, a `launcher.log` line and a `session.log` line of the same start cannot be
/// matched without guessing; the builds before 1.4.8 only wrote a time of day, without a date.
#[derive(Clone, Debug)]
pub struct LogContext {
    pub version: &'static str,
    pub client: String,
    pub pid: u32,
    pub session: String,
}

impl LogContext {
    fn new(client: Option<String>) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            client: client.filter(|c| !c.trim().is_empty()).unwrap_or_else(|| "unknown".into()),
            pid: std::process::id(),
            // no new dependency: `rand` is already here, and 64 random bits make two starts of one player collide
            // with a probability that does not matter for a log
            session: format!("{:016x}", rand::random::<u64>()),
        }
    }
}

static LOG_CONTEXT: OnceLock<LogContext> = OnceLock::new();

/// Fixes the log context of this process: `run()` calls it before the first line, with the client build of the
/// installed game (`None` when there is no install yet).
pub fn init_log_context(client: Option<String>) -> &'static LogContext {
    LOG_CONTEXT.get_or_init(|| LogContext::new(client))
}

/// The context for code that logs before `run()` did.
fn log_context() -> &'static LogContext {
    LOG_CONTEXT.get_or_init(|| LogContext::new(None))
}

/// This start's session id: the macOS keypatch library gets it and writes it into every `keypatch.log` line.
/// macOS only: no other build hands the id to code outside the launcher (the Windows log lines take it from
/// `log_prefix` directly), and a getter no build calls is a warning in every other build.
#[cfg(target_os = "macos")]
pub fn session_id() -> &'static str {
    &log_context().session
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `2026-12-05T16:05:28Z`: UTC with its date, so lines of two days apart cannot be mixed up. RFC3339 needs the
/// calendar, and a date crate for four numbers is not worth a dependency - days-to-date is the usual conversion
/// (Howard Hinnant's algorithm), tested against known epochs below.
pub fn rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Days since 1970-01-01 to (year, month, day) of the proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 }, month, day)
}

/// One line in launcher.log (what was written where and how the start went), so a wrong portal or a failing
/// umu can be read without a terminal. Every line carries date, version, client build, pid and session id.
pub fn log_line(message: impl AsRef<str>) {
    use std::io::Write;
    if let Some(mut file) = log_file("launcher.log", false) {
        let _ = writeln!(file, "{}", log_entry(log_context(), now_secs(), message.as_ref()));
    }
}

/// One complete `launcher.log` line: the context first, then the message unchanged. Separate from the file, so the
/// shape can be tested without writing into the player's folder.
fn log_entry(ctx: &LogContext, secs: u64, message: &str) -> String {
    format!("{} {message}", log_prefix(ctx, secs))
}

/// The part of a `launcher.log` line before the message: `2026-12-05T16:05:28Z v1.4.8 client=1.60.1.71309 pid=12345
/// session=9f3a1c7b2d4e6a80`. Separate so the shape can be tested without writing into the player's folder.
fn log_prefix(ctx: &LogContext, secs: u64) -> String {
    format!("{} v{} client={} pid={} session={}", rfc3339_utc(secs), ctx.version, ctx.client, ctx.pid, ctx.session)
}

fn json_text(text: &str) -> serde_json::Value {
    serde_json::Value::String(text.to_string())
}

/// One session.log line with this start's `ts`, `version`, `client`, `pid` and `session` added, or None when the entry
/// carries no `event`: a JSON line that names no event cannot be read later, so it is not written.
fn session_line(entry: &serde_json::Value, ctx: &LogContext, ts: &str) -> Option<serde_json::Value> {
    let mut object = entry.as_object()?.clone();
    if !object.contains_key("event") {
        return None;
    }
    for (key, value) in [
        ("ts", json_text(ts)),
        ("version", json_text(ctx.version)),
        ("client", json_text(&ctx.client)),
        ("pid", serde_json::json!(ctx.pid)),
        ("session", json_text(&ctx.session)),
    ] {
        object.entry(key.to_string()).or_insert(value);
    }
    Some(serde_json::Value::Object(object))
}

/// One JSON line in session.log: what a start did (patch time, key stores, restores, exit code, session time), so a
/// start that went wrong can be read afterwards without a debugger. The file stays next to settings.json. The context
/// fields are added here, so a caller only sets what is its own.
pub fn session_log(entry: &serde_json::Value) {
    use std::io::Write;
    let ctx = log_context();
    let ts = rfc3339_utc(now_secs());
    let Some(line) = session_line(entry, ctx, &ts) else {
        log_line(format!("session.log: entry without event, not written: {entry}"));
        return;
    };
    if let Some(mut file) = log_file("session.log", false) {
        let _ = writeln!(file, "{line}");
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)
}

/// Addresses the builds up to 1.0.0 shipped with: the LAN machine on the old ports.
const OLD_ADDRESSES: [&str; 2] = ["127.0.0.1", "192.168.178.42"];
/// bnet, login REST and world port before the playit tunnel (8081 and 8085 are not published any more).
const OLD_PORTS: (u16, u16, u16) = (1119, 8081, 8085);
/// Realm name 1.0.0 wrote into settings.json (there is no field for it, so it stayed forever).
const OLD_NAMES: [&str; 1] = ["Forever"];
/// Website of the LAN machine before the real site was published.
const OLD_WEBSITE: &str = "http://192.168.178.42:8088";

/// Replaces exactly those dead values with `built_in` (the server this build was compiled with), so a
/// settings.json written by an old launcher does not keep sending players to an address that no longer answers.
/// Anything the player typed in himself stays untouched. true: something changed.
fn migrate_server_to(server: &mut Server, built_in: &Server) -> bool {
    // a launcher built without FOREVER_SERVER_ADDRESS has the same address as its default: nothing to gain
    if OLD_ADDRESSES.contains(&built_in.address.as_str()) {
        return false;
    }
    let dead_address = OLD_ADDRESSES.contains(&server.address.trim());
    let old_ports = (server.bnet_port, server.rest_port, server.world_port) == OLD_PORTS;
    let mut changed = false;
    // the untouched 1.0.0 file: the LAN address together with the old ports
    if dead_address && old_ports {
        server.address = built_in.address.clone();
        changed = true;
    }
    // everything else is decided on its own. The address may already have been corrected by hand while the old
    // ports, the old realm name and the old website stayed in the file - before 1.3.0 there was no field for them.
    if !(dead_address || server.address.trim() == built_in.address.trim()) {
        return changed; // a third-party server stays exactly as its player set it up
    }
    if old_ports {
        server.bnet_port = built_in.bnet_port;
        server.rest_port = built_in.rest_port;
        server.world_port = built_in.world_port;
        changed = true;
    }
    if OLD_NAMES.contains(&server.name.trim()) && !OLD_NAMES.contains(&built_in.name.as_str()) {
        server.name = built_in.name.clone();
        changed = true;
    }
    if (server.website.trim().is_empty() || server.website.trim() == OLD_WEBSITE)
        && !built_in.website.is_empty()
        && server.website.trim() != built_in.website.trim()
    {
        server.website = built_in.website.clone();
        changed = true;
    }
    changed
}

/// The migration as it runs on load: to the server compiled into this build.
fn migrate_server(server: &mut Server) -> bool {
    migrate_server_to(server, &Server::default())
}

/// Client build the realm runs (FOREVER_CLIENT_BUILD at build time, e.g. 1.60.1.70938), when the build knows it.
pub fn expected_version() -> Option<&'static str> {
    option_env!("FOREVER_CLIENT_BUILD").map(str::trim).filter(|v| !v.is_empty())
}

/// Compares the build number, the last part of the version: 1.60.1.70938 against 1.60.1.70938.
pub fn build_matches(installed: &str, expected: &str) -> bool {
    fn number(v: &str) -> Option<u64> {
        v.trim().rsplit('.').next()?.trim().parse().ok()
    }
    match (number(installed), number(expected)) {
        (Some(a), Some(b)) => a == b,
        _ => installed.trim() == expected.trim(),
    }
}

impl Settings {
    pub fn load() -> Self {
        let mut s: Settings = read_json(&config_dir().join("settings.json")).unwrap_or_default();
        if migrate_server(&mut s.server) {
            let _ = s.save();
        }
        if s.game_dir.is_empty() {
            s.game_dir = detect_game_dir().unwrap_or_default();
        }
        // a player who picked the install root: keep the channel folder that holds the game
        let channel = game_dir(Path::new(&s.game_dir));
        if !s.game_dir.is_empty() && channel != Path::new(&s.game_dir) {
            s.game_dir = channel.to_string_lossy().into_owned();
            let _ = s.save();
        }
        // The client decides the language, on every start: a value an older launcher forced into the config - or one
        // left behind by a client that has since been installed in another language - must not outlive the install
        // it was read from. That stale value is what gave English clients German quest and NPC text. Without
        // `.build.info` (an unusual folder) the saved value is the only information there is.
        match installed_languages(Path::new(&s.game_dir)).text_locale(&s.locale) {
            Some(locale) if locale != s.locale => {
                s.locale = locale;
                let _ = s.save();
            }
            _ if s.locale.is_empty() => s.locale = "enUS".into(),
            _ => {}
        }
        #[cfg(target_os = "linux")]
        {
            if s.linux.runner.is_empty() {
                s.linux.runner = crate::system::default_runner();
            }
            if s.linux.keyboard.is_empty() {
                s.linux.keyboard = crate::system::keyboard_layout();
            }
        }
        s
    }

    pub fn save(&self) -> std::io::Result<()> {
        write_private(&config_dir().join("settings.json"), &serde_json::to_vec_pretty(self).unwrap())
    }

    /// Wow.exe / WowB.exe (Windows, Linux/Wine) or the game .app (macOS), in the channel folder of the install.
    pub fn exe(&self) -> PathBuf {
        game_binary(&self.resolved_game_dir())
    }

    /// `game_dir` with the channel folder resolved (`…\World of Warcraft` → `…\World of Warcraft\_forever_`).
    pub fn resolved_game_dir(&self) -> PathBuf {
        game_dir(Path::new(&self.game_dir))
    }

    pub fn game_found(&self) -> bool {
        !self.game_dir.is_empty() && self.exe().exists()
    }

    /// The installed client build and the newest one the realm runs, when the installed build is not one of the
    /// builds the realm accepts (see `realm::accepted`). The server answers a build it does not know with a bare
    /// "you have been disconnected" right after the character login, so the launcher says which one to update to.
    pub fn client_build_mismatch(&self, accepted: &[String]) -> Option<(String, String)> {
        let expected = accepted.first()?;
        // without .build.info there is nothing to compare, and a missing file must not raise the banner
        let installed = installed_version(&self.resolved_game_dir())?;
        if accepted.iter().any(|build| build_matches(&installed, build)) {
            return None;
        }
        Some((installed, expected.clone()))
    }
}

/// Files of the settings folder that belong to the login: the saved session, the login epoch it satisfies, and the
/// address the login form is prefilled with after an epoch reset.
const SESSION_FILE: &str = "session.json";
const AUTH_EPOCH_FILE: &str = "auth-epoch";
const LOGIN_EMAIL_FILE: &str = "login-email";

impl Session {
    fn load_from(dir: &Path) -> Option<Self> {
        read_json::<Session>(&dir.join(SESSION_FILE)).filter(|s| !s.token.is_empty())
    }

    pub fn load() -> Option<Self> {
        Self::load_from(&config_dir())
    }

    pub fn save(&self) -> std::io::Result<()> {
        write_private(&config_dir().join(SESSION_FILE), &serde_json::to_vec(self).unwrap())
    }

    pub fn clear() {
        let _ = std::fs::remove_file(config_dir().join(SESSION_FILE));
    }
}

/// The login epoch the settings folder has seen; 0 for every folder written before the first epoch-aware build.
fn parse_epoch(text: Option<&str>) -> u32 {
    text.and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

fn stored_epoch(dir: &Path) -> u32 {
    parse_epoch(std::fs::read_to_string(dir.join(AUTH_EPOCH_FILE)).ok().as_deref())
}

/// The address of the session the last epoch dropped, to prefill the login form.
fn prefill_email_in(dir: &Path) -> Option<String> {
    let email = std::fs::read_to_string(dir.join(LOGIN_EMAIL_FILE)).ok()?;
    let email = email.trim();
    (!email.is_empty()).then(|| email.to_string())
}

pub fn prefill_email() -> Option<String> {
    prefill_email_in(&config_dir())
}

pub fn forget_prefill_email() {
    let _ = std::fs::remove_file(config_dir().join(LOGIN_EMAIL_FILE));
}

/// The reset itself, on the settings folder it is given: None when that folder already saw this epoch, else
/// Some(true) when a saved session was dropped and Some(false) when there was none (a fresh install). No logging
/// here, so a test can run it on a temporary folder without writing into the player's launcher folder.
fn enforce_epoch_in(dir: &Path) -> Option<bool> {
    if stored_epoch(dir) >= AUTH_EPOCH {
        return None;
    }
    let session = Session::load_from(dir);
    if let Some(session) = &session {
        let _ = write_private(&dir.join(LOGIN_EMAIL_FILE), session.email.as_bytes());
    }
    let _ = std::fs::remove_file(dir.join(SESSION_FILE));
    let _ = write_private(&dir.join(AUTH_EPOCH_FILE), AUTH_EPOCH.to_string().as_bytes());
    Some(session.is_some())
}

/// One-time full login: when this build's epoch is newer than the one the settings folder recorded, the saved token
/// is dropped (the address is kept for the form) and the epoch is written. The next login is a password login, which
/// makes the server store the 64-byte Battle.net session key again. true: a stored session was dropped, so the login
/// view says why it asks for the password. A second start does nothing (the epoch file is current), and a fresh
/// install has no session to drop.
pub fn enforce_auth_epoch() -> bool {
    match enforce_epoch_in(&config_dir()) {
        None => false,
        Some(dropped) => {
            log_line(format!(
                "auth: epoch {AUTH_EPOCH}, {} (full password login required once)",
                if dropped { "saved session dropped" } else { "no session stored" }
            ));
            dropped
        }
    }
}

/// Battle.net product of the live Forever client: `_forever_\Wow.exe` (since build 1.60.1.70790).
pub const PRODUCT_LIVE: &str = "wowf";
/// Battle.net product of the Classic beta client: `_classic_beta_\WowB.exe` (builds up to 1.60.1.70450).
pub const PRODUCT_BETA: &str = "wow_classic_beta";
pub const LIVE_DIR: &str = "_forever_";
pub const BETA_DIR: &str = "_classic_beta_";
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub const LIVE_EXE: &str = "Wow.exe";
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub const BETA_EXE: &str = "WowB.exe";

/// Product of the channel folder the player picked (`_forever_` = live client, anything else = the old beta).
pub fn product_for(game_dir: &Path) -> &'static str {
    match game_dir.file_name().map(|n| n.to_string_lossy().to_lowercase()) {
        Some(name) if name == BETA_DIR => PRODUCT_BETA,
        _ => PRODUCT_LIVE,
    }
}

/// `.build.info` next to the channel folder: its header and one row per installed product.
struct BuildInfo {
    header: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl BuildInfo {
    fn read(game_dir: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(game_dir.parent()?.join(".build.info")).ok()?;
        let mut lines = text.lines();
        let header = cells(lines.next()?);
        Some(Self { header, rows: lines.map(cells).collect() })
    }

    fn column(&self, name: &str) -> Option<usize> {
        self.header.iter().position(|c| c == name)
    }

    /// The row of the picked channel, else the row of any Forever product (the beta and the live client can be
    /// installed next to each other).
    fn row(&self, game_dir: &Path) -> Option<&Vec<String>> {
        let product = self.column("Product")?;
        let wanted = product_for(game_dir);
        self.rows.iter().find(|r| r.get(product).map(String::as_str) == Some(wanted)).or_else(|| {
            self.rows.iter().find(|r| r.get(product).is_some_and(|p| p == PRODUCT_LIVE || p == PRODUCT_BETA))
        })
    }
}

fn cells(line: &str) -> Vec<String> {
    line.split('|').map(|c| c.split('!').next().unwrap_or("").to_string()).collect()
}

/// Languages the client in that folder actually has installed, from the `Tags` column of its `.build.info` row:
/// `enUS text?` and `deDE speech?` name the text and the voice language. A row carries one tag set per installed
/// language part, separated by ':' - the German client on the server, for example, has `... deDE speech?` in its
/// first set and `... deDE text?` in the next one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Languages {
    pub text: Vec<String>,
    pub speech: Vec<String>,
}

impl Languages {
    /// The text language to hand the client: the one it already uses when this install has it, else English
    /// (enUS, enGB), else the first installed one. None when the client names no text language at all - a folder
    /// without `.build.info`, or a client that was never fully installed.
    pub fn text_locale(&self, current: &str) -> Option<String> {
        if self.text.iter().any(|l| l == current) {
            return Some(current.to_string());
        }
        for english in ["enUS", "enGB"] {
            if self.text.iter().any(|l| l == english) {
                return Some(english.to_string());
            }
        }
        self.text.first().cloned()
    }

    /// Voice language: only a language the client has as `speech` can be set. Anything else has to stay unset, so
    /// the client keeps its own choice instead of being sent to voices it does not have.
    pub fn speech_locale(&self, text: &str) -> Option<String> {
        self.speech.iter().any(|l| l == text).then(|| text.to_string())
    }
}

/// Tag set of one installed language part: `OSX x86_64 EU? geoip-DE? deDE text?` names `deDE` as text language.
fn tag_languages(tags: &str) -> Languages {
    let mut found = Languages::default();
    for set in tags.split(':') {
        let tokens: Vec<&str> = set.split_whitespace().map(|t| t.trim_end_matches('?')).collect();
        for pair in tokens.windows(2) {
            let (locale, kind) = (pair[0], pair[1]);
            if !LOCALES.contains(&locale) {
                continue;
            }
            let target = match kind {
                "text" => &mut found.text,
                "speech" => &mut found.speech,
                _ => continue,
            };
            if !target.iter().any(|l| l == locale) {
                target.push(locale.to_string());
            }
        }
    }
    found
}

/// Languages installed with the client in that folder, read on every start: the client decides the language, not
/// a value saved by an older launcher or for an older install.
pub fn installed_languages(game_dir: &Path) -> Languages {
    let Some(info) = BuildInfo::read(game_dir) else { return Languages::default() };
    let Some(row) = info.row(game_dir) else { return Languages::default() };
    let Some(tags) = info.column("Tags").and_then(|i| row.get(i)) else { return Languages::default() };
    tag_languages(tags)
}

/// Language installed with the client in that folder (to preselect it).
pub fn installed_locale(game_dir: &Path) -> Option<String> {
    installed_languages(game_dir).text_locale("")
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    /// An install root with the channel folder next to where `Cache` lives - the layout of a real install.
    fn install(name: &str) -> (PathBuf, Settings) {
        let root = std::env::temp_dir().join(format!("forever-launcher-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let game = root.join(LIVE_DIR);
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("Wow.exe"), b"MZ").unwrap();
        let settings = Settings {
            game_dir: game.to_string_lossy().into_owned(),
            ..Default::default()
        };
        (root, settings)
    }

    #[test]
    fn the_marker_decides_whether_the_cache_is_offered() {
        let same = r#"{"game_dir":"/games/WoWF/_forever_","at":1}"#;
        let client = Path::new("/games/WoWF/_forever_");
        // nothing cleared yet: offer it
        assert!(should_offer_cache(None, client));
        // cleared for this client folder: never ask again
        assert!(!should_offer_cache(Some(same), client));
        // another client folder: exactly one offer for it
        assert!(should_offer_cache(Some(same), Path::new("/games/WoW2/_forever_")));
        // an unreadable marker must not hide the step forever
        assert!(should_offer_cache(Some("not json"), client));
    }

    #[test]
    fn only_the_cache_inside_the_client_folder_is_accepted() {
        let (root, settings) = install("layout");
        let game = Path::new(&settings.game_dir).to_path_buf();
        std::fs::create_dir_all(game.join(CACHE_DIR)).unwrap();
        assert!(is_cache_dir(&game.join(CACHE_DIR), &game));
        // the real layout: Cache is inside _forever_, next to WTF - a Cache beside it is not the client's cache
        std::fs::create_dir_all(root.join(CACHE_DIR)).unwrap();
        assert!(!is_cache_dir(&root.join(CACHE_DIR), &game));
        // WTF holds the keybinds and the settings: never a delete target
        assert!(!is_cache_dir(&game.join("WTF"), &game));
        // a folder *inside* the cache is not the cache
        assert!(!is_cache_dir(&game.join(CACHE_DIR).join("Data"), &game));
        #[cfg(unix)]
        {
            // the same path, now a symlink to a folder outside the client folder: never a delete target
            std::fs::create_dir_all(root.join("real")).unwrap();
            std::fs::remove_dir_all(game.join(CACHE_DIR)).unwrap();
            std::os::unix::fs::symlink(root.join("real"), game.join(CACHE_DIR)).unwrap();
            assert!(!is_cache_dir(&game.join(CACHE_DIR), &game));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_cache_is_cleared_once_per_client_folder() {
        let (root, settings) = install("once");
        let game = Path::new(&settings.game_dir).to_path_buf();
        std::fs::create_dir_all(game.join(CACHE_DIR).join("Data")).unwrap();
        std::fs::write(game.join(CACHE_DIR).join("Data").join("a.bin"), b"a").unwrap();
        std::fs::write(game.join(CACHE_DIR).join("b.bin"), b"b").unwrap();
        let config = root.join("config");
        // the files the player confirmed are gone, and the count is what the toast reports
        assert_eq!(clear_cache_once_in(&config, &settings).unwrap(), Some(2));
        assert!(!game.join(CACHE_DIR).exists());
        let marker = std::fs::read_to_string(config.join("cache-cleared.json")).unwrap();
        assert!(marker.contains("game_dir"), "marker names the folder: {marker}");
        assert!(!should_offer_cache(Some(&marker), &game));
        // the same confirmation a second time does nothing
        assert_eq!(clear_cache_once_in(&config, &settings).unwrap(), None);
        // no Cache folder: an error, never a silent success
        let (empty, empty_settings) = install("empty");
        assert!(clear_cache_once_in(&empty.join("config"), &empty_settings).is_err());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&empty).unwrap();
    }

    #[test]
    fn a_cache_beside_the_client_folder_is_never_deleted() {
        let (root, settings) = install("beside");
        std::fs::create_dir_all(root.join(CACHE_DIR)).unwrap();
        std::fs::write(root.join(CACHE_DIR).join("keep.bin"), b"keep").unwrap();
        let config = root.join("config");
        // the old, wrong assumption (Cache next to _forever_) must not delete anything there
        assert!(clear_cache_once_in(&config, &settings).is_err());
        assert!(root.join(CACHE_DIR).join("keep.bin").is_file(), "the wrong folder stays untouched");
        assert!(!config.join("cache-cleared.json").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod locale_tests {
    use super::*;

    /// An install of the live client whose `.build.info` carries these tags.
    fn install(name: &str, tags: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("forever-launcher-locale-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let game = root.join(LIVE_DIR);
        std::fs::create_dir_all(&game).unwrap();
        let header = "Branch!STRING:0|Tags!STRING:0|Version!STRING:0|Product!STRING:0";
        std::fs::write(root.join(".build.info"), format!("{header}\neu|{tags}||wowf\n")).unwrap();
        game
    }

    #[test]
    fn reads_the_text_and_speech_tags_of_the_german_client() {
        let game = install(
            "german",
            "OSX x86_64 EU? geoip-DE? deDE speech?:OSX x86_64 EU? geoip-DE? deDE text?",
        );
        let languages = installed_languages(&game);
        assert_eq!(languages.text, ["deDE"]);
        assert_eq!(languages.speech, ["deDE"]);
        // a saved value of another client install does not survive
        assert_eq!(languages.text_locale("enUS").as_deref(), Some("deDE"));
        let _ = std::fs::remove_dir_all(game.parent().unwrap());
    }

    #[test]
    fn an_english_install_replaces_a_stale_german_value() {
        let game = install("english", "Windows x86_64 EU? enUS text?:Windows x86_64 EU? enUS speech?");
        let languages = installed_languages(&game);
        assert_eq!(languages.text_locale("deDE").as_deref(), Some("enUS"));
        let _ = std::fs::remove_dir_all(game.parent().unwrap());
    }

    #[test]
    fn keeps_the_language_when_the_client_has_several() {
        let game = install("both", "Windows x86_64 EU? enUS text? deDE text?:Windows x86_64 EU? enUS speech?");
        let languages = installed_languages(&game);
        assert_eq!(languages.text_locale("deDE").as_deref(), Some("deDE"));
        assert_eq!(languages.text_locale("frFR").as_deref(), Some("enUS"));
        let _ = std::fs::remove_dir_all(game.parent().unwrap());
    }

    #[test]
    fn a_voice_language_is_only_used_when_installed() {
        let game = install("text-only", "Windows x86_64 EU? enUS text?");
        let languages = installed_languages(&game);
        assert_eq!(languages.text_locale("enUS").as_deref(), Some("enUS"));
        // english text, no english voices installed: the client keeps its own audio setting
        assert_eq!(languages.speech_locale("enUS"), None);
        let _ = std::fs::remove_dir_all(game.parent().unwrap());
    }

    #[test]
    fn a_folder_without_build_info_names_no_language() {
        let root = std::env::temp_dir().join(format!("forever-launcher-locale-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let game = root.join(LIVE_DIR);
        std::fs::create_dir_all(&game).unwrap();
        assert_eq!(installed_languages(&game), Languages::default());
        assert_eq!(installed_locale(&game), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// Full client version (e.g. 1.60.1.70938), from the Version column of .build.info next to the game folder.
pub fn installed_version(game_dir: &Path) -> Option<String> {
    let info = BuildInfo::read(game_dir)?;
    let row = info.row(game_dir)?;
    let version = row.get(info.column("Version")?)?.clone();
    (!version.is_empty()).then_some(version)
}

#[cfg(not(target_os = "macos"))]
fn game_binary(dir: &Path) -> PathBuf {
    // the live client since build 70790; an old beta install keeps working as a fallback
    let live = dir.join(LIVE_EXE);
    if live.is_file() {
        return live;
    }
    dir.join(BETA_EXE)
}

/// Re-signed copy of the game app that the launcher starts on macOS (see macos.rs), next to the original.
#[cfg(target_os = "macos")]
pub const MAC_COPY_NAME: &str = "World of Warcraft Forever.app";

/// The first .app in the folder (the Classic beta app name is not fixed), other than the launcher's copy.
#[cfg(target_os = "macos")]
fn game_binary(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .ok()
        .and_then(|d| {
            let mut apps: Vec<PathBuf> = d
                .flatten()
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    !name.starts_with('.') && name != MAC_COPY_NAME
                })
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "app"))
                .collect();
            apps.sort();
            apps.into_iter().next()
        })
        .unwrap_or_else(|| dir.join("World of Warcraft.app"))
}

/// Both channel folders of an install (`_forever_` first).
fn channel_dirs(parent: &Path) -> [PathBuf; 2] {
    [parent.join(LIVE_DIR), parent.join(BETA_DIR)]
}

/// The folder the game is started from: the picked one, or the channel folder inside it. A player who picks the
/// "World of Warcraft" folder gets `_forever_` (or the old `_classic_beta_`) instead of a folder without Wow.exe.
pub fn game_dir(dir: &Path) -> PathBuf {
    // exists(), not is_file(): on macOS the game is an .app folder
    if game_binary(dir).exists() {
        return dir.to_path_buf();
    }
    channel_dirs(dir).into_iter().find(|p| game_binary(p).exists()).unwrap_or_else(|| dir.to_path_buf())
}

fn detect_game_dir() -> Option<String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    for root in ["C:\\Program Files (x86)", "C:\\Program Files", "D:\\", "D:\\Games", "E:\\", "E:\\Games"] {
        candidates.extend(channel_dirs(&Path::new(root).join("World of Warcraft")));
    }
    #[cfg(target_os = "macos")]
    for root in ["/Applications/World of Warcraft".to_string(),
                 home().join("Applications/World of Warcraft").to_string_lossy().into_owned()] {
        candidates.extend(channel_dirs(Path::new(&root)));
    }
    #[cfg(target_os = "linux")]
    {
        // a Lutris entry that already points at the game binary
        if let Ok(dir) = std::fs::read_dir(home().join(".local/share/lutris/games")) {
            for entry in dir.flatten() {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    for line in text.lines() {
                        if let Some(exe) = line.trim().strip_prefix("exe:") {
                            let exe = exe.trim().trim_matches(|c| c == '\'' || c == '"');
                            let name = exe.to_ascii_lowercase();
                            if name.ends_with("wow.exe") || name.ends_with("wowb.exe") {
                                if let Some(parent) = Path::new(exe).parent() {
                                    candidates.push(parent.to_path_buf());
                                }
                            }
                        }
                    }
                }
            }
        }
        for p in ["Games/battlenet/drive_c/Program Files (x86)/World of Warcraft",
                  "Games/battlenet/drive_c/Program Files/World of Warcraft",
                  "Games/World of Warcraft"] {
            candidates.extend(channel_dirs(&home().join(p)));
        }
    }
    candidates.into_iter().find(|p| game_binary(p).exists()).map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server the released builds get from the GitHub repository variables.
    fn tunnel() -> Server {
        Server {
            name: "Legacy of Azeroth".into(),
            portal: "trinity.actual.battle.net".into(),
            address: "play.legacy-of-azeroth.com".into(),
            bnet_port: 48989,
            rest_port: 48990,
            world_port: 48991,
            public_key: STOCK_PUBLIC_KEY.into(),
            region_group: 8,
            website: "https://legacy-of-azeroth.com".into(),
        }
    }

    /// What 1.0.0 wrote into settings.json: the LAN machine on the old ports.
    fn release_1_0_0() -> Server {
        Server { address: "192.168.178.42".into(), bnet_port: 1119, rest_port: 8081, world_port: 8085, ..tunnel() }
    }

    #[test]
    fn lifts_a_1_0_0_settings_file_to_the_tunnel() {
        let mut server = release_1_0_0();
        assert!(migrate_server_to(&mut server, &tunnel()));
        assert_eq!(server.address, "play.legacy-of-azeroth.com");
        assert_eq!((server.bnet_port, server.rest_port, server.world_port), (48989, 48990, 48991));
        // the rest of the file stays what it was
        assert_eq!(server.portal, "trinity.actual.battle.net");
        assert_eq!(server.name, "Legacy of Azeroth");
        assert_eq!(server.website, "https://legacy-of-azeroth.com");
    }

    #[test]
    fn lifts_the_loopback_default_too() {
        let mut server = Server { address: "127.0.0.1".into(), ..release_1_0_0() };
        assert!(migrate_server_to(&mut server, &tunnel()));
        assert_eq!(server.address, "play.legacy-of-azeroth.com");
        assert_eq!(server.world_port, 48991);
    }

    #[test]
    fn leaves_a_server_a_player_entered_alone() {
        // his own address, even on the old ports
        let mut own = Server { address: "wow.example.test".into(), ..release_1_0_0() };
        assert!(!migrate_server_to(&mut own, &tunnel()));
        assert_eq!(own.address, "wow.example.test");
        assert_eq!((own.bnet_port, own.rest_port, own.world_port), (1119, 8081, 8085));

        // the old address with ports he changed himself is his setup too
        let mut ports = Server { bnet_port: 49000, ..release_1_0_0() };
        assert!(!migrate_server_to(&mut ports, &tunnel()));
        assert_eq!(ports.address, "192.168.178.42");
        assert_eq!(ports.bnet_port, 49000);
    }

    #[test]
    fn does_not_rewrite_onto_a_build_without_an_address() {
        // a local build: Server::default() is 127.0.0.1, so "migrating" to it would gain nothing
        let mut server = release_1_0_0();
        let dev = Server { address: "127.0.0.1".into(), ..tunnel() };
        assert!(!migrate_server_to(&mut server, &dev));
        assert_eq!(server.address, "192.168.178.42");
    }

    /// The file after the player corrected the address by hand: the old ports, the old realm name and the old
    /// website are still in it, because there was no field for any of them before 1.3.0.
    fn corrected_by_hand() -> Server {
        Server {
            address: "play.legacy-of-azeroth.com".into(),
            bnet_port: 1119,
            rest_port: 8081,
            world_port: 8085,
            name: "Forever".into(),
            website: "http://192.168.178.42:8088".into(),
            ..tunnel()
        }
    }

    #[test]
    fn lifts_the_old_ports_when_only_the_address_was_corrected() {
        let mut server = corrected_by_hand();
        assert!(migrate_server_to(&mut server, &tunnel()));
        assert_eq!((server.bnet_port, server.rest_port, server.world_port), (48989, 48990, 48991));
        // the address he typed in stays
        assert_eq!(server.address, "play.legacy-of-azeroth.com");
    }

    #[test]
    fn lifts_the_old_realm_name_and_website() {
        let mut server = corrected_by_hand();
        migrate_server_to(&mut server, &tunnel());
        assert_eq!(server.name, "Legacy of Azeroth");
        assert_eq!(server.website, "https://legacy-of-azeroth.com");
    }

    #[test]
    fn keeps_a_third_party_server_as_its_player_set_it_up() {
        let mut own = Server {
            address: "wow.example.test".into(),
            name: "Forever".into(),
            website: String::new(),
            ..corrected_by_hand()
        };
        assert!(!migrate_server_to(&mut own, &tunnel()));
        assert_eq!(own.name, "Forever");
        assert_eq!(own.website, "");
        assert_eq!((own.bnet_port, own.rest_port, own.world_port), (1119, 8081, 8085));
    }

    #[test]
    fn keeps_a_realm_name_the_player_chose() {
        let mut server = Server { name: "My Realm".into(), ..corrected_by_hand() };
        migrate_server_to(&mut server, &tunnel());
        assert_eq!(server.name, "My Realm");
    }

    /// A game in `dir`: Wow.exe, or the .app a mac install carries.
    fn game_in(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(target_os = "macos")]
        std::fs::create_dir_all(dir.join("World of Warcraft.app")).unwrap();
        #[cfg(not(target_os = "macos"))]
        std::fs::write(dir.join(LIVE_EXE), b"MZ").unwrap();
    }

    #[test]
    fn takes_the_channel_folder_inside_the_install_root() {
        let root = std::env::temp_dir().join(format!("forever-launcher-game-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = root.join(LIVE_DIR);
        game_in(&live);
        std::fs::create_dir_all(root.join("Data")).unwrap();
        // the install root is not the folder to start from, `_forever_` is
        assert_eq!(game_dir(&root), live);
        // a folder that already holds the game is kept as it is
        assert_eq!(game_dir(&live), live);
        // nothing found: the picked folder stays, so the message names what the player chose
        let empty = root.join("Data");
        assert_eq!(game_dir(&empty), empty);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A settings folder of its own, so the tests never touch the player's real launcher folder.
    fn temp_config_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("forever-launcher-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_session(dir: &Path, session: &Session) {
        std::fs::write(dir.join(SESSION_FILE), serde_json::to_vec(session).unwrap()).unwrap();
    }

    #[test]
    fn a_new_auth_epoch_drops_the_session_and_keeps_the_address() {
        let dir = temp_config_dir("auth-epoch-drop");
        // what an older build left behind: a 30-day token, and no epoch file
        write_session(&dir, &Session { email: "Player@Example.test".into(), token: "old-token".into(), expires: 42 });

        assert_eq!(enforce_epoch_in(&dir), Some(true));
        // the token is gone, so the next login is a password login ...
        assert!(!dir.join(SESSION_FILE).exists());
        // ... the address is kept for the form ...
        assert_eq!(prefill_email_in(&dir).as_deref(), Some("Player@Example.test"));
        // ... and the epoch is recorded, so this happens once
        assert_eq!(stored_epoch(&dir), AUTH_EPOCH);

        // a login made since: a second start keeps it
        write_session(&dir, &Session { email: "player@example.test".into(), token: "new-token".into(), expires: 43 });
        assert_eq!(enforce_epoch_in(&dir), None);
        assert_eq!(Session::load_from(&dir).map(|s| s.token).as_deref(), Some("new-token"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_auth_epoch_asks_for_the_password_once() {
        // no epoch file at all, an empty one, or garbage: the folder predates the epoch
        assert_eq!(parse_epoch(None), 0);
        assert!(parse_epoch(Some("")) < AUTH_EPOCH);
        assert!(parse_epoch(Some("not a number")) < AUTH_EPOCH);
        // a folder whose epoch file is behind this build's also asks for the password
        assert!(parse_epoch(Some("0")) < AUTH_EPOCH);
        // the same epoch, or one a newer build wrote: the saved login stays
        assert_eq!(parse_epoch(Some(&AUTH_EPOCH.to_string())), AUTH_EPOCH);
        assert!(parse_epoch(Some("999")) >= AUTH_EPOCH);
        assert_eq!(parse_epoch(Some(" 3 ")), 3);
    }

    #[test]
    fn compares_the_client_build_number() {
        assert!(build_matches("1.60.1.70938", "1.60.1.70938"));
        assert!(build_matches("70938", "1.60.1.70938"));
        assert!(!build_matches("1.60.1.70450", "1.60.1.70938"));
        assert!(!build_matches("", "1.60.1.70938"));
    }

    /// The release workflow passes FOREVER_CLIENT_BUILD as well, otherwise a released launcher cannot tell an
    /// outdated client from a current one.
    #[test]
    fn the_ci_build_knows_the_client_build() {
        if option_env!("CI").is_none() {
            return;
        }
        let expected = expected_version().expect("FOREVER_CLIENT_BUILD did not reach the build");
        // a full client version, e.g. 1.60.1.70959: the build number is what is compared
        let build = expected.rsplit('.').next().unwrap_or_default();
        assert!(build.parse::<u32>().is_ok(), "FOREVER_CLIENT_BUILD is not a version: {expected}");
    }

    /// The release workflow passes FOREVER_SERVER_ADDRESS and the three port variables into the build, so a build
    /// made in CI must carry the tunnel and never the dead 1.0.0 values as its default.
    #[test]
    fn the_ci_build_carries_the_tunnel() {
        if option_env!("CI").is_none() {
            return; // a local build without the repository variables
        }
        // the workflow must actually hand the variable to the compiler: this is what makes option_env! see it
        assert!(option_env!("FOREVER_SERVER_ADDRESS").is_some(), "FOREVER_SERVER_ADDRESS did not reach the build");
        assert!(option_env!("FOREVER_BNET_PORT").is_some(), "FOREVER_BNET_PORT did not reach the build");
        assert!(option_env!("FOREVER_REST_PORT").is_some(), "FOREVER_REST_PORT did not reach the build");
        assert!(option_env!("FOREVER_WORLD_PORT").is_some(), "FOREVER_WORLD_PORT did not reach the build");
        let built_in = Server::default();
        assert_eq!(built_in.address, "play.legacy-of-azeroth.com");
        assert_eq!((built_in.bnet_port, built_in.rest_port, built_in.world_port), (48989, 48990, 48991));
        assert!(!OLD_ADDRESSES.contains(&built_in.address.as_str()));
        assert_ne!((built_in.bnet_port, built_in.rest_port, built_in.world_port), OLD_PORTS);
    }
}

/// Runs only in the Windows smoke job (`FOREVER_LIVE_TESTS=1`): session.log is JSON lines next to settings.json.
#[cfg(test)]
mod live {
    use super::*;

    #[test]
    fn session_log_is_json_lines() {
        if std::env::var_os("FOREVER_LIVE_TESTS").is_none() {
            return;
        }
        session_log(&serde_json::json!({"event": "smoke", "code": 0, "seconds": 1}));
        let text = std::fs::read_to_string(config_dir().join("session.log")).unwrap_or_default();
        let last = text.lines().last().unwrap_or_default().to_string();
        println!("smoke session.log: {last}");
        let parsed: serde_json::Value = serde_json::from_str(&last).unwrap();
        assert_eq!(parsed["event"], "smoke");
        // the context fields are what a crash report is matched by: they must be on every line
        for key in ["ts", "version", "client", "pid", "session"] {
            assert!(!parsed[key].is_null(), "{key} missing in {last}");
        }
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    fn context() -> LogContext {
        LogContext {
            version: "1.4.8",
            client: "1.60.1.71309".into(),
            pid: 12345,
            session: "9f3a1c7b2d4e6a80".into(),
        }
    }

    #[test]
    fn rfc3339_utc_of_known_epochs() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        // crash 2 of the report, 11:31:29 local = 16:31:29 UTC
        let crash = civil_epoch(2026, 12, 5, 16, 31, 29);
        assert_eq!(rfc3339_utc(crash), "2026-12-05T16:31:29Z");
        // a leap day, and the last second before the next one
        assert_eq!(rfc3339_utc(civil_epoch(2024, 2, 29, 12, 0, 0)), "2024-02-29T12:00:00Z");
        assert_eq!(rfc3339_utc(civil_epoch(2024, 3, 1, 0, 0, 0) - 1), "2024-02-29T23:59:59Z");
    }

    /// The reverse of `civil_from_days`, so the test can name a date instead of a number nobody can check.
    fn civil_epoch(year: i64, month: u32, day: u32, hour: u64, minute: u64, second: u64) -> u64 {
        let y = if month <= 2 { year - 1 } else { year };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
        let doy = (153 * mp + 2) / 5 + day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        (days as u64) * 86_400 + hour * 3600 + minute * 60 + second
    }

    #[test]
    fn session_line_carries_the_context() {
        let line = session_line(&serde_json::json!({"event": "patched", "ms": 120}), &context(), "2026-12-05T16:05:28Z")
            .expect("a line with an event is written");
        assert_eq!(line["ts"], "2026-12-05T16:05:28Z");
        assert_eq!(line["version"], "1.4.8");
        assert_eq!(line["client"], "1.60.1.71309");
        assert_eq!(line["pid"], 12345);
        assert_eq!(line["session"], "9f3a1c7b2d4e6a80");
        assert_eq!(line["event"], "patched");
        assert_eq!(line["ms"], 120);
    }

    #[test]
    fn session_line_keeps_a_client_the_caller_set() {
        let entry = serde_json::json!({"event": "exit", "client": "1.60.1.70938"});
        let line = session_line(&entry, &context(), "2026-12-05T16:05:28Z").unwrap();
        assert_eq!(line["client"], "1.60.1.70938");
    }

    #[test]
    fn session_line_without_an_event_is_not_written() {
        assert!(session_line(&serde_json::json!({"ms": 1}), &context(), "2026-12-05T16:05:28Z").is_none());
        assert!(session_line(&serde_json::json!("text"), &context(), "2026-12-05T16:05:28Z").is_none());
    }

    #[test]
    fn the_log_prefix_names_date_version_client_pid_and_session() {
        let prefix = log_prefix(&context(), civil_epoch(2026, 12, 5, 16, 5, 28));
        assert_eq!(prefix, "2026-12-05T16:05:28Z v1.4.8 client=1.60.1.71309 pid=12345 session=9f3a1c7b2d4e6a80");
    }

    #[test]
    fn a_log_line_is_the_context_then_the_message_unchanged() {
        let line = log_entry(&context(), civil_epoch(2026, 12, 5, 16, 5, 28), "launcher: 1.4.8 (update allowed)");
        assert_eq!(
            line,
            "2026-12-05T16:05:28Z v1.4.8 client=1.60.1.71309 pid=12345 session=9f3a1c7b2d4e6a80 launcher: 1.4.8 (update allowed)"
        );
        // the shape the report's `grep -Ev` looks for: date, version, client, pid, session, then the message
        assert!(line.starts_with("2026-12-05T16:05:28Z v1.4.8 client=1.60.1.71309 pid=12345 session=9f3a1c7b2d4e6a80 "));
    }

    #[test]
    fn the_session_id_is_sixteen_hex_characters() {
        let id = LogContext::new(None).session;
        assert_eq!(id.len(), 16, "{id}");
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "{id}");
        assert_eq!(LogContext::new(None).client, "unknown");
    }
}
