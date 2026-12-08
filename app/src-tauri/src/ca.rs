//! The CA certificate of the server as it is *now*, and the fingerprint this computer knows.
//!
//! The launcher ships a copy of the CA (see build.rs), but the server owner can regenerate the
//! certificates with `scripts/gen-certs.sh` after the launcher was built. The game client then aborts the
//! TLS handshake to the bnet port and cannot connect, even though the launcher itself still works (it
//! carries its own copy). So every start asks the server's website for its current CA and, when it differs
//! from the one installed here, that one is installed instead.
//!
//! The CA decides which server the client trusts, so the website is asked over HTTPS only and without redirects:
//! a plain-HTTP download would let anyone on the way install a certificate of their own. The certificate is public
//! material and no secret is sent. If the website cannot be reached, the built-in copy stays in use (a website that
//! is down must not stop the game from starting).

use crate::config::{Server, CA_PEM};
use crate::i18n::tf;
use base64::Engine;
use sha1::{Digest, Sha1};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// PEM the launcher uses right now: the built-in one until the server offers a different one.
static ACTIVE: Mutex<Option<String>> = Mutex::new(None);
/// When the server was last asked (the UI asks for the checks more than once per start).
static LAST: Mutex<Option<Instant>> = Mutex::new(None);
const FRESH: Duration = Duration::from_secs(60);

pub fn pem() -> String {
    ACTIVE.lock().unwrap().clone().unwrap_or_else(|| CA_PEM.to_string())
}

/// DER bytes of that CA.
pub fn der() -> Vec<u8> {
    let b64: String = pem().lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD.decode(b64).expect("the CA is a PEM certificate")
}

/// SHA-1 of that CA (the fingerprint the Windows store, the Wine prefix and `security -Z` use).
pub fn sha1() -> [u8; 20] {
    Sha1::digest(der()).into()
}

pub fn sha1_hex() -> String {
    hex::encode_upper(sha1())
}

fn sha1_of(pem: &str) -> Option<String> {
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    Some(hex::encode_upper(Sha1::digest(der)))
}

/// A single PEM certificate, as the website serves it.
fn valid(pem: &str) -> bool {
    pem.starts_with("-----BEGIN CERTIFICATE-----")
        && pem.ends_with("-----END CERTIFICATE-----")
        && pem.matches("-----BEGIN CERTIFICATE-----").count() == 1
}

/// Takes over the CA the server offers now. true: the server's CA differs from the one used so far.
/// Any network or format problem keeps the built-in CA and answers false.
pub async fn refresh(server: &Server) -> bool {
    if LAST.lock().unwrap().is_some_and(|t| t.elapsed() < FRESH) {
        return false;
    }
    let changed = fetch(server).await;
    *LAST.lock().unwrap() = Some(Instant::now());
    changed
}

/// The CA download URL, or None when the configured website is not HTTPS: over plain HTTP anyone on the way could
/// swap the certificate this launcher then tells the client to trust.
fn ca_url(website: &str) -> Option<String> {
    let base = website.trim().trim_end_matches('/');
    let host = base.strip_prefix("https://")?;
    // a user name in the URL (`https://host@evil/…`) is how a host check gets fooled
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some(format!("{base}/forever_root_ca.crt"))
}

async fn fetch(server: &Server) -> bool {
    let Some(url) = ca_url(&server.website) else { return false };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        // pinned to the configured host: a redirect must not move the download elsewhere
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let Ok(res) = client.get(url).send().await else { return false };
    if !res.status().is_success() {
        return false;
    }
    let Ok(body) = res.text().await else { return false };
    let body = body.trim();
    if !valid(body) {
        return false;
    }
    let current = sha1_hex();
    match sha1_of(body) {
        Some(server_ca) if server_ca != current => {
            *ACTIVE.lock().unwrap() = Some(body.to_string());
            true
        }
        _ => false,
    }
}

/// `notAfter` of a DER certificate (UNIX seconds and the date), read from the second time value of the TBS
/// certificate: the handshake checks the validity itself, but the expiry date is the one thing it keeps to itself, and
/// a certificate that runs out in a month has to be renewed before it takes the login down, not after.
fn not_after(der: &[u8]) -> Option<(i64, String)> {
    let mut dates: Vec<(i64, String)> = Vec::new();
    for i in 0..der.len().saturating_sub(2) {
        // UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`), short length only
        let (start, year_bytes, len) = match (der[i], der[i + 1]) {
            (0x17, 13) => (i + 2, 2, 13),
            (0x18, 15) => (i + 2, 4, 15),
            _ => continue,
        };
        let Some(bytes) = der.get(start..start + len) else { continue };
        let Ok(text) = std::str::from_utf8(bytes) else { continue };
        if !text.ends_with('Z') {
            continue;
        }
        let digits: Vec<u8> = text[..len - 1].bytes().collect();
        if digits.iter().any(|b| !b.is_ascii_digit()) {
            continue;
        }
        let number = |from: usize, n: usize| -> Option<i64> {
            std::str::from_utf8(digits.get(from..from + n)?).ok()?.parse().ok()
        };
        let Some(mut year) = number(0, year_bytes) else { continue };
        if year_bytes == 2 {
            year += if year >= 50 { 1900 } else { 2000 };
        }
        let (Some(month), Some(day)) = (number(year_bytes, 2), number(year_bytes + 2, 2)) else { continue };
        dates.push((days_from_civil(year, month, day) * 86400, format!("{year:04}-{month:02}-{day:02}")));
    }
    // the first time value is notBefore, the second one notAfter: the extensions behind them may hold more dates
    dates.get(1).cloned()
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm, proleptic Gregorian).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Why the preflight handshake failed: each target keeps the message it showed before.
enum TlsError {
    /// the TCP connection to the server (not a TLS problem)
    Connect(String),
    /// the CA, the client configuration, the server name or the handshake itself
    Tls(String),
}

/// Checks the certificate the client will see, before the client is started: a TLS handshake to the bnet port with the
/// portal as the server name (SNI). The handshake checks the chain against the CA this computer trusts right now, the
/// name (SAN) and the validity period, and the socket is closed afterwards without a single byte of the Battle.net
/// protocol being sent (the server would see that as a broken connection). A certificate the client cannot accept is
/// reported here, with a readable reason, instead of ending in its "Security" crash or a login that never completes.
/// Returns Err with that reason; what was checked goes to launcher.log. `Ok(days)` are the days the certificate has
/// left (`None` when the server sent no certificate to read), so the caller can warn instead of refusing the start.
pub async fn preflight(server: &Server) -> Result<Option<i64>, String> {
    let peer = match handshake(server).await {
        Ok(peer) => peer,
        Err(TlsError::Connect(text)) => return Err(tf("network_error", &[&text])),
        Err(TlsError::Tls(text)) => {
            crate::config::log_line(format!("tls: {text}"));
            return Err(tf("tls_failed", &[&text]));
        }
    };
    let mut certificate = "unknown".to_string();
    let mut days = None;
    if let Some((not_after, date)) = peer {
        certificate = date;
        days = Some((not_after - now_seconds()) / 86400);
    }
    crate::config::log_line(format!(
        "tls: {}:{} ok (ca sha1 {}, certificate {certificate}, {} day(s) left)",
        server.portal,
        server.bnet_port,
        sha1_hex(),
        days.map_or_else(|| "unknown".to_string(), |d| d.to_string())
    ));
    Ok(days)
}

/// Days before a certificate needs renewing. It is renewed before it takes the login down, not after - but the
/// client still accepts it, so this is a warning for the player, never a reason to refuse a start.
pub const CERT_WARN_DAYS: i64 = 30;

pub fn expiry_is_warning(days: i64) -> bool {
    days < CERT_WARN_DAYS
}

/// The handshake and the certificate it verified (`notAfter` of the peer, None when the server sent none).
/// `Err` is the reason for `launcher.log` and the message the player gets instead of a client start.
///
/// macOS/Linux: rustls, pinned to the CA this launcher ships or just fetched (`ca::der`) - the same CA the game
/// trusts through the Wine prefix, and the CA the client gets installed on the Mac (see `system`). Its own provider,
/// so no process-wide default has to be installed for this one handshake.
#[cfg(not(windows))]
async fn handshake(server: &Server) -> Result<Option<(i64, String)>, TlsError> {
    use rustls::pki_types::{CertificateDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(der())).map_err(|e| TlsError::Tls(format!("CA: {e}")))?;
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Tls(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(server.portal.clone())
        .map_err(|e| TlsError::Tls(format!("{}: {e}", server.portal)))?;
    let stream = tokio::net::TcpStream::connect((server.address.as_str(), server.bnet_port))
        .await
        .map_err(|e| TlsError::Connect(format!("{}:{} : {e}", server.address, server.bnet_port)))?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| TlsError::Tls(format!("{}:{} : {e}", server.portal, server.bnet_port)))?;
    let peer = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec());
    Ok(peer.as_deref().and_then(not_after))
}

/// Windows: the system TLS (schannel), so the handshake checks exactly the store the game client uses - the
/// machine root store `admin_setup` wrote the CA into (see `system::certificate_status`) - and not only the copy this
/// launcher keeps. schannel blocks, so the handshake runs on its own thread.
#[cfg(windows)]
async fn handshake(server: &Server) -> Result<Option<(i64, String)>, TlsError> {
    let (address, portal, port) = (server.address.clone(), server.portal.clone(), server.bnet_port);
    let peer = tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, TlsError> {
        let stream = std::net::TcpStream::connect((address.as_str(), port))
            .map_err(|e| TlsError::Connect(format!("{address}:{port} : {e}")))?;
        let connector = native_tls::TlsConnector::new()
            .map_err(|e| TlsError::Tls(format!("TLS : {e}")))?;
        let tls = connector
            .connect(&portal, stream)
            .map_err(|e| TlsError::Tls(format!("{portal}:{port} : {e}")))?;
        match tls.peer_certificate() {
            Ok(Some(cert)) => Ok(Some(
                cert.to_der().map_err(|e| TlsError::Tls(format!("certificate : {e}")))?,
            )),
            Ok(None) => Ok(None),
            Err(e) => Err(TlsError::Tls(format!("certificate : {e}"))),
        }
    })
    .await
    .map_err(|e| TlsError::Tls(e.to_string()))??;
    Ok(peer.as_deref().and_then(not_after))
}

#[cfg(test)]
mod tests {
    use super::{ca_url, days_from_civil, expiry_is_warning, not_after};

    #[test]
    fn fetches_the_ca_over_https_only() {
        assert_eq!(
            ca_url("https://legacy-of-azeroth.com/").as_deref(),
            Some("https://legacy-of-azeroth.com/forever_root_ca.crt")
        );
        // plain HTTP would let anyone on the way swap the certificate: the built-in CA stays in use
        assert!(ca_url("http://192.168.178.42:8088").is_none());
        assert!(ca_url("").is_none());
        assert!(ca_url("https://user@example.com").is_none());
        assert!(ca_url("https://example.com/redirect/").is_some());
    }

    #[test]
    fn warns_before_the_certificate_runs_out_without_refusing_the_start() {
        // a month is the line: below it the player gets the hint, at it the certificate is still fine
        assert!(expiry_is_warning(29));
        assert!(expiry_is_warning(0));
        assert!(expiry_is_warning(-1));
        assert!(!expiry_is_warning(30));
        assert!(!expiry_is_warning(31));
    }

    #[test]
    fn counts_the_days_of_a_civil_date() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2029, 1, 18), 21567);
        // a leap day of a leap year that is not a century
        assert_eq!(days_from_civil(2028, 2, 29) - days_from_civil(2028, 2, 28), 1);
    }

    #[test]
    fn reads_not_after_of_a_synthetic_certificate() {
        // the two time values of a TBS certificate: notBefore, then notAfter (tag 0x17, short length 13)
        let mut der = vec![0x30, 0x00];
        der.extend([0x17, 13]);
        der.extend(b"260110120000Z");
        der.extend([0x17, 13]);
        der.extend(b"290118120000Z");
        let (secs, date) = not_after(&der).unwrap();
        assert_eq!(date, "2029-01-18");
        assert_eq!(secs / 86400, days_from_civil(2029, 1, 18));
        // no time value at all is not a certificate with an expiry
        assert!(not_after(&[0x30, 0x00]).is_none());
    }
}

/// Runs only in the Windows smoke job (`FOREVER_LIVE_TESTS=1`, see `.github/workflows/smoke.yml`): the real
/// handshake against the published server, with the CA installed the way `admin_setup` installs it on a player's
/// PC - in the machine root store, which is what the Windows client (schannel) trusts.
#[cfg(all(test, windows))]
mod live {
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
            public_key: crate::config::STOCK_PUBLIC_KEY.into(),
            region_group: 8,
            website: "https://legacy-of-azeroth.com".into(),
        }
    }

    #[test]
    fn preflight_against_the_published_server() {
        if std::env::var_os("FOREVER_LIVE_TESTS").is_none() {
            return;
        }
        let dir = crate::config::config_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("smoke_ca.crt");
        std::fs::write(&ca, pem()).unwrap();
        let added = std::process::Command::new("certutil")
            .args(["-addstore", "-f", "Root"])
            .arg(&ca)
            .status();
        println!("smoke: certutil -addstore Root: {added:?}");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let result = runtime.block_on(preflight(&tunnel()));
        let log = std::fs::read_to_string(dir.join("launcher.log")).unwrap_or_default();
        let tls: Vec<&str> = log.lines().filter(|l| l.contains("tls:")).collect();
        let from = tls.len().saturating_sub(3);
        for line in &tls[from..] {
            println!("smoke launcher.log: {line}");
        }
        assert!(result.is_ok(), "preflight: {result:?}");
        assert!(log.contains("ca sha1"), "no tls line in launcher.log");
    }
}
