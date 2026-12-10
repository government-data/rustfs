//! The installation's revoked certificates (sdk decision 0034, amendment of
//! 2026-12-10), for the two ways into the lake that do not ask the core:
//!
//! - the gate's backups path (`compose/lake-gate.sh`): the installation's
//!   backups bucket passes on a client certificate of the CA and RustFS's
//!   signature alone, so that a new master reads its copy back while the
//!   core is what it restores. The gate asks this check (`forwardAuth` to
//!   `GET /backups/check` on the adapter's plain port, on the lake's own
//!   network) with the machine at its door in
//!   `X-Forwarded-Tls-Client-Cert-Info`, which the gate's `passTLSClientCert`
//!   writes over whatever came. The answer is 200 only when the list is
//!   there and does not name that certificate's serial: no list (a node
//!   agent that never got it from the core), a list that does not read, or
//!   no machine named are refused (403), so a lost master's certificate
//!   (the recovery kit's) cannot slip through while the list is missing;
//! - the adapter's own callers (`lake-admin/1`, the core server's
//!   certificate): a listed serial is refused. With no list they pass, as
//!   before: the recovery kit carries no certificate of that role.
//!
//! The list is the node agent's `revoked-serials` (core
//! `node-agent/src/revoked.rs`) in the machine's copy the adapter reads
//! (`QD_LAKE_ADMIN_TLS_DIR`): a comment line, then one serial per line,
//! lowercase hex of whole bytes with no leading zero byte, as the core
//! keeps them. Read again at every check (a small file).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;

/// The node agent's file.
pub const FILE: &str = "revoked-serials";
/// The gate's check.
pub const CHECK_PATH: &str = "/backups/check";
/// The header a gate's Traefik writes the machine at its door in.
pub const INFO_HEADER: &str = "x-forwarded-tls-client-cert-info";

/// A serial normalised: lowercase hex of whole bytes, no leading zero byte.
pub fn normal(text: &str) -> Option<String> {
    let digits: String = text
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if digits.is_empty() || digits.len() > 128 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits
    };
    let mut s = padded.as_str();
    while s.len() > 2 && s.starts_with("00") {
        s = &s[2..];
    }
    (s != "00").then(|| s.to_string())
}

/// The list in `dir`: `Err` when it is not there or does not read.
pub fn read(dir: &Path) -> Result<Vec<String>, String> {
    let file = dir.join(FILE);
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(
            normal(line).ok_or_else(|| format!("{}: {line:?} is not a serial", file.display()))?,
        );
    }
    Ok(out)
}

/// Whether `serial` (any form [`normal`] takes) is listed in `dir`; `false`
/// with no list.
pub fn listed(dir: &Path, serial: &str) -> bool {
    let Some(serial) = normal(serial) else {
        return false;
    };
    read(dir).is_ok_and(|all| all.contains(&serial))
}

/// A serial in decimal, as Traefik writes it, to lowercase hex of whole
/// bytes with no leading zero byte. `None` if it is not 1 to 60 digits.
pub fn decimal_to_hex(decimal: &str) -> Option<String> {
    if !(1..=60).contains(&decimal.len()) || !decimal.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut bytes: Vec<u8> = vec![0];
    for digit in decimal.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in &mut bytes {
            let value = u32::from(*byte) * 10 + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
        if carry > 0 {
            bytes.push(carry as u8);
        }
    }
    let hex: String = bytes.iter().rev().map(|b| format!("{b:02x}")).collect();
    normal(&hex)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The machine at the gate's door: its subject (`O=qd,OU=…,CN=…`) and its
/// serial in hex, from the first entry of the one info header.
pub fn named(headers: &HeaderMap) -> Option<(String, String)> {
    let mut values = headers.get_all(INFO_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let decoded = percent_decode(value.to_str().ok()?.trim())?;
    let rest = decoded.strip_prefix("Subject=\"")?;
    let (subject, rest) = rest.split_once('"')?;
    let rest = rest.strip_prefix(";SerialNumber=\"")?;
    let (serial, _) = rest.split_once('"')?;
    Some((subject.to_string(), decimal_to_hex(serial)?))
}

/// What the check answers for `headers` with the list in `dir`.
pub fn decide(dir: &Path, headers: &HeaderMap) -> (StatusCode, &'static str) {
    let Some((subject, serial)) = named(headers) else {
        tracing::warn!("backups path: no machine named by the gate: refused");
        return (StatusCode::FORBIDDEN, "no machine");
    };
    match read(dir) {
        Err(e) => {
            tracing::warn!(%subject, error = %e, "backups path: no revocation list, refused until the node agent writes it");
            (StatusCode::FORBIDDEN, "no revocation list")
        }
        Ok(all) if all.contains(&serial) => {
            tracing::warn!(%subject, %serial, "backups path: a revoked certificate, refused");
            (StatusCode::FORBIDDEN, "revoked")
        }
        Ok(_) => {
            tracing::debug!(%subject, "backups path: passed");
            (StatusCode::OK, "ok")
        }
    }
}

/// The check's routes over the list in `dir`.
pub fn router(dir: PathBuf) -> Router {
    Router::new()
        .route(
            CHECK_PATH,
            any(
                |State(dir): State<Arc<PathBuf>>, headers: HeaderMap| async move {
                    decide(&dir, &headers)
                },
            ),
        )
        .with_state(Arc::new(dir))
}

/// Serves the check on `addr` (plain HTTP, the lake's own network) until
/// `shutdown`.
pub async fn serve(
    addr: SocketAddr,
    dir: PathBuf,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(tcp, router(dir))
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(serial_decimal: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        let v = format!(
            "Subject%3D%22O%3Dqd%2COU%3Dupdater%2CCN%3Dupdater%22%3BSerialNumber%3D%22{serial_decimal}%22"
        );
        h.insert(INFO_HEADER, v.parse().unwrap());
        h
    }

    fn dir(name: &str, list: Option<&str>) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qd-revoked-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        if let Some(list) = list {
            std::fs::write(d.join(FILE), list).unwrap();
        }
        d
    }

    #[test]
    fn traefiks_decimal_serial_is_the_cores_hex() {
        assert_eq!(decimal_to_hex("43794").as_deref(), Some("ab12"));
        assert_eq!(decimal_to_hex("255").as_deref(), Some("ff"));
        assert_eq!(decimal_to_hex("x"), None);
        assert_eq!(normal("00:AB").as_deref(), Some("ab"));
        let (subject, serial) = named(&info("43794")).unwrap();
        assert_eq!(
            (subject.as_str(), serial.as_str()),
            ("O=qd,OU=updater,CN=updater", "ab12")
        );
    }

    #[test]
    fn a_listed_serial_no_list_or_no_machine_is_refused() {
        let d = dir("decide", Some("# list\nab12\n"));
        assert_eq!(decide(&d, &info("43794")).0, StatusCode::FORBIDDEN);
        assert_eq!(decide(&d, &info("43795")).0, StatusCode::OK);
        assert_eq!(decide(&d, &HeaderMap::new()).0, StatusCode::FORBIDDEN);
        let none = dir("none", None);
        assert_eq!(decide(&none, &info("43795")).1, "no revocation list");
        let bad = dir("bad", Some("not a serial\n"));
        assert_eq!(decide(&bad, &info("43795")).0, StatusCode::FORBIDDEN);
        let empty = dir("empty", Some("# none\n"));
        assert_eq!(decide(&empty, &info("43794")).0, StatusCode::OK);
        // The adapter's callers: refused when listed, passed with no list.
        assert!(listed(&d, "AB:12"));
        assert!(!listed(&none, "ab12"));
        for x in [d, none, bad, empty] {
            std::fs::remove_dir_all(x).unwrap();
        }
    }
}
