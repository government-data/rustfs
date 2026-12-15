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
//! keeps them. Beside it, `revoked-before` (third amendment of
//! 2026-12-10): `<role> <machine> <unix seconds>` per line, a machine the
//! core signed again on the spot (a restored master's machine and agent):
//! a certificate `O=qd, OU=<role>, CN=<machine>` whose notBefore is
//! earlier is refused too, also one the restored core never knew (a
//! renewal between the copy and the loss). The gate passes the
//! certificate's notBefore (`NB`) with its subject and serial. Without
//! that file (a core older than it) no machine is refused by moment; one
//! that does not read refuses the backups path as the serials' list does.
//! Both read again at every check (small files).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;

/// The node agent's file.
pub const FILE: &str = "revoked-serials";
/// The machines' revoked moments, beside it.
pub const BEFORE_FILE: &str = "revoked-before";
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

/// A machine whose certificates that start before `before` (Unix seconds)
/// are revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Before {
    pub role: String,
    pub machine: String,
    pub before: i64,
}

/// The machines' moments in `dir`: empty when the file is not there (a
/// core older than it), `Err` when it does not read; a line that is not
/// three fields is left out.
pub fn read_before(dir: &Path) -> Result<Vec<Before>, String> {
    let file = dir.join(BEFORE_FILE);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", file.display())),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(role), Some(machine), Some(before), None) => Some(Before {
                    role: role.to_string(),
                    machine: machine.to_string(),
                    before: before.parse().ok()?,
                }),
                _ => None,
            }
        })
        .collect())
}

/// Whether a certificate of `role` and `machine` that starts at
/// `not_before` (`None`: not known) is revoked by `all`: one of that
/// machine that starts earlier, or whose start is not known.
pub fn before_refuses(all: &[Before], role: &str, machine: &str, not_before: Option<i64>) -> bool {
    all.iter().any(|b| {
        b.role == role && b.machine == machine && not_before.is_none_or(|nb| nb < b.before)
    })
}

/// A certificate (DER) revoked by `dir`'s lists: its serial listed, or its
/// machine signed again after it started. `false` when neither list reads
/// (the adapter's own callers pass without lists, as before).
pub fn cert_revoked(dir: &Path, der: &[u8]) -> bool {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return false;
    };
    if listed(dir, &cert.raw_serial_as_string()) {
        return true;
    }
    let Ok(all) = read_before(dir) else {
        return false;
    };
    let field = |it: &mut dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue<'_>>| {
        it.next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let subject = cert.subject();
    let role = field(&mut subject.iter_organizational_unit());
    let machine = field(&mut subject.iter_common_name());
    let not_before = cert.validity().not_before.timestamp();
    before_refuses(&all, &role, &machine, Some(not_before))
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

/// The machine at the gate's door, from the first entry of the one info
/// header (`Subject="O=qd,OU=…,CN=…";SerialNumber="…";NB="…"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// `O=qd,OU=…,CN=…`.
    pub subject: String,
    /// Hex, as the core keeps it.
    pub serial: String,
    /// notBefore, Unix seconds, when the gate passed it.
    pub not_before: Option<i64>,
}

impl Named {
    /// The subject's `name=` part (`OU`, `CN`).
    pub fn part(&self, name: &str) -> &str {
        self.subject
            .split(',')
            .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_default()
    }
}

/// The machine at the gate's door: its subject, its serial in hex and its
/// notBefore, from the first entry of the one info header.
pub fn named(headers: &HeaderMap) -> Option<Named> {
    let mut values = headers.get_all(INFO_HEADER).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let decoded = percent_decode(value.to_str().ok()?.trim())?;
    // `key="value"` pairs joined by `;`; a `,` after a value starts the
    // next certificate of the chain.
    let mut fields = Vec::new();
    let mut rest = decoded.as_str();
    loop {
        let (key, after) = rest.split_once("=\"")?;
        let (value, after) = after.split_once('"')?;
        fields.push((key, value));
        match after.chars().next() {
            Some(';') => rest = &after[1..],
            _ => break,
        }
    }
    let get = |k: &str| fields.iter().find(|(key, _)| *key == k).map(|(_, v)| *v);
    Some(Named {
        subject: get("Subject")?.to_string(),
        serial: decimal_to_hex(get("SerialNumber")?)?,
        not_before: get("NB").and_then(|v| v.parse().ok()),
    })
}

/// What the check answers for `headers` with the lists in `dir`.
pub fn decide(dir: &Path, headers: &HeaderMap) -> (StatusCode, &'static str) {
    let Some(named) = named(headers) else {
        tracing::warn!("backups path: no machine named by the gate: refused");
        return (StatusCode::FORBIDDEN, "no machine");
    };
    let subject = &named.subject;
    let serial = &named.serial;
    let before = match (read(dir), read_before(dir)) {
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!(%subject, error = %e, "backups path: no revocation list, refused until the node agent writes it");
            return (StatusCode::FORBIDDEN, "no revocation list");
        }
        (Ok(all), _) if all.contains(serial) => {
            tracing::warn!(%subject, %serial, "backups path: a revoked certificate, refused");
            return (StatusCode::FORBIDDEN, "revoked");
        }
        (Ok(_), Ok(before)) => before,
    };
    if before_refuses(
        &before,
        named.part("OU"),
        named.part("CN"),
        named.not_before,
    ) {
        tracing::warn!(%subject, %serial, not_before = ?named.not_before, "backups path: a certificate older than its machine's signing again, refused");
        return (StatusCode::FORBIDDEN, "revoked");
    }
    tracing::debug!(%subject, "backups path: passed");
    (StatusCode::OK, "ok")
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
        info_nb(serial_decimal, 1000)
    }

    fn info_nb(serial_decimal: &str, nb: i64) -> HeaderMap {
        let mut h = HeaderMap::new();
        let v = format!(
            "Subject%3D%22O%3Dqd%2COU%3Dupdater%2CCN%3Dupdater%22%3BSerialNumber%3D%22{serial_decimal}%22%3BNB%3D%22{nb}%22"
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
        let n = named(&info("43794")).unwrap();
        assert_eq!(
            (n.subject.as_str(), n.serial.as_str(), n.not_before),
            ("O=qd,OU=updater,CN=updater", "ab12", Some(1000))
        );
        assert_eq!((n.part("OU"), n.part("CN")), ("updater", "updater"));
        // A gate that passes no notBefore, and a chain of two.
        let mut h = HeaderMap::new();
        h.insert(
            INFO_HEADER,
            "Subject%3D%22O%3Dqd%2COU%3Dapp%2CCN%3Dqd-master%22%3BSerialNumber%3D%22255%22%2CSubject%3D%22CN%3Dca%22"
                .parse()
                .unwrap(),
        );
        let n = named(&h).unwrap();
        assert_eq!(
            (n.serial.as_str(), n.not_before, n.part("CN")),
            ("ff", None, "qd-master")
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
        // The updater signed again at 2000: its certificates that start
        // earlier are refused, also an unlisted serial; the new one and
        // later renewals pass; one whose start the gate did not say too.
        std::fs::write(empty.join(BEFORE_FILE), "# m\nupdater updater 2000\n").unwrap();
        assert_eq!(
            decide(&empty, &info_nb("99", 1999)),
            (StatusCode::FORBIDDEN, "revoked")
        );
        assert_eq!(decide(&empty, &info_nb("99", 2000)).0, StatusCode::OK);
        assert_eq!(decide(&empty, &info_nb("99", 9000)).0, StatusCode::OK);
        let mut no_nb = HeaderMap::new();
        no_nb.insert(
            INFO_HEADER,
            "Subject%3D%22O%3Dqd%2COU%3Dupdater%2CCN%3Dupdater%22%3BSerialNumber%3D%2299%22"
                .parse()
                .unwrap(),
        );
        assert_eq!(decide(&empty, &no_nb).0, StatusCode::FORBIDDEN);
        assert!(before_refuses(
            &read_before(&empty).unwrap(),
            "updater",
            "updater",
            Some(1)
        ));
        assert!(read_before(&d).unwrap().is_empty(), "no file: none");
        // The adapter's callers: refused when listed, passed with no list.
        assert!(listed(&d, "AB:12"));
        assert!(!listed(&none, "ab12"));
        for x in [d, none, bad, empty] {
            std::fs::remove_dir_all(x).unwrap();
        }
    }
}
