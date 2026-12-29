//! The console's sign-in state cookie, which RustFS 1.1.0 sets and then
//! drops (a workaround, to remove once RustFS sends it itself).
//!
//! RustFS 1.1.0 binds a console sign-in to the browser that started it:
//! its authorize handler (`GET /rustfs/admin/v3/oidc/authorize/<provider>`)
//! answers 302 to the provider with `Set-Cookie: rustfs_oidc_state=<state>;
//! Path=<callback path>; Max-Age=300; HttpOnly; SameSite=Lax[; Secure]`, and
//! the callback refuses a `state` that does not come back with that cookie
//! ("OIDC login was not started by this browser"). But its admin gateway
//! (`server/gateway_stack/control_plane.rs`, `respond`) removes every header
//! of rustfs/gateway's `OWNED_RESPONSE_HEADERS` from a handler's answer, and
//! `set-cookie` is one of them: the cookie never leaves RustFS, so every
//! console sign-in fails at the callback.
//!
//! The lake's gate (`compose/lake-gate.sh`) sends the authorize request here,
//! after the same checks as any other request (the core's lake check). The
//! adapter asks RustFS for it directly (its TLS port, with the machine's
//! certificate, as the gate does) and answers what RustFS answered. When that
//! is RustFS's redirect to the provider and it carries no `Set-Cookie`, the
//! adapter adds the one RustFS built: the same name, the `state` RustFS put
//! in that redirect, and the path and `Secure` of the `redirect_uri` in it,
//! with RustFS's attributes. The check is RustFS's, unchanged: the cookie is
//! set only on the browser whose request RustFS answered, with the state
//! RustFS generated for it. A RustFS that sends the cookie itself is passed
//! through as it is (nothing added), so the workaround falls silent once
//! RustFS is fixed.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::Certs;

/// RustFS's cookie.
pub const COOKIE: &str = "rustfs_oidc_state";
/// RustFS's lifetime of it, in seconds.
pub const MAX_AGE_SECS: u64 = 300;
/// The authorize path's prefix (the provider follows).
pub const AUTHORIZE_PREFIX: &str = "/rustfs/admin/v3/oidc/authorize/";

/// The request headers passed on to RustFS (who asked, as the gate saw it).
const PASSED: [&str; 5] = [
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
    "user-agent",
];

/// The `Set-Cookie` RustFS builds for its redirect to the provider at
/// `location`: `None` when it is not one (no `state` or `redirect_uri`, or
/// a value a cookie cannot carry).
pub fn state_cookie(location: &str) -> Option<String> {
    let url = reqwest::Url::parse(location).ok()?;
    let mut state = None;
    let mut redirect = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "state" if state.is_none() => state = Some(v.into_owned()),
            "redirect_uri" if redirect.is_none() => redirect = Some(v.into_owned()),
            _ => {}
        }
    }
    let state = state.filter(|s| !s.is_empty() && cookie_safe(s))?;
    let callback = reqwest::Url::parse(&redirect?).ok()?;
    let path = callback.path();
    if path.contains(';') || path.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut cookie =
        format!("{COOKIE}={state}; Path={path}; Max-Age={MAX_AGE_SECS}; HttpOnly; SameSite=Lax");
    if callback.scheme() == "https" {
        cookie.push_str("; Secure");
    }
    Some(cookie)
}

/// RFC 6265 cookie-value characters (RustFS's `is_safe_cookie_value`).
fn cookie_safe(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\'))
}

/// Where RustFS answers: `host:port` to resolve (`rustfs:9000`, on the
/// lake's network) and the name its certificate carries (the machine's).
#[derive(Debug)]
pub struct Upstream {
    pub address: String,
    pub server_name: String,
    pub certs: Arc<Certs>,
}

impl Upstream {
    async fn client(&self) -> Result<(reqwest::Client, String), String> {
        let (ca, bundle) = self.certs.pems()?;
        let ca = reqwest::Certificate::from_pem(ca.as_bytes()).map_err(|e| e.to_string())?;
        let me = reqwest::Identity::from_pem(bundle.as_bytes()).map_err(|e| e.to_string())?;
        let addr = tokio::net::lookup_host(&self.address)
            .await
            .map_err(|e| format!("{}: {e}", self.address))?
            .next()
            .ok_or_else(|| format!("{}: no address", self.address))?;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(ca)
            .identity(me)
            .resolve(&self.server_name, addr)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?;
        Ok((
            client,
            format!("https://{}:{}", self.server_name, addr.port()),
        ))
    }
}

/// The authorize route over `upstream`.
pub fn router(upstream: Upstream) -> Router {
    Router::new()
        .route(&format!("{AUTHORIZE_PREFIX}{{provider}}"), get(authorize))
        .with_state(Arc::new(upstream))
}

async fn authorize(
    State(up): State<Arc<Upstream>>,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // RustFS checks the provider's name itself; only keep the path plain.
    if provider.is_empty()
        || !provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return (StatusCode::BAD_REQUEST, "invalid provider").into_response();
    }
    let (client, base) = match up.client().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "console sign-in: reaching RustFS");
            return (StatusCode::BAD_GATEWAY, "the lake does not answer").into_response();
        }
    };
    let mut url = format!("{base}{AUTHORIZE_PREFIX}{provider}");
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(&q);
    }
    let mut request = client.get(&url);
    for name in PASSED {
        for value in headers.get_all(name) {
            request = request.header(name, value.clone());
        }
    }
    let answer = match request.send().await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "console sign-in: RustFS's authorize");
            return (StatusCode::BAD_GATEWAY, "the lake does not answer").into_response();
        }
    };
    let status = StatusCode::from_u16(answer.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = HeaderMap::new();
    for (name, value) in answer.headers() {
        if matches!(
            name.as_str(),
            "connection" | "transfer-encoding" | "content-length" | "keep-alive"
        ) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.append(n, v);
        }
    }
    if status.is_redirection() && !out.contains_key(header::SET_COOKIE) {
        let cookie = out
            .get(header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .and_then(state_cookie)
            .and_then(|c| HeaderValue::from_str(&c).ok());
        match cookie {
            Some(c) => {
                out.insert(header::SET_COOKIE, c);
                tracing::debug!("console sign-in: RustFS's state cookie set");
            }
            None => tracing::warn!("console sign-in: RustFS's redirect carries no state"),
        }
    }
    let body = answer.bytes().await.unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    *response.headers_mut() = out;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCATION: &str = "https://qd.test/api/oauth/authorize?response_type=code&client_id=lake-rustfs&state=Abc-123_x&code_challenge=c&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fqd.test%2Frustfs%2Fadmin%2Fv3%2Foidc%2Fcallback%2Fdefault&scope=openid";

    #[test]
    fn the_cookie_is_rustfs_own() {
        assert_eq!(
            state_cookie(LOCATION).as_deref(),
            Some("rustfs_oidc_state=Abc-123_x; Path=/rustfs/admin/v3/oidc/callback/default; Max-Age=300; HttpOnly; SameSite=Lax; Secure")
        );
    }

    #[test]
    fn plain_http_callback_is_not_secure() {
        let l = LOCATION.replace("https%3A", "http%3A");
        assert!(!state_cookie(&l).unwrap().contains("Secure"));
    }

    #[test]
    fn no_state_no_redirect_no_cookie() {
        assert!(state_cookie(
            "https://qd.test/api/oauth/authorize?redirect_uri=https%3A%2F%2Fx%2Fcb"
        )
        .is_none());
        assert!(state_cookie("https://qd.test/api/oauth/authorize?state=abc").is_none());
        assert!(state_cookie(
            "https://qd.test/api/oauth/authorize?state=&redirect_uri=https%3A%2F%2Fx%2Fcb"
        )
        .is_none());
        assert!(state_cookie("/relative?state=abc").is_none());
    }

    #[test]
    fn unsafe_values_are_refused() {
        for bad in ["a%3Bb", "a%20b", "a%22b", "a%2Cb", "a%5Cb", "a%0Ab"] {
            let l = format!("https://i/a?state={bad}&redirect_uri=https%3A%2F%2Fx%2Fcb");
            assert!(state_cookie(&l).is_none(), "{bad}");
        }
        let l = "https://i/a?state=ok&redirect_uri=https%3A%2F%2Fx%2Fcb%3Bx";
        assert!(state_cookie(l).is_none());
    }
}
