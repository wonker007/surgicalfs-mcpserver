//! Generic OpenID Connect provider (`kind = "oidc"`).
//!
//! - **Discovery** (lazily, cached 1 h; a failure is remembered for 30 s):
//!   `GET {issuer}/.well-known/openid-configuration`. The document's `issuer`
//!   must equal the configured issuer exactly (OIDC Discovery §4.3) — with ONE
//!   generic exception for multi-tenant issuers: a document issuer containing
//!   the literal `{tenantid}`, on the same scheme+host as the configured
//!   issuer, is a TEMPLATE; the ID token's `iss` must then equal the template
//!   with `{tenantid}` replaced by the token's `tid` claim, and `tid` must be a
//!   GUID (the documented validation rule for tenant-independent metadata).
//! - **Authorize**: `response_type=code`, `scope=openid email profile`, `state`,
//!   `nonce`, PKCE S256, `prompt=select_account`.
//! - **Exchange**: `POST token_endpoint`, client auth `client_secret_post`
//!   (Basic only when the discovery document's effective method list has Basic
//!   and not post), 10 s timeout, no redirects.
//! - **ID token**: received DIRECTLY from the token endpoint over TLS, so per
//!   OIDC Core §3.1.3.7 (item 6) the TLS server authentication of the issuer
//!   may stand in for the signature check — the signature is deliberately NOT
//!   verified. The claims are: `iss`, `aud` (+ `azp`), `exp`, `iat`, `nonce`,
//!   `sub`, and the optional `email`/`email_verified`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use serde_json::Value;

use super::{
    claimed, endpoint_url_ok, net_err, neutral_display, normalize_email, read_json_capped,
    sanitize, ProviderError, StatusCell, VerifiedIdentity,
};
use crate::state::ProviderSettings;

const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// A discovery FAILURE is remembered this long, so unauthenticated callers
/// can't make us hammer an unreachable provider (F9).
const DISCOVERY_FAILURE_TTL: Duration = Duration::from_secs(30);
/// Allowed clock skew for `iat`.
const CLOCK_SKEW_SECS: i64 = 300;
const TEMPLATE: &str = "{tenantid}";

/// The parts of a discovery document we use, validated.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Discovery {
    /// The document's issuer (equal to the configured one, or a template).
    pub issuer: String,
    pub templated: bool,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// Use HTTP Basic client authentication instead of `client_secret_post`.
    pub basic_auth: bool,
}

pub struct OidcProvider {
    pub(super) id: String,
    pub(super) name: String,
    issuer: String,
    client_id: String,
    client_secret: String,
    http: reqwest::Client,
    cache: Mutex<Option<Cached>>,
    pub(super) status: StatusCell,
}

/// Discovery cache: a good document (1 h) or a recent failure (30 s).
enum Cached {
    Good(Arc<Discovery>, Instant),
    Failed(ProviderError, Instant),
}

impl OidcProvider {
    pub(super) fn new(s: &ProviderSettings, http: reqwest::Client) -> Self {
        Self {
            id: s.id.clone(),
            name: s.name.clone(),
            issuer: s.issuer.trim().to_string(),
            client_id: s.client_id.clone(),
            client_secret: s.client_secret.clone(),
            http,
            cache: Mutex::new(None),
            status: StatusCell::new(),
        }
    }

    pub(super) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Known from a cached discovery document; `None` before discovery.
    pub(super) fn templated(&self) -> Option<bool> {
        match self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(Cached::Good(d, _)) => Some(d.templated),
            _ => None,
        }
    }

    async fn discovery(&self) -> Result<Arc<Discovery>, ProviderError> {
        match self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(Cached::Good(d, at)) if at.elapsed() < DISCOVERY_TTL => return Ok(d.clone()),
            Some(Cached::Failed(e, at)) if at.elapsed() < DISCOVERY_FAILURE_TTL => {
                return Err(e.clone())
            }
            _ => {}
        }
        self.refresh_discovery().await
    }

    /// Fetch discovery now and cache the outcome (good: 1 h; failure: 30 s).
    async fn refresh_discovery(&self) -> Result<Arc<Discovery>, ProviderError> {
        let outcome = self.fetch_discovery().await;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        match outcome {
            Ok(d) => {
                let d = Arc::new(d);
                *cache = Some(Cached::Good(d.clone(), Instant::now()));
                self.status.ready();
                Ok(d)
            }
            Err(e) => {
                *cache = Some(Cached::Failed(e.clone(), Instant::now()));
                self.status.error(&e);
                Err(e)
            }
        }
    }

    async fn fetch_discovery(&self) -> Result<Discovery, ProviderError> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        if !endpoint_url_ok(&url) {
            return Err(ProviderError::Unavailable("invalid issuer URL".into()));
        }
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(net_err)?;
        if !resp.status().is_success() {
            return Err(ProviderError::Unavailable(format!(
                "discovery returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        let doc = read_json_capped(resp).await?;
        validate_discovery(&doc, &self.issuer).map_err(ProviderError::Unavailable)
    }

    pub(super) async fn authorize_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> Result<String, ProviderError> {
        let d = self.discovery().await?;
        Ok(crate::oauth::redirect_with(
            &d.authorization_endpoint,
            &[
                ("client_id", &self.client_id),
                ("redirect_uri", redirect_uri),
                ("response_type", "code"),
                ("scope", "openid email profile"),
                ("state", state),
                ("nonce", nonce),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
                ("prompt", "select_account"),
            ],
        ))
    }

    pub(super) async fn exchange(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<VerifiedIdentity, ProviderError> {
        let d = self.discovery().await?;
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ];
        let mut req = self
            .http
            .post(&d.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json");
        if d.basic_auth {
            // RFC 6749 §2.3.1: form-urlencode both parts before Basic encoding.
            let pe = crate::oauth::percent_encode;
            let cred = base64::engine::general_purpose::STANDARD.encode(format!(
                "{}:{}",
                pe(&self.client_id),
                pe(&self.client_secret)
            ));
            req = req.header(reqwest::header::AUTHORIZATION, format!("Basic {cred}"));
        } else {
            form.push(("client_id", &self.client_id));
            form.push(("client_secret", &self.client_secret));
        }
        let resp = req.form(&form).send().await.map_err(|e| {
            let e = net_err(e);
            self.status.error(&e);
            e
        })?;
        let status = resp.status();
        if !status.is_success() {
            let msg = format!(
                "token endpoint returned HTTP {} (check the client ID/secret and the callback URL registered at the provider)",
                status.as_u16()
            );
            // A 4xx (bad/replayed code — anyone can provoke one) must not flip
            // the dashboard status; only 5xx / network problems do.
            if status.is_server_error() {
                let e = ProviderError::Unavailable(msg);
                self.status.error(&e);
                return Err(e);
            }
            return Err(ProviderError::Refused(msg));
        }
        let body = read_json_capped(resp).await?;
        let claims = body
            .get("id_token")
            .and_then(Value::as_str)
            .and_then(jwt_claims)
            .ok_or_else(|| {
                ProviderError::Unavailable("no usable ID token in the response".into())
            })?;
        self.status.ready();
        validate_id_token(
            &claims,
            &d,
            &self.client_id,
            nonce,
            chrono::Utc::now().timestamp(),
        )
        .map_err(ProviderError::Rejected)
    }

    /// Fresh discovery (bypassing the cache) — the dashboard's "Test".
    pub(super) async fn check(&self) -> Result<String, ProviderError> {
        let d = self.refresh_discovery().await?;
        Ok(format!(
            "discovery OK (issuer {}{})",
            sanitize(&d.issuer, 120),
            if d.templated {
                ", multi-tenant: allow people by invite, email entries can never match"
            } else {
                ""
            }
        ))
    }
}

/// `scheme://host[:port]` of a URL (after neutralising a `{tenantid}`
/// template so it parses).
fn origin(url: &str) -> Option<(String, String, Option<u16>)> {
    let u = reqwest::Url::parse(&url.replace(TEMPLATE, "t")).ok()?;
    Some((
        u.scheme().to_string(),
        u.host_str()?.to_string(),
        u.port_or_known_default(),
    ))
}

/// Validate a discovery document against the configured issuer.
pub(crate) fn validate_discovery(doc: &Value, configured: &str) -> Result<Discovery, String> {
    let s = |k: &str| doc.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let issuer = s("issuer");
    let templated = if issuer == configured {
        false
    } else if issuer.contains(TEMPLATE)
        && origin(&issuer).is_some()
        && origin(&issuer) == origin(configured)
    {
        true
    } else {
        return Err(format!(
            "discovery issuer '{}' does not match the configured issuer",
            sanitize(&issuer, 120)
        ));
    };
    // The (template-substituted) issuer must itself obey the scheme rule.
    if !endpoint_url_ok(&issuer.replace(TEMPLATE, "00000000-0000-0000-0000-000000000000")) {
        return Err("discovery issuer is not an https URL".into());
    }
    let authorization_endpoint = s("authorization_endpoint");
    let token_endpoint = s("token_endpoint");
    for (what, u) in [
        ("authorization_endpoint", &authorization_endpoint),
        ("token_endpoint", &token_endpoint),
    ] {
        if !endpoint_url_ok(u) {
            return Err(format!("discovery {what} is missing or not an https URL"));
        }
    }
    // OIDC Discovery §3: an omitted list means ["client_secret_basic"].
    let methods: Vec<String> = match doc.get("token_endpoint_auth_methods_supported") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => vec!["client_secret_basic".into()],
    };
    let has = |m: &str| methods.iter().any(|x| x == m);
    Ok(Discovery {
        issuer,
        templated,
        authorization_endpoint,
        token_endpoint,
        basic_auth: has("client_secret_basic") && !has("client_secret_post"),
    })
}

/// Decode a JWT's claims WITHOUT signature verification (see module docs).
pub(crate) fn jwt_claims(jwt: &str) -> Option<Value> {
    if jwt.len() > 64 * 1024 {
        return None;
    }
    let mut parts = jwt.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = B64.decode(payload.trim_end_matches('=').as_bytes()).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.is_object().then_some(v)
}

/// `8-4-4-4-12` hex digits.
pub(crate) fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Validate ID-token claims; returns the verified identity.
pub(crate) fn validate_id_token(
    claims: &Value,
    d: &Discovery,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<VerifiedIdentity, String> {
    let str_claim = |k: &str| claims.get(k).and_then(Value::as_str);
    // Issuer.
    let expected = if d.templated {
        let tid = str_claim("tid").unwrap_or("");
        if !is_guid(tid) {
            return Err("tenant id (tid) missing or not a GUID".into());
        }
        d.issuer.replace(TEMPLATE, tid)
    } else {
        d.issuer.clone()
    };
    let iss = str_claim("iss").unwrap_or("");
    let iss_ok = iss == expected || expected.strip_prefix("https://") == Some(iss);
    if !iss_ok {
        return Err("unexpected issuer".into());
    }
    // Audience (+ authorized party).
    let auds: Vec<&str> = match claims.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !auds.contains(&client_id) {
        return Err("audience mismatch".into());
    }
    let azp = str_claim("azp");
    if (auds.len() > 1 && azp != Some(client_id)) || azp.is_some_and(|a| a != client_id) {
        return Err("authorized party (azp) mismatch".into());
    }
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_none_or(|e| e <= now)
    {
        return Err("token expired".into());
    }
    if claims
        .get("iat")
        .and_then(Value::as_i64)
        .is_none_or(|i| i > now + CLOCK_SKEW_SECS)
    {
        return Err("issued in the future".into());
    }
    if !str_claim("nonce")
        .is_some_and(|n| crate::oauth::store::ct_eq(n.as_bytes(), nonce.as_bytes()))
    {
        return Err("nonce mismatch".into());
    }
    let sub = str_claim("sub").unwrap_or("");
    if sub.is_empty() || sub.len() > 255 || !sub.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("missing or malformed subject".into());
    }
    let raw_email = str_claim("email").and_then(normalize_email);
    // Verified only for JSON `true` or the string "true" (some issuers send
    // strings), and only when there is a well-formed email to verify.
    let email_verified = raw_email.is_some()
        && match claims.get("email_verified") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "true",
            _ => false,
        };
    // Only a VERIFIED email is the identity's email; an unverified one is at
    // most a self-claimed name (F1.4).
    let (email, unverified_email) = if email_verified {
        (raw_email, None)
    } else {
        (None, raw_email)
    };
    let claimed_name = claimed(str_claim("name"))
        .or_else(|| claimed(str_claim("preferred_username")))
        .or(unverified_email);
    let display = email
        .clone()
        .unwrap_or_else(|| neutral_display(sub, &expected));
    Ok(VerifiedIdentity {
        issuer: expected,
        subject: sub.to_string(),
        email,
        email_verified,
        display,
        claimed_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CID: &str = "client-123";
    const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    fn disc(issuer: &str, templated: bool) -> Discovery {
        Discovery {
            issuer: issuer.into(),
            templated,
            authorization_endpoint: "https://idp.example.com/auth".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            basic_auth: false,
        }
    }

    fn claims(iss: &str) -> Value {
        json!({ "iss": iss, "aud": CID, "exp": 2000, "iat": 1000, "nonce": "n",
                "sub": "user-1", "email": "Me@Example.com", "email_verified": true })
    }

    #[test]
    fn discovery_issuer_rules() {
        let doc = |iss: &str| {
            json!({
                "issuer": iss,
                "authorization_endpoint": "https://idp.example.com/auth",
                "token_endpoint": "https://idp.example.com/token",
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            })
        };
        let d =
            validate_discovery(&doc("https://idp.example.com"), "https://idp.example.com").unwrap();
        assert!(!d.templated && !d.basic_auth);
        // Exact match required (no trailing-slash leniency, no other issuer).
        assert!(
            validate_discovery(&doc("https://idp.example.com/"), "https://idp.example.com")
                .is_err()
        );
        assert!(
            validate_discovery(&doc("https://evil.example.com"), "https://idp.example.com")
                .is_err()
        );
        // Template: same scheme + host → accepted as a template.
        let multi = "https://login.example.net/common/v2.0";
        let d =
            validate_discovery(&doc("https://login.example.net/{tenantid}/v2.0"), multi).unwrap();
        assert!(d.templated);
        // Template on another host is refused.
        assert!(
            validate_discovery(&doc("https://evil.example.net/{tenantid}/v2.0"), multi).is_err()
        );
        // Endpoints must obey the scheme rule.
        let mut bad = doc("https://idp.example.com");
        bad["token_endpoint"] = json!("http://idp.example.com/token");
        assert!(validate_discovery(&bad, "https://idp.example.com").is_err());
        // Omitted auth-method list → Basic (spec default); Basic-only → Basic.
        let mut basic = doc("https://idp.example.com");
        basic
            .as_object_mut()
            .unwrap()
            .remove("token_endpoint_auth_methods_supported");
        assert!(
            validate_discovery(&basic, "https://idp.example.com")
                .unwrap()
                .basic_auth
        );
        basic["token_endpoint_auth_methods_supported"] = json!(["client_secret_basic"]);
        assert!(
            validate_discovery(&basic, "https://idp.example.com")
                .unwrap()
                .basic_auth
        );
    }

    #[test]
    fn id_token_happy_and_scheme_less_iss() {
        let d = disc("https://idp.example.com", false);
        let id = validate_id_token(&claims("https://idp.example.com"), &d, CID, "n", 1500).unwrap();
        assert_eq!(id.issuer, "https://idp.example.com");
        assert_eq!(id.subject, "user-1");
        assert_eq!(id.email.as_deref(), Some("me@example.com"));
        assert!(id.email_verified);
        assert_eq!(id.display, "me@example.com");
        // Bare-host issuer is accepted and canonicalised.
        let id = validate_id_token(&claims("idp.example.com"), &d, CID, "n", 1500).unwrap();
        assert_eq!(id.issuer, "https://idp.example.com");
        assert!(validate_id_token(&claims("evil.example.com"), &d, CID, "n", 1500).is_err());
    }

    #[test]
    fn id_token_templated_issuer() {
        let d = disc("https://login.example.net/{tenantid}/v2.0", true);
        let iss = format!("https://login.example.net/{TID}/v2.0");
        let mut c = claims(&iss);
        c["tid"] = json!(TID);
        let id = validate_id_token(&c, &d, CID, "n", 1500).unwrap();
        assert_eq!(id.issuer, iss);
        // tid missing / not a GUID / not matching iss → rejected.
        let mut no_tid = claims(&iss);
        no_tid.as_object_mut().unwrap().remove("tid");
        assert!(validate_id_token(&no_tid, &d, CID, "n", 1500).is_err());
        let mut bad_tid = claims("https://login.example.net/evil/v2.0");
        bad_tid["tid"] = json!("evil");
        assert!(validate_id_token(&bad_tid, &d, CID, "n", 1500).is_err());
        let mut other = claims(&iss);
        other["tid"] = json!("00000000-0000-0000-0000-000000000001");
        assert!(validate_id_token(&other, &d, CID, "n", 1500).is_err());
        // The literal template is never an acceptable issuer.
        let mut lit = claims("https://login.example.net/{tenantid}/v2.0");
        lit["tid"] = json!(TID);
        assert!(validate_id_token(&lit, &d, CID, "n", 1500).is_err());
    }

    #[test]
    fn id_token_audience_and_azp() {
        let d = disc("https://idp.example.com", false);
        let mut c = claims("https://idp.example.com");
        c["aud"] = json!([CID, "other"]);
        assert!(
            validate_id_token(&c, &d, CID, "n", 1500).is_err(),
            "multi-aud needs azp"
        );
        c["azp"] = json!(CID);
        assert!(validate_id_token(&c, &d, CID, "n", 1500).is_ok());
        c["azp"] = json!("other");
        assert!(validate_id_token(&c, &d, CID, "n", 1500).is_err());
        let mut single = claims("https://idp.example.com");
        single["azp"] = json!("other");
        assert!(validate_id_token(&single, &d, CID, "n", 1500).is_err());
        single["aud"] = json!("someone-else");
        single.as_object_mut().unwrap().remove("azp");
        assert!(validate_id_token(&single, &d, CID, "n", 1500).is_err());
    }

    #[test]
    fn id_token_claim_rejections_and_email_verification() {
        let d = disc("https://idp.example.com", false);
        let base = claims("https://idp.example.com");
        type M = fn(&mut Value);
        let cases: [(&str, M); 7] = [
            ("expired", |c| c["exp"] = json!(1000)),
            ("future iat", |c| c["iat"] = json!(1500 + 301)),
            ("no iat", |c| {
                c.as_object_mut().unwrap().remove("iat");
            }),
            ("nonce", |c| c["nonce"] = json!("x")),
            ("empty sub", |c| c["sub"] = json!("")),
            ("long sub", |c| c["sub"] = json!("a".repeat(256))),
            ("sub with space", |c| c["sub"] = json!("a b")),
        ];
        for (what, m) in cases {
            let mut c = base.clone();
            m(&mut c);
            assert!(validate_id_token(&c, &d, CID, "n", 1500).is_err(), "{what}");
        }
        for (v, expect) in [
            (json!(true), true),
            (json!("true"), true),
            (json!(false), false),
            (json!("yes"), false),
            (json!(1), false),
            (Value::Null, false),
        ] {
            let mut c = base.clone();
            c["email_verified"] = v;
            let id = validate_id_token(&c, &d, CID, "n", 1500).unwrap();
            assert_eq!(id.email_verified, expect);
            // The identity's email exists ONLY when verified (F1.4).
            assert_eq!(id.email.is_some(), expect);
        }
        // Non-ASCII lookalike email → dropped (never verified); the display is
        // the neutral account form, the self-chosen name is only "claimed".
        let mut c = base.clone();
        c["email"] = json!("\u{212A}ate@example.com");
        c["preferred_username"] = json!("kate\u{202E}\nx");
        let id = validate_id_token(&c, &d, CID, "n", 1500).unwrap();
        assert!(id.email.is_none() && !id.email_verified);
        assert_eq!(id.display, "account user-1 at idp.example.com");
        assert_eq!(id.claimed_name.as_deref(), Some("kate?x"));
    }

    /// F1.4 (port of sr_unverified_email_shown_as_identity_in_requests): an
    /// UNVERIFIED email is never the identity's email nor its display — only a
    /// claimed name.
    #[test]
    fn unverified_email_is_only_a_claimed_name() {
        let d = disc("https://idp.example.com", false);
        let mut c = claims("https://idp.example.com");
        c["email"] = json!("operator@example.com");
        c["email_verified"] = json!(false);
        c["sub"] = json!("attacker-subject-1");
        c.as_object_mut().unwrap().remove("name");
        let id = validate_id_token(&c, &d, CID, "n", 1500).unwrap();
        assert!(id.email.is_none());
        assert!(
            !id.display.contains("operator@example.com"),
            "{}",
            id.display
        );
        assert_eq!(id.display, "account attacker… at idp.example.com");
        assert_eq!(id.claimed_name.as_deref(), Some("operator@example.com"));
        // With a name claim, the name wins as the claimed name.
        c["name"] = json!("The Operator");
        let id = validate_id_token(&c, &d, CID, "n", 1500).unwrap();
        assert_eq!(id.claimed_name.as_deref(), Some("The Operator"));
    }

    #[test]
    fn jwt_and_guid_helpers() {
        let p = B64.encode(br#"{"a":1}"#);
        assert!(jwt_claims(&format!("h.{p}.s")).is_some());
        assert!(jwt_claims(&format!("h.{p}")).is_none());
        assert!(jwt_claims(&format!("h.{p}.s.x")).is_none());
        assert!(jwt_claims("h.!!!.s").is_none());
        assert!(jwt_claims(&format!("h.{}.s", B64.encode(b"[1]"))).is_none());
        assert!(is_guid(TID));
        assert!(!is_guid("72f988bf86f141af91ab2d7cd011db47"));
        assert!(!is_guid("zzf988bf-86f1-41af-91ab-2d7cd011db47"));
    }
}
