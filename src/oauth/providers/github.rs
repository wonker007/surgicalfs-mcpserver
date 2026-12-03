//! GitHub sign-in (`kind = "github"`): OAuth 2.0 web flow + the user API (no
//! discovery, no ID token). `base_url`/`api_url` are configurable (GitHub
//! Enterprise Server, test mocks) and obey the https/loopback rule.
//!
//! - Authorize: `{base_url}/login/oauth/authorize` (`scope=read:user user:email`,
//!   `state`, PKCE S256).
//! - Token: `POST {base_url}/login/oauth/access_token` with
//!   `Accept: application/json` (GitHub answers errors with HTTP 200 + `error`).
//! - Identity: `GET {api_url}/user` (numeric `id` = subject, `login` = an unverified claimed name)
//!   and `GET {api_url}/user/emails` (the `primary && verified` entry is the
//!   verified email). Any API error fails the sign-in (fail closed).

use serde_json::Value;

use super::{
    claimed, net_err, neutral_display, normalize_email, read_json_capped, sanitize, ProviderError,
    StatusCell, VerifiedIdentity, USER_AGENT,
};

/// An upstream HTTP error: 5xx = unavailable (marks the provider broken),
/// anything else = refused (a bad code or token; never flips the status).
fn http_error(status: reqwest::StatusCode, msg: String) -> ProviderError {
    if status.is_server_error() {
        ProviderError::Unavailable(msg)
    } else {
        ProviderError::Refused(msg)
    }
}
use crate::state::ProviderSettings;

pub const DEFAULT_BASE_URL: &str = "https://github.com";
pub const DEFAULT_API_URL: &str = "https://api.github.com";

pub struct GitHubProvider {
    pub(super) id: String,
    pub(super) name: String,
    base_url: String,
    api_url: String,
    client_id: String,
    client_secret: String,
    http: reqwest::Client,
    pub(super) status: StatusCell,
}

impl GitHubProvider {
    pub(super) fn new(s: &ProviderSettings, http: reqwest::Client) -> Self {
        let or = |v: &str, d: &str| {
            let v = v.trim().trim_end_matches('/');
            if v.is_empty() { d } else { v }.to_string()
        };
        Self {
            id: s.id.clone(),
            name: s.name.clone(),
            base_url: or(&s.base_url, DEFAULT_BASE_URL),
            api_url: or(&s.api_url, DEFAULT_API_URL),
            client_id: s.client_id.clone(),
            client_secret: s.client_secret.clone(),
            http,
            status: StatusCell::new(),
        }
    }

    pub(super) fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(super) fn authorize_url(&self, redirect_uri: &str, state: &str, challenge: &str) -> String {
        crate::oauth::redirect_with(
            &format!("{}/login/oauth/authorize", self.base_url),
            &[
                ("client_id", &self.client_id),
                ("redirect_uri", redirect_uri),
                ("scope", "read:user user:email"),
                ("state", state),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
            ],
        )
    }

    async fn api_get(&self, token: &str, path: &str) -> Result<Value, ProviderError> {
        let resp = self
            .http
            .get(format!("{}{path}", self.api_url))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(net_err)?;
        if !resp.status().is_success() {
            return Err(http_error(
                resp.status(),
                format!("user API {path} returned HTTP {}", resp.status().as_u16()),
            ));
        }
        read_json_capped(resp).await
    }

    pub(super) async fn exchange(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<VerifiedIdentity, ProviderError> {
        let result = self.exchange_inner(code, redirect_uri, verifier).await;
        match &result {
            Ok(_) => self.status.ready(),
            Err(e) => self.status.error(e),
        }
        result
    }

    async fn exchange_inner(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<VerifiedIdentity, ProviderError> {
        let resp = self
            .http
            .post(format!("{}/login/oauth/access_token", self.base_url))
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .map_err(net_err)?;
        if !resp.status().is_success() {
            return Err(http_error(
                resp.status(),
                format!("token endpoint returned HTTP {}", resp.status().as_u16()),
            ));
        }
        let body = read_json_capped(resp).await?;
        let Some(token) = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| {
                !t.is_empty() && t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic())
            })
        else {
            // e.g. {"error":"bad_verification_code"} — the error code is safe to log.
            let err = body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("no access token");
            return Err(ProviderError::Refused(format!(
                "token exchange refused ({}) — check the client ID/secret and the callback URL",
                sanitize(err, 60)
            )));
        };
        let user = self.api_get(token, "/user").await?;
        let id = user
            .get("id")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
            .ok_or_else(|| ProviderError::Rejected("user API returned no numeric id".into()))?;
        let login = user.get("login").and_then(Value::as_str).unwrap_or("");
        let emails = self.api_get(token, "/user/emails").await?;
        let email = emails
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| {
                e.get("primary").and_then(Value::as_bool) == Some(true)
                    && e.get("verified").and_then(Value::as_bool) == Some(true)
            })
            .and_then(|e| e.get("email").and_then(Value::as_str))
            .and_then(normalize_email);
        let subject = id.to_string();
        // Honest display (F1.4): the verified email, else the neutral account
        // form. The login is self-chosen text → only a claimed name.
        let display = email
            .clone()
            .unwrap_or_else(|| neutral_display(&subject, &self.base_url));
        Ok(VerifiedIdentity {
            issuer: self.base_url.clone(),
            subject,
            email_verified: email.is_some(),
            email,
            display,
            claimed_name: claimed(Some(login)),
        })
    }

    /// Reachability of the API base (any HTTP answer below 500 counts).
    pub(super) async fn check(&self) -> Result<String, ProviderError> {
        let r = self
            .http
            .get(&self.api_url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .send()
            .await
            .map_err(net_err);
        let result = match r {
            Ok(resp) if resp.status().as_u16() < 500 => Ok(format!(
                "API reachable (HTTP {}); credentials are checked at the first sign-in",
                resp.status().as_u16()
            )),
            Ok(resp) => Err(ProviderError::Unavailable(format!(
                "API returned HTTP {}",
                resp.status().as_u16()
            ))),
            Err(e) => Err(e),
        };
        match &result {
            Ok(_) => self.status.ready(),
            Err(e) => self.status.error(e),
        }
        result
    }
}
