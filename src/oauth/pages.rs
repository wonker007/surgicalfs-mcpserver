//! The browser-facing HTML pages of full-mode OAuth: provider chooser, consent,
//! denied, and error. One shared style; no scripts, no external assets, no
//! vendor names; every interpolated value is HTML-escaped; every page is
//! frame-blocked (`X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`),
//! `no-store`, and sends no referrer.

use axum::{
    http::{header, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:520px;margin:48px auto;padding:0 20px;color:#222}h1{font-size:20px}p{font-size:15px;line-height:1.45}dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 14px;font-size:14px}dt{color:#666}dd{margin:0;word-break:break-all}.warn{background:#fff4e5;border:1px solid #f0b46c;border-radius:6px;padding:10px 12px;font-size:14px;margin:18px 0}button,.btn{display:inline-block;font-size:15px;padding:9px 18px;border-radius:6px;border:1px solid #999;cursor:pointer;margin:0 8px 8px 0;color:#222;background:#f6f6f6;text-decoration:none}.allow{background:#1a7f37;color:#fff;border-color:#1a7f37;pointer-events:none;opacity:.5;animation:en 0s 1s forwards}@keyframes en{to{pointer-events:auto;opacity:1}}.sr{color:#888;font-size:12px}ul{list-style:none;padding:0}";

/// Minimal HTML escaping; control characters become `?`, Unicode format
/// characters (bidi overrides, zero-width…) are dropped.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            c if super::providers::is_format_char(c) => {}
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// Build a page. `title` and `body` must already be escaped HTML.
fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>"
    );
    let mut resp = (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Several enabled providers: one link per provider.
/// `providers` = `(id, name)`; links go to `/authorize?txn=…&provider=…`.
pub fn chooser(providers: &[(String, String)], txn: &str) -> Response {
    let items: String = providers
        .iter()
        .map(|(id, name)| {
            format!(
                "<li><a class=\"btn\" href=\"/authorize?txn={}&amp;provider={}\">Continue with {}</a></li>",
                escape(&super::percent_encode(txn)),
                escape(&super::percent_encode(id)),
                escape(name)
            )
        })
        .collect();
    page(
        StatusCode::OK,
        "Sign in to SurgicalFS",
        &format!("<h1>Sign in to this SurgicalFS server</h1><p>Choose how to sign in:</p><ul>{items}</ul>"),
    )
}

/// What the consent page shows.
pub struct ConsentView<'a> {
    pub consent_id: &'a str,
    pub provider_id: &'a str,
    pub provider_name: &'a str,
    pub display: &'a str,
    /// What the account calls itself (UNVERIFIED) — shown labelled as such.
    pub claimed_name: Option<&'a str>,
    /// Self-reported by the registering client (or, for an app added by hand,
    /// the name the operator gave it in the dashboard).
    pub client_name: &'a str,
    /// The app was added by the operator in the dashboard (decided by the
    /// caller from the stored client record). The page then says so in the
    /// place of "name supplied by the app".
    pub by_hand: bool,
    pub client_short: &'a str,
    pub registered: &'a str,
    pub return_to: &'a str,
    pub server: &'a str,
    /// Shown above the form when a POST was refused (box not ticked / too fast).
    pub notice: Option<&'a str>,
}

/// ` (calls itself “…” — unverified)` or nothing.
fn claimed_suffix(claimed: Option<&str>) -> String {
    match claimed.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => format!(
            " <span class=\"sr\">(calls itself “{}” — unverified)</span>",
            escape(c)
        ),
        None => String::new(),
    }
}

/// The consent interstitial: shown only after an allowed sign-in. It names
/// the requesting app and needs TWO separately placed deliberate actions
/// (F5): a required checkbox ABOVE the details and the Allow button BELOW
/// them (Allow is also CSS-disabled for 1 s; the server additionally refuses
/// an Allow that arrives < 1.5 s after rendering or without the box). No
/// scripts. The POST must come from the browser holding the sign-in cookie.
pub fn consent(v: &ConsentView) -> Response {
    let name: String = v.client_name.chars().take(40).collect();
    let name = if name.trim().is_empty() {
        "(unnamed app)".to_string()
    } else {
        name
    };
    let notice = v
        .notice
        .map(|n| format!("<p class=\"warn\">{}</p>", escape(n)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Allow this app to use your SurgicalFS server?</h1>{notice}\
<form method=\"post\" action=\"/oauth/{pid}/callback\"><input type=\"hidden\" name=\"consent\" value=\"{cid}\">\
<div class=\"warn\"><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> <b>I started this connection from my own AI app just now.</b></label><br>Only click Allow if you just clicked Connect (or Reconnect) in your AI app yourself. If you opened a link someone sent you, click Deny — Allow would give that app read/write access to your files.</div>\
<dl><dt>App</dt><dd>{name} <span class=\"sr\">({name_note})</span></dd><dt>Client ID</dt><dd>{client}…</dd><dt>Registered</dt><dd>{registered}</dd><dt>Returns to</dt><dd>{dest}</dd><dt>Server</dt><dd>{server}</dd><dt>Signed in with</dt><dd>{provider}</dd><dt>Signed in as</dt><dd>{display}{claimed}</dd></dl>\
<p><button class=\"allow\" type=\"submit\" name=\"decision\" value=\"allow\">Allow</button><button type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate>Deny</button></p></form>",
        claimed = claimed_suffix(v.claimed_name),
        name = escape(&name),
        // A self-registered app names itself; an app added by hand was named
        // by the operator, and the page says so (a person can then tell it
        // from another app that gave itself the same name).
        name_note = if v.by_hand {
            "added by the operator in this server's dashboard"
        } else {
            "name supplied by the app"
        },
        client = escape(v.client_short),
        registered = escape(v.registered),
        dest = escape(v.return_to),
        server = escape(v.server),
        provider = escape(v.provider_name),
        display = escape(v.display),
        pid = escape(&super::percent_encode(v.provider_id)),
        cid = escape(v.consent_id),
    );
    page(StatusCode::OK, "Authorize SurgicalFS access", &body)
}

/// What the denied page shows.
pub struct DeniedView<'a> {
    pub provider_id: &'a str,
    pub provider_name: &'a str,
    pub display: &'a str,
    pub claimed_name: Option<&'a str>,
    /// The upstream issuer for humans (host + tenant/path).
    pub issuer_display: &'a str,
    /// The sealed enrolment ticket (hidden field).
    pub ticket: &'a str,
    /// `Some(label)` when THIS browser holds a claimed, live invite (decided
    /// at render time; admission itself is decided at POST time).
    pub invite: Option<&'a str>,
    /// "No invite has been opened in this browser yet." after Continue.
    pub error: Option<&'a str>,
}

/// A verified sign-in that is not on the allowed list: HTTP 403, never a
/// redirect, NEVER an automatic admission (R1). It names the account
/// (honest display + issuer incl. tenant) and carries the sealed ticket.
/// Two variants of the same page:
/// - this browser holds an invite → "Add this account and continue" (the
///   explicit admission POST) plus how to back out if it's the wrong account;
/// - it doesn't → open the invite link in this browser, then Continue.
///
/// No code field (no page in the sign-in flow asks for a code). Body marker:
/// `not on the allowed list`.
pub fn denied(v: &DeniedView) -> Response {
    let err = v
        .error
        .map(|e| format!("<p class=\"warn\">{}</p>", escape(e)))
        .unwrap_or_default();
    let who = format!(
        "<p>You signed in with {provider} as <b>{display}</b> ({issuer}){claimed}.</p>",
        provider = escape(v.provider_name),
        display = escape(v.display),
        issuer = escape(v.issuer_display),
        claimed = claimed_suffix(v.claimed_name),
    );
    let form = |button: &str| {
        format!(
            "<form method=\"post\" action=\"/oauth/{pid}/callback\"><input type=\"hidden\" name=\"ticket\" value=\"{ticket}\">\
<p><button type=\"submit\">{button}</button></p></form>",
            pid = escape(&super::percent_encode(v.provider_id)),
            ticket = escape(v.ticket),
        )
    };
    let body = match v.invite {
        Some(label) => {
            let label = if label.trim().is_empty() {
                String::new()
            } else {
                format!(": “{}”", escape(label))
            };
            format!(
                "<h1>Add this account?</h1>{who}<p>This account is not on the allowed list yet. This browser holds an invite{label}.</p>{err}\
<p><b>Add this account to the allowed list?</b></p>{form}\
<p class=\"sr\">Not the account you meant? Don't press the button: sign out at {provider}, then start again from your AI app.</p>",
                form = form("Add this account and continue"),
                provider = escape(v.provider_name),
            )
        }
        None => format!(
            "<h1>Not allowed</h1>{who}<p>This account is not on the allowed list.</p>{err}\
<p>If this is your server: open its dashboard → Access → People → Invite, open the invite link in THIS browser, then press Continue.</p>{form}",
            form = form("Continue"),
        ),
    };
    page(StatusCode::FORBIDDEN, "Not allowed", &body)
}

/// `GET /authorize?invite=CODE` for a valid, unclaimed invite (R2): changes
/// NOTHING — a link scanner that fetches the URL can't use the invite up.
/// One button POSTs the code to claim it for this browser.
pub fn invite_confirm_claim(code: &str) -> Response {
    page(
        StatusCode::OK,
        "Use this invite?",
        &format!(
            "<h1>Use this invite in this browser?</h1><p>The invite will work only in the browser you use it in. Use it in the browser you will sign in with.</p>\
<form method=\"post\" action=\"/authorize\"><input type=\"hidden\" name=\"invite\" value=\"{code}\">\
<p><button type=\"submit\">Use this invite in this browser</button></p></form>",
            code = escape(code),
        ),
    )
}

/// The invite was claimed for this browser (POST), or this browser already
/// holds it.
pub fn invite_claimed() -> Response {
    page(
        StatusCode::OK,
        "Invited",
        "<h1>This browser is invited</h1><p>Now connect from your AI app and sign in — you will be asked to confirm the account before it is added.</p><p>If a sign-in page is already open in this browser, go back to it and press Continue.</p><p class=\"sr\">The invite is valid for a few minutes and works only in this browser.</p>",
    )
}

/// `/authorize?invite=…` for an invite another browser already claimed.
pub fn invite_claimed_elsewhere() -> Response {
    page(
        StatusCode::FORBIDDEN,
        "Invite already used",
        "<h1>Invite already used</h1><p>This invite was already opened in another browser. Ask the server owner for a new one.</p>",
    )
}

/// `/authorize?invite` with no / an unknown code: the ONLY place in the
/// sign-in flow where a code can be typed (for opening an invite on a
/// different device than the dashboard). The form POSTs the claim (R2).
pub fn invite_form(status: StatusCode, error: Option<&str>) -> Response {
    let err = error
        .map(|e| format!("<p class=\"warn\">{}</p>", escape(e)))
        .unwrap_or_default();
    page(
        status,
        "Open an invite",
        &format!(
            "<h1>Open an invite</h1>{err}<p>If the owner of this server gave you an invite code for this device, type it here. Only use this page on the server's own address.</p>\
<form method=\"post\" action=\"/authorize\"><p><label>Invite code<br><input type=\"text\" name=\"invite\" autocomplete=\"off\" spellcheck=\"false\" maxlength=\"24\" required></label></p>\
<p><button type=\"submit\">Use this invite in this browser</button></p></form>"
        ),
    )
}

/// Generic error page (`message` is plain text; it is escaped here).
pub fn error(status: StatusCode, message: &str) -> Response {
    page(
        status,
        "Sign-in problem",
        &format!("<h1>Sign-in problem</h1><p>{}</p>", escape(message)),
    )
}

/// Error page with links back to the provider chooser for the same sign-in
/// (when another provider can be tried).
pub fn error_with_choices(
    status: StatusCode,
    message: &str,
    providers: &[(String, String)],
    txn: &str,
) -> Response {
    let items: String = providers
        .iter()
        .map(|(id, name)| {
            format!(
                "<li><a class=\"btn\" href=\"/authorize?txn={}&amp;provider={}\">Try {}</a></li>",
                escape(&super::percent_encode(txn)),
                escape(&super::percent_encode(id)),
                escape(name)
            )
        })
        .collect();
    page(
        status,
        "Sign-in problem",
        &format!(
            "<h1>Sign-in problem</h1><p>{}</p><ul>{items}</ul>",
            escape(message)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    async fn body(r: Response) -> (axum::http::HeaderMap, String) {
        let h = r.headers().clone();
        let b = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (h, String::from_utf8(b.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn invite_pages_are_frame_blocked_and_script_free() {
        for (r, code_input) in [
            (invite_claimed(), false),
            (invite_claimed_elsewhere(), false),
            (invite_form(StatusCode::OK, None), true),
            (invite_form(StatusCode::FORBIDDEN, Some("<b>x</b>")), true),
            (invite_confirm_claim("ABCDE-FGHJK"), false),
        ] {
            let (h, b) = body(r).await;
            assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
            assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            assert!(h.get(header::LOCATION).is_none());
            assert!(!b.contains("<script") && !b.contains("<b>x</b>"));
            assert_eq!(b.contains("type=\"text\" name=\"invite\""), code_input);
            assert!(!b.contains("method=\"get\""), "claims are POSTs");
        }
        let (_, b) = body(invite_confirm_claim("ABCDE-FGHJK")).await;
        assert!(b.contains("method=\"post\" action=\"/authorize\""));
        assert!(b.contains("type=\"hidden\" name=\"invite\" value=\"ABCDE-FGHJK\""));
        let (_, b) = body(invite_claimed()).await;
        assert!(b.contains("you will be asked to confirm the account before it is added"));
        // The denied page never asks for a code, in either variant.
        for (invite, button) in [
            (None, "Continue"),
            (Some("Kate"), "Add this account and continue"),
        ] {
            let (_, b) = body(denied(&DeniedView {
                provider_id: "a",
                provider_name: "P",
                display: "d",
                claimed_name: None,
                issuer_display: "login.example.net/tenant-1/v2.0",
                ticket: "t",
                invite,
                error: None,
            }))
            .await;
            assert!(!b.contains("name=\"invite\"") && !b.contains("type=\"text\""));
            assert!(b.contains("name=\"ticket\"") && b.contains(button), "{b}");
            assert!(
                b.contains("(login.example.net/tenant-1/v2.0)"),
                "names the issuer + tenant"
            );
            if invite.is_some() {
                assert!(b.contains("This browser holds an invite: “Kate”"));
                assert!(b.contains("Not the account you meant?"));
            }
        }
    }

    /// The App line of the consent page: "name supplied by the app" for an
    /// app that registered itself (as before, byte for byte), and, for an app
    /// the operator added in the dashboard, that it was added there.
    #[tokio::test]
    async fn consent_page_says_when_an_app_was_added_by_hand() {
        let view = |by_hand: bool| ConsentView {
            consent_id: "c1",
            provider_id: "a",
            provider_name: "P",
            display: "d",
            claimed_name: None,
            client_name: "Work assistant",
            by_hand,
            client_short: "sfsapp_abcd",
            registered: "just now",
            return_to: "service.example.com",
            server: "https://mcp.example.com",
            notice: None,
        };
        let (_, own) = body(consent(&view(false))).await;
        assert!(own.contains(
            "<dt>App</dt><dd>Work assistant <span class=\"sr\">(name supplied by the app)</span></dd>"
        ));
        assert!(!own.contains("added by the operator"));
        let (h, hand) = body(consent(&view(true))).await;
        assert!(hand.contains(
            "<dt>App</dt><dd>Work assistant <span class=\"sr\">(added by the operator in this server's dashboard)</span></dd>"
        ));
        assert!(!hand.contains("name supplied by the app"));
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        // Apart from that line the two pages are the same.
        assert_eq!(
            own.replace("name supplied by the app", "X"),
            hand.replace("added by the operator in this server's dashboard", "X")
        );
    }

    #[tokio::test]
    async fn pages_escape_and_are_frame_blocked() {
        let evil = "<script>alert(1)</script>\"'&\u{1b}\u{202E}\u{200B}";
        for r in [
            chooser(&[("a".into(), evil.into())], "t"),
            denied(&DeniedView {
                provider_id: "a",
                provider_name: evil,
                display: evil,
                claimed_name: Some(evil),
                issuer_display: evil,
                ticket: evil,
                invite: Some(evil),
                error: Some(evil),
            }),
            error(StatusCode::BAD_REQUEST, evil),
            error_with_choices(
                StatusCode::BAD_GATEWAY,
                evil,
                &[("a".into(), evil.into())],
                "t",
            ),
            consent(&ConsentView {
                consent_id: evil,
                provider_id: "a",
                provider_name: evil,
                display: evil,
                claimed_name: Some(evil),
                client_name: evil,
                by_hand: false,
                client_short: evil,
                registered: evil,
                return_to: evil,
                server: evil,
                notice: Some(evil),
            }),
        ] {
            let (h, b) = body(r).await;
            assert!(!b.contains("<script"), "{b}");
            assert!(!b.contains('\u{1b}'));
            assert!(
                !b.contains('\u{202E}') && !b.contains('\u{200B}'),
                "format chars stripped"
            );
            assert!(!b.contains("<script"), "no scripts");
            assert!(b.contains("&lt;script&gt;"));
            assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
            assert!(h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'"));
            assert_eq!(h[header::CACHE_CONTROL], "no-store");
            assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
            assert!(h.get(header::LOCATION).is_none());
        }
    }
}
