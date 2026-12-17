//! 認可エンドポイント (GET /oauth/authorize)
//!
//! コードを出すのは、ログイン済みの本人が同意画面の「承認」を押したときだけ。
//! 承認のリンクには、そのセッションとこの要求の内容に結び付けた署名付きの consent を入れる
//! (`approved=1` のような値を付けただけの URL を踏ませても、コードは出ない)。

use axum::http::header::{self, HeaderValue};
use axum::response::Response;
use serde_json::{Map, Value, json};
use url::Url;

use super::{CODE_TYPE, DEFAULT_SCOPE, client, pages};
use crate::App;
use crate::auth::session::{self, Session};
use crate::http::{self, Ctx};
use crate::jwt::{self, Kind};
use crate::util::{encode_uri_component, random_hex, sha256_base64url};

const CSP_WITH_APPROVE: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: https://map.torosaba.net https://cdn.discordapp.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const CONSENT_TYPE: &str = "oauth_consent";
const CONSENT_LIFETIME: i64 = 600;
const CODE_LIFETIME: i64 = 300;
/// 同意の流れの中で付ける値。ログイン後に戻る URL などからは取り除く
const FLOW_PARAMS: [&str; 5] = ["consent", "approved", "auto", "denied", "deny"];
/// 署名して返す値の長さの上限。認可コードとトークンが大きくなりすぎないように
const MAX_CLIENT_ID_BYTES: usize = 256;
const MAX_REDIRECT_URI_BYTES: usize = 2048;
const MAX_SCOPE_BYTES: usize = 256;
const MAX_CODE_CHALLENGE_BYTES: usize = 128;

/// scope は RFC 6749 の文字だけ (空白区切りの ASCII)
fn is_valid_scope(scope: &str) -> bool {
    scope.len() <= MAX_SCOPE_BYTES
        && scope
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && b != b'"' && b != b'\\'))
}

/// PKCE の要求が受け付けられるなら None、断るなら理由
fn pkce_problem(ctx: &Ctx, redirect_uri: &str) -> Option<&'static str> {
    let challenge = ctx.q("code_challenge").filter(|c| !c.is_empty());
    if challenge.is_some_and(|c| c.len() > MAX_CODE_CHALLENGE_BYTES) {
        return Some("Query parameter \"code_challenge\" is too long");
    }
    match (challenge, ctx.q("code_challenge_method")) {
        (Some(_), Some("S256")) => None,
        (Some(_), _) => Some("Query parameter \"code_challenge_method\" must be S256"),
        (None, _) if client::may_omit_pkce(redirect_uri) => None,
        (None, _) => Some("PKCE is required: send \"code_challenge\" with method S256"),
    }
}

/// クエリの同じ名前の値を置き換える
fn set_param(url: &mut Url, name: &str, value: &str) {
    let rest: Vec<(String, String)> = url
        .query_pairs()
        .into_owned()
        .filter(|(k, _)| k != name)
        .collect();
    let mut pairs = url.query_pairs_mut();
    pairs.clear();
    for (k, v) in &rest {
        pairs.append_pair(k, v);
    }
    pairs.append_pair(name, value);
}

/// 同意した内容の指紋。承認のリンクと実際の要求が同じかを比べる
fn request_fingerprint(ctx: &Ctx) -> String {
    let fields = [
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
    ];
    let joined = fields.map(|name| ctx.q(name).unwrap_or("")).join("\0");
    sha256_base64url(joined.as_bytes())
}

/// ブラウザの先読みか。承認のリンクは GET なので、本人が押していないのに届くことがある
fn is_prefetch(ctx: &Ctx) -> bool {
    ["sec-purpose", "purpose"].iter().any(|name| {
        ctx.headers
            .get(*name)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("prefetch") || value.contains("prerender"))
    })
}

fn consent_is_valid(app: &App, ctx: &Ctx, session: &Session) -> bool {
    if is_prefetch(ctx) {
        return false;
    }
    let Some(claims) = ctx
        .q("consent")
        .and_then(|token| jwt::verify(token, app.cfg.jwt_keys.get(Kind::Consent)))
    else {
        return false;
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("type") != Some(CONSENT_TYPE)
        || text("sub") != Some(session.id())
        || text("request") != Some(request_fingerprint(ctx).as_str())
    {
        return false;
    }
    let (Some(jti), Some(exp)) = (
        claims.get("jti").and_then(Value::as_str),
        claims.get("exp").and_then(Value::as_i64),
    ) else {
        return false;
    };
    app.consume_jti(jti, exp)
}

fn issue_code(
    app: &App,
    ctx: &Ctx,
    session: &Session,
    client_id: &str,
    redirect_uri: &str,
) -> Response {
    let mut claims = Map::new();
    claims.insert("sub".into(), json!(session.id()));
    claims.insert("username".into(), json!(session.username()));
    claims.insert("avatar".into(), json!(session.avatar()));
    claims.insert("can_edit".into(), json!(session.can_edit()));
    claims.insert("client_id".into(), json!(client_id));
    claims.insert("redirect_uri".into(), json!(redirect_uri));
    for name in ["code_challenge", "code_challenge_method"] {
        if let Some(value) = ctx.q(name) {
            claims.insert(name.into(), json!(value));
        }
    }
    claims.insert(
        "scope".into(),
        json!(ctx.q("scope").unwrap_or(DEFAULT_SCOPE)),
    );
    claims.insert("type".into(), json!(CODE_TYPE));
    claims.insert("jti".into(), json!(random_hex(16)));
    claims.insert("exp".into(), json!(jwt::now() + CODE_LIFETIME));

    let code = jwt::sign(&Value::Object(claims), app.cfg.jwt_keys.get(Kind::Code));
    let Ok(mut target) = Url::parse(redirect_uri) else {
        return http::html(
            pages::invalid_request(&app.cfg, "Invalid redirect_uri"),
            400,
        );
    };
    set_param(&mut target, "code", &code);
    if let Some(state) = ctx.q("state").filter(|s| !s.is_empty()) {
        set_param(&mut target, "state", state);
    }
    // RFC 9207: どの認可サーバーからの応答かを示す (mix-up 対策)
    set_param(&mut target, "iss", &app.cfg.issuer);
    http::redirect(target.as_str())
}

fn denied_page(app: &App, ctx: &Ctx, client_name: &str, redirect_uri: &str) -> Response {
    let client_return = Url::parse(redirect_uri).ok().map(|mut url| {
        set_param(&mut url, "error", "access_denied");
        set_param(
            &mut url,
            "error_description",
            "User denied the authorization request",
        );
        if let Some(state) = ctx.q("state").filter(|s| !s.is_empty()) {
            set_param(&mut url, "state", state);
        }
        set_param(&mut url, "iss", &app.cfg.issuer);
        url.to_string()
    });
    let retry_url = format!("/oauth/authorize?{}", ctx.query_without(&FLOW_PARAMS));
    http::html(
        pages::denied(&app.cfg, client_name, client_return.as_deref(), &retry_url),
        403,
    )
}

pub fn handle(app: &App, ctx: &Ctx) -> Response {
    let client_id = ctx.q("client_id").unwrap_or("AI Client");
    let Some(redirect_uri) = ctx.q("redirect_uri") else {
        return http::html(
            pages::invalid_request(
                &app.cfg,
                "Missing required query parameter: \"redirect_uri\"",
            ),
            400,
        );
    };
    if redirect_uri.len() > MAX_REDIRECT_URI_BYTES || !client::is_valid_redirect_uri(redirect_uri) {
        return http::html(
            pages::invalid_request(&app.cfg, "Query parameter \"redirect_uri\" is not allowed"),
            400,
        );
    }
    if client_id.len() > MAX_CLIENT_ID_BYTES {
        return http::html(
            pages::invalid_request(&app.cfg, "Query parameter \"client_id\" is too long"),
            400,
        );
    }
    if !ctx.q("scope").is_none_or(is_valid_scope) {
        return http::html(
            pages::invalid_request(&app.cfg, "Query parameter \"scope\" is not allowed"),
            400,
        );
    }
    if ctx
        .q("scope")
        .is_some_and(session::scope_allows_admin_tools)
        && !client::may_receive_admin_tools(redirect_uri)
    {
        return http::html(
            pages::invalid_request(
                &app.cfg,
                "Scope \"mcp\" is only available to known clients and local apps",
            ),
            400,
        );
    }
    if let Some(problem) = pkce_problem(ctx, redirect_uri) {
        return http::html(pages::invalid_request(&app.cfg, problem), 400);
    }
    let client_name = client::display_name(client_id, redirect_uri);

    if ctx.q("denied") == Some("1") || ctx.q("deny") == Some("1") {
        return denied_page(app, ctx, &client_name, redirect_uri);
    }

    // 本人がブラウザで操作しているときだけ。Bearer のトークンでは新しいコードを出さない
    let session = session::from_cookie(app, ctx);
    if let Some(session) = &session
        && consent_is_valid(app, ctx, session)
    {
        return issue_code(app, ctx, session, client_id, redirect_uri);
    }

    // 同意画面。ログインしていなければ Discord へ行き、この画面に戻ってから承認してもらう
    let base = ctx.query_without(&FLOW_PARAMS);
    let issuer = &app.cfg.issuer;
    let authorize_url = format!("{issuer}/oauth/authorize?{base}");
    let login_url = format!(
        "{issuer}/login?redirect={}",
        encode_uri_component(&authorize_url)
    );
    let deny_url = format!("/oauth/authorize?{base}&denied=1");
    let approve_url = session.as_ref().map(|session| {
        let consent = jwt::sign(
            &json!({
                "type": CONSENT_TYPE,
                "sub": session.id(),
                "request": request_fingerprint(ctx),
                "jti": random_hex(16),
                "exp": jwt::now() + CONSENT_LIFETIME,
            }),
            app.cfg.jwt_keys.get(Kind::Consent),
        );
        format!(
            "/oauth/authorize?{base}&consent={}",
            encode_uri_component(&consent)
        )
    });

    let page = pages::consent(
        &app.cfg,
        &pages::Consent {
            client_name: &client_name,
            redirect_target: &client::redirect_target_label(redirect_uri),
            scope: ctx.q("scope").unwrap_or(DEFAULT_SCOPE),
            session: session.as_ref(),
            login_url: &login_url,
            approve_url: approve_url.as_deref(),
            deny_url: &deny_url,
        },
    );
    let mut res = http::html(page, 200);
    res.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    // 承認のボタンが出るときは枠に入れさせない (クリックジャッキング対策)。
    // 他のサイトの枠の中には Cookie が届かずログインの案内だけが出るので、そこは今までどおり (http::html の既定)
    if session.is_some() {
        res.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP_WITH_APPROVE),
        );
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_param_replaces_existing_value() {
        let mut url = Url::parse("https://a.example/cb?code=old&x=1").unwrap();
        set_param(&mut url, "code", "new");
        assert_eq!(url.as_str(), "https://a.example/cb?x=1&code=new");
    }

    #[test]
    fn scopes_are_printable_ascii_words() {
        for good in ["", "mcp", "read write mcp", "openid profile offline_access"] {
            assert!(is_valid_scope(good), "{good:?}");
        }
        for bad in ["読む", "read\tmcp", "a\"b", "a\\b", "mcp\u{202E}"] {
            assert!(!is_valid_scope(bad), "{bad:?}");
        }
        assert!(!is_valid_scope(&"x".repeat(MAX_SCOPE_BYTES + 1)));
    }
}
