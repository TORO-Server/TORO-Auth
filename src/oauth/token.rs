//! トークンエンドポイント (POST /oauth/token)

use axum::http::header::{self, HeaderValue};
use axum::response::Response;
use serde_json::{Value, json};
use url::form_urlencoded;

use super::grants::RefreshRotation;
use super::{CODE_TYPE, DEFAULT_SCOPE, REFRESH_TOKEN_TYPE};
use crate::App;
use crate::auth::session::ACCESS_TOKEN_TYPE;
use crate::http::{self, Ctx};
use crate::jwt::{self, Claims, Kind};
use crate::reject_log::{self, Reason};
use crate::util::{random_hex, sha256_base64url};

const ACCESS_TOKEN_LIFETIME: i64 = 30 * 86400;
const REFRESH_TOKEN_LIFETIME: i64 = 180 * 86400;

pub(super) fn respond(ctx: &Ctx, data: &Value, status: u16) -> Response {
    let mut res = http::json(ctx, data, status);
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub(super) fn oauth_error(ctx: &Ctx, error: &str, description: &str) -> Response {
    respond(
        ctx,
        &json!({ "error": error, "error_description": description }),
        400,
    )
}

/// フォームと JSON のどちらのボディも受け付ける
fn parse_params(ctx: &Ctx) -> Result<Vec<(String, String)>, ()> {
    if ctx
        .header(header::CONTENT_TYPE)
        .contains("application/json")
    {
        let body: Value = serde_json::from_slice(&ctx.body).map_err(|_| ())?;
        let object = body.as_object().ok_or(())?;
        return Ok(object
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str().map_or_else(|| v.to_string(), str::to_string),
                )
            })
            .collect());
    }
    Ok(form_urlencoded::parse(&ctx.body).into_owned().collect())
}

pub(super) fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn claim<'a>(claims: &'a Claims, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

pub fn handle(app: &App, ctx: &Ctx) -> Response {
    let Ok(params) = parse_params(ctx) else {
        return oauth_error(ctx, "invalid_request", "Invalid JSON body");
    };
    match param(&params, "grant_type") {
        Some("refresh_token") => refresh(app, ctx, &params),
        Some("authorization_code") => exchange_code(app, ctx, &params),
        Some("client_credentials") => super::service_client::handle(app, ctx, &params),
        _ => oauth_error(
            ctx,
            "unsupported_grant_type",
            "Only authorization_code, refresh_token and client_credentials are supported",
        ),
    }
}

fn server_error(ctx: &Ctx) -> Response {
    respond(
        ctx,
        &json!({ "error": "server_error", "error_description": "Could not save the authorization record" }),
        500,
    )
}

/// リフレッシュトークン (連携を続けるための) を、新しく署名して返す
fn sign_refresh(app: &App, refresh: &Claims, gid: &str, jti: &str, now: i64) -> String {
    let mut claims = refresh.clone();
    claims.insert("gid".into(), json!(gid));
    claims.insert("jti".into(), json!(jti));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + REFRESH_TOKEN_LIFETIME));
    jwt::sign(&Value::Object(claims), app.cfg.jwt_keys.get(Kind::Refresh))
}

/// リフレッシュトークンの署名・期限・種類の確認。通らなければ (理由の区分, 読めた期限)。
/// 鍵の移行期間の間だけ、旧鍵でも確かめる (戻り値の bool が true のとき)。発行は、どちらでも新鍵
fn verify_refresh(app: &App, token: &str) -> Result<(Claims, bool), (Reason, Option<i64>)> {
    let current = jwt::check(token, app.cfg.jwt_keys.get(Kind::Refresh));
    let (checked, legacy) = match (current, app.cfg.legacy_key()) {
        (Ok(claims), _) => (Ok(claims), false),
        (Err(first), Some(legacy_key)) => match jwt::check(token, legacy_key) {
            Ok(claims) => (Ok(claims), true),
            // 旧鍵では署名が合った (期限切れ・種類違い) なら、そちらが本当の理由
            Err(second) if second != jwt::Reject::BadSignature => (Err(second), true),
            Err(_) => (Err(first), false),
        },
        (Err(first), None) => (Err(first), false),
    };
    match checked {
        Ok(claims) if claim(&claims, "type") == Some(REFRESH_TOKEN_TYPE) => Ok((claims, legacy)),
        Ok(claims) => Err((Reason::Other, claims.get("exp").and_then(Value::as_i64))),
        Err(jwt::Reject::Expired(exp)) => Err((Reason::Expired, Some(exp))),
        Err(jwt::Reject::BadSignature) => Err((Reason::SignatureMismatch, jwt::peek(token).1)),
        Err(_) => Err((Reason::Other, None)),
    }
}

fn refresh(app: &App, ctx: &Ctx, params: &[(String, String)]) -> Response {
    let Some(refresh_token) = param(params, "refresh_token") else {
        return oauth_error(ctx, "invalid_request", "Missing refresh_token");
    };
    let (mut claims, via_legacy_key) = match verify_refresh(app, refresh_token) {
        Ok(verified) => verified,
        Err((reason, exp)) => {
            reject_log::emit("oauth_token", reason, Some("refresh"), exp);
            return oauth_error(ctx, "invalid_grant", "Invalid refresh_token");
        }
    };
    let log_revoked = |claims: &Claims| {
        reject_log::emit(
            "oauth_token",
            Reason::Revoked,
            Some("refresh"),
            claims.get("exp").and_then(Value::as_i64),
        );
    };

    // scope の無いトークンは、本人が発行したトークンの扱いになる。OAuth のトークンには必ず入れる (無ければ読むだけ)
    let scope = claim(&claims, "scope").unwrap_or("read").to_string();
    if let Some(expected_client_id) = claim(&claims, "client_id")
        && param(params, "client_id") != Some(expected_client_id)
    {
        return oauth_error(ctx, "invalid_grant", "client_id mismatch");
    }
    let now = jwt::now();
    let idle = app.cfg.oauth_idle_seconds;
    let user = claim(&claims, "id").unwrap_or("").to_string();
    // 使っている間は続き、使わないまま期間を過ぎた連携は、ここで終わる (もう一度ログインして連携する)
    let Some(gid) = claim(&claims, "gid").map(str::to_string) else {
        log_revoked(&claims);
        return oauth_error(
            ctx,
            "invalid_grant",
            "The authorization expired because it was not used for a while",
        );
    };
    // 世代が合わないリフレッシュトークンは再利用とみなし、連携ごと無効にする
    let next_jti = match app
        .grants
        .rotate_refresh(&gid, &user, claim(&claims, "jti"), idle, now)
    {
        RefreshRotation::Advanced(next) => next,
        RefreshRotation::ReuseDetected => {
            log_revoked(&claims);
            return oauth_error(ctx, "invalid_grant", "Invalid refresh_token");
        }
        RefreshRotation::SaveFailed => return server_error(ctx),
        RefreshRotation::Invalid => {
            log_revoked(&claims);
            return oauth_error(
                ctx,
                "invalid_grant",
                "The authorization expired because it was not used for a while",
            );
        }
    };
    if via_legacy_key {
        reject_log::emit(
            "oauth_token",
            Reason::LegacyKeyAccepted,
            Some("refresh"),
            claims.get("exp").and_then(Value::as_i64),
        );
    }
    // 使っている間は続くよう、リフレッシュトークンも新しくして、署名の期限を延ばす (発行は新鍵だけ)
    let new_refresh = sign_refresh(app, &claims, &gid, &next_jti, now);
    if let Some(client_id) = claim(&claims, "client_id").map(str::to_string) {
        claims.insert("aud".into(), json!(client_id));
    }
    claims.insert("scope".into(), json!(scope));
    claims.insert("gid".into(), json!(gid));
    claims.insert("iss".into(), json!(app.cfg.issuer));
    claims.insert("type".into(), json!(ACCESS_TOKEN_TYPE));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + ACCESS_TOKEN_LIFETIME));
    let access_token = jwt::sign(&Value::Object(claims), app.cfg.jwt_keys.get(Kind::Access));

    respond(
        ctx,
        &json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_LIFETIME,
            "refresh_token": new_refresh,
            "scope": scope,
        }),
        200,
    )
}

/// PKCE。S256 だけ。challenge と verifier は、そろっているか、どちらも無いか (省略は認可の段階で限ってある)
fn pkce_ok(code: &Claims, verifier: Option<&str>) -> bool {
    match (claim(code, "code_challenge"), verifier) {
        (Some(challenge), Some(verifier)) => {
            claim(code, "code_challenge_method") == Some("S256")
                && sha256_base64url(verifier.as_bytes()) == challenge
        }
        (None, None) => true,
        _ => false,
    }
}

/// 認可コードは一度だけ。初めてなら true
fn consume_code(app: &App, jti: &str, exp: i64) -> bool {
    app.consume_jti(jti, exp)
}

fn exchange_code(app: &App, ctx: &Ctx, params: &[(String, String)]) -> Response {
    let Some(code) = param(params, "code") else {
        return oauth_error(ctx, "invalid_request", "Missing code");
    };
    let invalid_code = || oauth_error(ctx, "invalid_grant", "Code is invalid or expired");
    let Some(payload) = jwt::verify(code, app.cfg.jwt_keys.get(Kind::Code))
        .filter(|c| claim(c, "type") == Some(CODE_TYPE))
    else {
        return invalid_code();
    };
    let (Some(jti), Some(exp)) = (
        claim(&payload, "jti"),
        payload.get("exp").and_then(Value::as_i64),
    ) else {
        return invalid_code();
    };

    let payload_redirect_uri = claim(&payload, "redirect_uri");
    if payload_redirect_uri.is_some() && param(params, "redirect_uri") != payload_redirect_uri {
        return oauth_error(ctx, "invalid_grant", "redirect_uri mismatch");
    }
    let payload_client_id = claim(&payload, "client_id");
    if payload_client_id.is_some() && param(params, "client_id") != payload_client_id {
        return oauth_error(ctx, "invalid_grant", "client_id mismatch");
    }
    if !pkce_ok(&payload, param(params, "code_verifier")) {
        return oauth_error(ctx, "invalid_grant", "PKCE verification failed");
    }
    if !consume_code(app, jti, exp) {
        return invalid_code();
    }

    let sub = claim(&payload, "sub").unwrap_or("");
    let username = claim(&payload, "username").unwrap_or("");
    let avatar = claim(&payload, "avatar");
    let avatar_url = match avatar {
        Some(avatar) => format!("https://cdn.discordapp.com/avatars/{sub}/{avatar}.png"),
        None => "https://cdn.discordapp.com/embed/avatars/0.png".to_string(),
    };
    let can_edit = payload
        .get("can_edit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let scope = claim(&payload, "scope").unwrap_or(DEFAULT_SCOPE);
    let now = jwt::now();
    let refresh_jti = random_hex(16);
    let gid =
        match app
            .grants
            .create_with_refresh_jti(sub, app.cfg.oauth_idle_seconds, now, &refresh_jti)
        {
            Ok(gid) => gid,
            Err(e) => {
                eprintln!("grants: {e}");
                return server_error(ctx);
            }
        };

    let access_token = jwt::sign(
        &json!({
            "sub": sub,
            "id": sub,
            "username": username,
            "name": username,
            "global_name": username,
            "avatar": avatar,
            "avatar_url": avatar_url,
            "can_edit": can_edit,
            "roles": [],
            "scope": scope,
            "gid": gid,
            "type": ACCESS_TOKEN_TYPE,
            "iss": app.cfg.issuer,
            "aud": claim(&payload, "client_id"),
            "iat": now,
            "exp": now + ACCESS_TOKEN_LIFETIME,
        }),
        app.cfg.jwt_keys.get(Kind::Access),
    );
    // Google Account Linking の必須要件なので、refresh_token を必ず返す
    let refresh_token = jwt::sign(
        &json!({
            "sub": sub,
            "id": sub,
            "username": username,
            "can_edit": can_edit,
            "scope": scope,
            "gid": gid,
            "jti": refresh_jti,
            "client_id": claim(&payload, "client_id"),
            "type": REFRESH_TOKEN_TYPE,
            "iat": now,
            "exp": now + REFRESH_TOKEN_LIFETIME,
        }),
        app.cfg.jwt_keys.get(Kind::Refresh),
    );

    respond(
        ctx,
        &json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_LIFETIME,
            "refresh_token": refresh_token,
            "scope": scope,
        }),
        200,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(value: Value) -> Claims {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn pkce_rules() {
        // RFC 7636 付録 B の例
        let s256 = claims(json!({
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
        }));
        assert!(pkce_ok(
            &s256,
            Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        ));
        assert!(!pkce_ok(&s256, Some("wrong")));
        assert!(!pkce_ok(&s256, None));

        // plain は受け付けない
        let plain = claims(json!({ "code_challenge": "abc", "code_challenge_method": "plain" }));
        assert!(!pkce_ok(&plain, Some("abc")));

        // challenge の無いコードに verifier を送ってきたら、すり替えの疑い
        assert!(!pkce_ok(&claims(json!({})), Some("x")));
        assert!(pkce_ok(&claims(json!({})), None));
    }
}
