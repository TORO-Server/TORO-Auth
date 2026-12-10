//! client_credentials グラント (RFC 6749 §4.4): 利用者を介さず、クライアント自身の権限で呼ぶ機密クライアント向け
//!
//! - 対象は、ホスト側の設定 (`OAUTH_SERVICE_CLIENTS`) に載せたクライアントだけ。動的登録のクライアントは載らない (保存しないため)。
//! - 秘密は SHA-256 のハッシュだけを設定へ置く。設定にも、ログにも、秘密の値は出ない。
//! - 発行するトークンは読み取り専用 (`SERVICE_SCOPE_CEILING`)。主体 (`sub` / `id`) はクライアント自身で、利用者ではない。
//! - リフレッシュトークンは発行しない (RFC 6749 §4.4.3)。失効は、設定からクライアントを外す (`session::judge` が毎回確かめる)。

use axum::http::header::{self, HeaderValue};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::form_urlencoded;

use super::token::{self, param};
use crate::App;
use crate::auth::session::ACCESS_TOKEN_TYPE;
use crate::http::Ctx;
use crate::jwt::{self, Kind};
use crate::util::constant_time_eq;

/// アクセストークンの `grant_type` クレーム (client_credentials で発行したことの印)
pub const CLIENT_CREDENTIALS: &str = "client_credentials";
/// このグラントで許す scope の上限。write と mcp (書き込み・管理用ツール) は、設定でも要求でも通さない
pub const SERVICE_SCOPE_CEILING: &str = "read";
/// 利用者を介さないトークンなので、短くして、失効を早く効かせる
const SERVICE_TOKEN_LIFETIME: i64 = 3600;

#[derive(Clone)]
pub struct ServiceClient {
    pub client_id: String,
    /// クライアントの秘密の SHA-256
    secret_hash: [u8; 32],
}

impl std::fmt::Debug for ServiceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceClient")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn valid_client_id(id: &str) -> bool {
    (3..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        // 利用者の ID (Discord のスノーフレーク = 数字だけ) と取り違えない
        && !id.bytes().all(|b| b.is_ascii_digit())
}

fn parse_hash(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// `client_id=<sha256 の 16 進>` をカンマで並べた設定を読む。形が違えば、値を出さずにエラーにする
pub fn parse_clients(spec: &str) -> Result<Vec<ServiceClient>, String> {
    let mut clients: Vec<ServiceClient> = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let invalid = || {
            "OAUTH_SERVICE_CLIENTS entries must be <client_id>=<sha256 hex of the secret>, with client_id of 3-64 letters, digits, '-', '_' or '.' that is not all digits".to_string()
        };
        let (id, hash) = entry.split_once('=').ok_or_else(invalid)?;
        if !valid_client_id(id) {
            return Err(invalid());
        }
        let secret_hash = parse_hash(hash).ok_or_else(invalid)?;
        if clients.iter().any(|c| c.client_id == id) {
            return Err("OAUTH_SERVICE_CLIENTS has a duplicated client_id".to_string());
        }
        clients.push(ServiceClient {
            client_id: id.to_string(),
            secret_hash,
        });
    }
    Ok(clients)
}

impl ServiceClient {
    /// 秘密の確認。時間の差から中身が分からないよう、ハッシュどうしを一定時間で比べる
    fn secret_matches(&self, secret: &str) -> bool {
        let given: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        constant_time_eq(&given, &self.secret_hash)
    }
}

/// 設定に載っているクライアントか (トークンの確認のたびに使う。外せば、発行済みのトークンも通らなくなる)
pub fn is_registered(app: &App, client_id: &str) -> bool {
    app.cfg
        .service_clients
        .iter()
        .any(|c| c.client_id == client_id)
}

/// 試験とログのための、秘密の SHA-256 (16 進)
pub fn hash_secret(secret: &str) -> String {
    Sha256::digest(secret.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn invalid_client(ctx: &Ctx, basic: bool) -> Response {
    let mut res = token::respond(
        ctx,
        &json!({ "error": "invalid_client", "error_description": "Client authentication failed" }),
        401,
    );
    if basic {
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"oauth\""),
        );
    }
    res
}

/// `Authorization: Basic` の (client_id, secret)。両方とも application/x-www-form-urlencoded で符号化されている (RFC 6749 §2.3.1)
fn basic_credentials(ctx: &Ctx) -> Option<Result<(String, String), ()>> {
    let value = ctx.header(header::AUTHORIZATION);
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let Some(decoded) = decoded else {
        return Some(Err(()));
    };
    let Some((id, secret)) = decoded.split_once(':') else {
        return Some(Err(()));
    };
    // `+` や `%XX` を元に戻す (`x=` を前に付けて、フォームの値として読む)
    let decode = |s: &str| {
        form_urlencoded::parse(format!("x={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    Some(Ok((decode(id), decode(secret))))
}

pub fn handle(app: &App, ctx: &Ctx, params: &[(String, String)]) -> Response {
    // クライアント認証は、client_secret_basic か client_secret_post のどちらか 1 つ (RFC 6749 §2.3: 複数は不可)
    let basic = basic_credentials(ctx);
    let post_secret = param(params, "client_secret");
    let (client_id, secret, via_basic) = match (basic, post_secret) {
        (Some(_), Some(_)) => {
            return token::oauth_error(
                ctx,
                "invalid_request",
                "Use only one client authentication method",
            );
        }
        (Some(Err(())), None) => return invalid_client(ctx, true),
        (Some(Ok((id, secret))), None) => {
            // body に client_id もあるときは、Basic のものと一致すること
            if param(params, "client_id").is_some_and(|body_id| body_id != id) {
                return invalid_client(ctx, true);
            }
            (id, secret, true)
        }
        (None, Some(secret)) => match param(params, "client_id") {
            Some(id) => (id.to_string(), secret.to_string(), false),
            None => return invalid_client(ctx, false),
        },
        // クライアント認証なし (公開クライアント) は、このグラントを使えない
        (None, None) => return invalid_client(ctx, false),
    };

    // 載っていないクライアントでも、秘密の比較と同じだけの作業をして、存在の有無を時間に出さない
    let found = app
        .cfg
        .service_clients
        .iter()
        .find(|c| c.client_id == client_id);
    let authenticated = match found {
        Some(client) => client.secret_matches(&secret),
        None => {
            let _ = Sha256::digest(secret.as_bytes());
            false
        }
    };
    if !authenticated {
        crate::reject_log::emit(
            "oauth_token",
            crate::reject_log::Reason::Other,
            Some(CLIENT_CREDENTIALS),
            None,
        );
        return invalid_client(ctx, via_basic);
    }

    // scope は、読み取りだけ。省略すれば読み取り。それ以外を 1 つでも含む要求は断る (広げられない)
    let scope = match param(params, "scope") {
        None => SERVICE_SCOPE_CEILING.to_string(),
        Some(requested) => {
            let mut scopes: Vec<&str> = requested.split_whitespace().collect();
            scopes.dedup();
            if scopes.is_empty() || scopes.iter().any(|s| *s != SERVICE_SCOPE_CEILING) {
                return token::oauth_error(
                    ctx,
                    "invalid_scope",
                    "Only the read scope is available to this client",
                );
            }
            SERVICE_SCOPE_CEILING.to_string()
        }
    };

    let now = jwt::now();
    let access_token = jwt::sign(
        &json!({
            "sub": client_id,
            "id": client_id,
            "username": client_id,
            "name": client_id,
            "can_edit": false,
            "roles": [],
            "scope": scope,
            "grant_type": CLIENT_CREDENTIALS,
            "type": ACCESS_TOKEN_TYPE,
            "iss": app.cfg.issuer,
            "aud": client_id,
            "iat": now,
            "exp": now + SERVICE_TOKEN_LIFETIME,
        }),
        app.cfg.jwt_keys.get(Kind::Access),
    );
    token::respond(
        ctx,
        &json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": SERVICE_TOKEN_LIFETIME,
            "scope": scope,
        }),
        200,
    )
}

/// クレームが client_credentials で発行したものか
pub fn is_service_token(claims: &serde_json::Map<String, Value>) -> bool {
    claims.get("grant_type").and_then(Value::as_str) == Some(CLIENT_CREDENTIALS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";

    #[test]
    fn hashes_match_sha256() {
        assert_eq!(hash_secret("foo"), HASH);
    }

    #[test]
    fn parses_clients_and_checks_secrets() {
        let clients = parse_clients(&format!("gw-01={HASH}, other.client={HASH}")).unwrap();
        assert_eq!(clients.len(), 2);
        assert!(clients[0].secret_matches("foo"));
        assert!(!clients[0].secret_matches("fo"));
        assert!(parse_clients("").unwrap().is_empty());
    }

    #[test]
    fn rejects_malformed_settings_without_echoing_values() {
        for bad in [
            "gw-01",
            "gw-01=abc",
            &format!("gw={HASH}"),
            &format!("123456={HASH}"),
            &format!("bad id={HASH}"),
            &format!("gw-01={HASH},gw-01={HASH}"),
            &format!("gw-01={}", "z".repeat(64)),
        ] {
            let err = parse_clients(bad).unwrap_err();
            assert!(!err.contains(HASH), "{err}");
        }
    }
}
