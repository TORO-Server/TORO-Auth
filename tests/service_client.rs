//! client_credentials グラント: 設定に載せた機密クライアントだけが、読み取り専用のトークンを得られる

mod common;

use axum::http::header;
use common::{TestServer, start, start_with};
use serde_json::Value;
use toro_auth::oauth::service_client::{hash_secret, parse_clients};

const CLIENT_ID: &str = "svc-gateway";
// 試験用の値 (本番の秘密ではない)
const SECRET: &str = "test-service-secret-0123456789abcdef";

async fn server() -> TestServer {
    start_with(|cfg| {
        cfg.service_clients =
            parse_clients(&format!("{CLIENT_ID}={}", hash_secret(SECRET))).unwrap();
    })
    .await
}

async fn post(
    server: &TestServer,
    basic: Option<(&str, &str)>,
    params: &[(&str, &str)],
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    let mut request = server
        .client
        .post(server.url("/oauth/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    request.send().await.unwrap()
}

async fn error_of(res: reqwest::Response, status: u16) -> String {
    assert_eq!(res.status(), status);
    let body: Value = res.json().await.unwrap();
    body["error"].as_str().unwrap().to_string()
}

async fn issue(server: &TestServer) -> String {
    let res = post(
        server,
        Some((CLIENT_ID, SECRET)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = res.json().await.unwrap();
    body["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn discovery_lists_client_credentials() {
    let server = start().await;
    let meta: Value = server
        .get("/.well-known/oauth-authorization-server")
        .await
        .json()
        .await
        .unwrap();
    let grants: Vec<&str> = meta["grant_types_supported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    assert_eq!(
        grants,
        ["authorization_code", "refresh_token", "client_credentials"]
    );
}

#[tokio::test]
async fn issues_a_read_only_token_to_the_client_itself() {
    let server = server().await;
    let res = post(
        &server,
        Some((CLIENT_ID, SECRET)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "read");
    assert!(body.get("refresh_token").is_none());
    assert!(body["expires_in"].as_i64().unwrap() <= 3600);

    let claims = server
        .introspect(body["access_token"].as_str().unwrap())
        .await
        .expect("token is active");
    assert_eq!(claims["sub"], CLIENT_ID);
    assert_eq!(claims["id"], CLIENT_ID);
    assert_eq!(claims["scope"], "read");
    assert_eq!(claims["can_edit"], false);
    assert_eq!(claims["roles"], serde_json::json!([]));
    assert_eq!(claims["roles_source"], "client");
}

#[tokio::test]
async fn client_secret_post_works_and_an_explicit_read_scope_is_fine() {
    let server = server().await;
    let res = post(
        &server,
        None,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", CLIENT_ID),
            ("client_secret", SECRET),
            ("scope", "read"),
        ],
    )
    .await;
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn basic_credentials_are_form_decoded() {
    // `+` と `%XX` は、フォームの符号化として戻す (RFC 6749 §2.3.1)
    let server = start_with(|cfg| {
        cfg.service_clients = parse_clients(&format!("svc-enc={}", hash_secret("a b&c"))).unwrap();
    })
    .await;
    let res = post(
        &server,
        Some(("svc-enc", "a+b%26c")),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn unauthenticated_wrong_and_unlisted_clients_are_refused() {
    let server = server().await;
    let grant = ("grant_type", "client_credentials");

    // クライアント認証なし (公開クライアントの形も同じ)
    assert_eq!(
        error_of(post(&server, None, &[grant]).await, 401).await,
        "invalid_client"
    );
    assert_eq!(
        error_of(
            post(&server, None, &[grant, ("client_id", CLIENT_ID)]).await,
            401
        )
        .await,
        "invalid_client"
    );
    // 誤った秘密 (Basic / post)
    let res = post(&server, Some((CLIENT_ID, "wrong")), &[grant]).await;
    assert!(res.headers().contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(error_of(res, 401).await, "invalid_client");
    assert_eq!(
        error_of(
            post(
                &server,
                None,
                &[grant, ("client_id", CLIENT_ID), ("client_secret", "wrong")]
            )
            .await,
            401
        )
        .await,
        "invalid_client"
    );
    // 載っていないクライアント (正しい秘密を知っていても通らない)
    assert_eq!(
        error_of(
            post(&server, Some(("svc-other", SECRET)), &[grant]).await,
            401
        )
        .await,
        "invalid_client"
    );
    // Basic と body の client_id が食い違う
    assert_eq!(
        error_of(
            post(
                &server,
                Some((CLIENT_ID, SECRET)),
                &[grant, ("client_id", "svc-other")]
            )
            .await,
            401
        )
        .await,
        "invalid_client"
    );
    // 認証方法の併用は不可
    assert_eq!(
        error_of(
            post(
                &server,
                Some((CLIENT_ID, SECRET)),
                &[grant, ("client_secret", SECRET)]
            )
            .await,
            400
        )
        .await,
        "invalid_request"
    );
}

#[tokio::test]
async fn dynamically_registered_clients_cannot_use_the_grant() {
    let server = server().await;
    let registered: Value = server
        .client
        .post(server.url("/oauth/register"))
        .json(&serde_json::json!({ "client_name": "x", "redirect_uris": ["https://claude.ai/cb"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    assert!(
        !registered["grant_types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "client_credentials")
    );
    let res = post(
        &server,
        None,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", registered["client_id"].as_str().unwrap()),
            (
                "client_secret",
                registered["client_secret"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(error_of(res, 401).await, "invalid_client");
}

#[tokio::test]
async fn nothing_is_issued_when_no_client_is_configured() {
    let server = start().await;
    let res = post(
        &server,
        Some((CLIENT_ID, SECRET)),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(error_of(res, 401).await, "invalid_client");
}

#[tokio::test]
async fn the_scope_cannot_be_widened() {
    let server = server().await;
    for scope in [
        "write",
        "mcp",
        "read write",
        "read mcp",
        "read write mcp",
        "",
        "admin",
    ] {
        let res = post(
            &server,
            Some((CLIENT_ID, SECRET)),
            &[("grant_type", "client_credentials"), ("scope", scope)],
        )
        .await;
        assert_eq!(error_of(res, 400).await, "invalid_scope", "{scope:?}");
    }
}

#[tokio::test]
async fn removing_the_client_revokes_its_tokens() {
    let issuing = server().await;
    let token = issue(&issuing).await;
    assert!(issuing.introspect(&token).await.is_some());
    // 同じ鍵で、クライアントを外した設定の auth は、そのトークンを通さない
    let without = start().await;
    assert!(without.introspect(&token).await.is_none());
}

#[tokio::test]
async fn the_token_is_not_a_user_grant() {
    let server = server().await;
    let token = issue(&server).await;
    // userinfo には、利用者の情報 (アイコン、メール) が無い
    let res = server
        .client
        .get(server.url("/oauth/userinfo"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let info: Value = res.json().await.unwrap();
    assert_eq!(info["sub"], CLIENT_ID);
    assert!(info.get("email").is_none() && info.get("picture").is_none());
}

#[tokio::test]
async fn the_token_endpoint_rate_limit_still_applies() {
    let server = server().await;
    let mut last = 0;
    for _ in 0..25 {
        let res = server
            .client
            .post(server.url("/oauth/token"))
            .header("X-Toro-Client-Ip", "203.0.113.9")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("grant_type=client_credentials")
            .send()
            .await
            .unwrap();
        last = res.status().as_u16();
    }
    assert_eq!(last, 429);
}
