//! 認可判定の試験ベクタ (`tests/vectors/authz-shared.json`) との照合。
//! ベクタは spec/authz の Lean の仕様 (`lake exe vectors`) が作る。CI がベクタと仕様の一致を確かめる。

use serde_json::{Map, Value};
use toro_auth::auth::discord::roles_allow_edit;
use toro_auth::auth::session::Session;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/authz-shared.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn claims(case: &Value) -> Map<String, Value> {
    case["claims"].as_object().unwrap().clone()
}

#[test]
fn can_write_matches_the_spec() {
    let v = vectors();
    let cases = v["authz"].as_array().unwrap();
    assert!(cases.len() > 100);
    for case in cases {
        let session = Session {
            claims: claims(case),
        };
        assert_eq!(
            session.can_write(),
            case["expect"]["can_write"].as_bool().unwrap(),
            "{}",
            case["claims"]
        );
    }
}

#[test]
fn roles_allow_edit_matches_the_spec() {
    let v = vectors();
    for case in v["roles_allow_edit"].as_array().unwrap() {
        let roles: Vec<String> = case["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            roles_allow_edit(case["required"].as_str(), &roles),
            case["expect"].as_bool().unwrap(),
            "{case}"
        );
    }
}
