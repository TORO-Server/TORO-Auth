# 認可判定の仕様 (Lean)

auth の `POST /introspect` が返す claims を受けて、各サービスが下す認可の判定を、`spec/authz` に Lean で書いてあります。
同じ判定が 4 つの実装 (auth・api・mcp の Rust と、CrimeBuster の Go) に分かれているので、食い違いを防ぐためです。

| 判定 | 仕様 (`spec/authz/Authz/Spec.lean`) | 実装 |
| --- | --- | --- |
| Wiki を変更してよいか | `canWrite` | auth `Session::can_write`、api `Session::can_write`、mcp `Session::can_write` |
| Admin か | `isAdmin` | mcp `Session::is_admin` |
| 管理用のツールを使ってよいか | `canUseAdminTools` | mcp `Session::can_use_admin_tools` |
| コネクタの判定 (通す / 403 / 503) | `connector` | CrimeBuster `connector.Authz.Check` |
| 編集に要るロールを持つか | `rolesAllowEdit` | auth `discord::roles_allow_edit` |
| introspect が claims をどう書き換えるか | `introspect` | auth `internal::introspect` |

## 証明してあること (`spec/authz/Authz/Theorems.lean`)

- 読めない scope (null・数・配列など) では、変更も管理も通さない。コネクタは 503 にする
- mcp を許す scope は、Wiki の変更も許す
- 管理用のツールを使えるのは Admin で、ロールは live (auth がいまの Discord で確かめた値)
- CrimeBuster のコネクタ (live 必須) が通す人は、mcp が管理用のツールを許す人とちょうど同じ
- `CONNECTOR_REQUIRE_LIVE_ROLES=false` にすると、mcp が断る人をコネクタが通しうる (広がる向きだけ)
- auth が Discord で確かめられないとき・ギルドに居ないとき・サービスのトークンのときは、どのサービスでも変更も管理もできない
- auth に Bot トークンが無い (`roles_source` が `token`) ときは、mcp は Admin と認めない

## 試験ベクタ

`lake exe vectors` が、仕様の関数から試験ベクタ (`tests/vectors/authz-shared.json`) を作ります。
各実装は、同じファイルを自分のリポジトリの `tests/vectors/authz-shared.json` に置き、試験で読んで同じ答えを返すことを確かめます。

- auth: `tests/authz_vectors.rs`
- api: `tests/authz_vectors.rs`
- mcp: `tests/authz_vectors.rs`
- CrimeBuster: `internal/connector/authz_vectors_test.go`

CI の `spec` は、証明を検査し (`lake build`)、仕様から作ったベクタとコミットしてあるベクタの中身が同じかを確かめます (`scripts/check-authz-vectors.py`。整形は比べない)。

## 仕様を変えるとき

```sh
cd spec/authz
lake build                                        # 証明が通るか
lake exe vectors ../../tests/vectors/authz-shared.json
```

できたベクタをコミットし、api・mcp・CrimeBuster の `tests/vectors/authz-shared.json` も同じファイルに差し替えて、それぞれの試験を通します。
Lean のバージョンは `spec/authz/lean-toolchain` (elan が読む) です。
