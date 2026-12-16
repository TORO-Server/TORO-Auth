/-
試験ベクタ。各実装の試験が読む `authz-shared.json` を、仕様の関数から作る。
-/
import Authz.Spec

namespace Authz.Vectors

open Lean

/-- ベクタで使う Admin のロール -/
def admins : List String := ["admin", "owner"]

/-- 文字列の scope。空白の扱い (Unicode の White_Space だけで区切る) と、語の完全一致を確かめる -/
def scopeStrings : List String :=
  [ "", "read", "write", "mcp", "read write", "read mcp", "  mcp  ", "read\tmcp\n", "MCP", "mcpx",
    "xmcp write2", "read mcp", "read​mcp", "read　write", "read᠎mcp",
    "read\u0085mcp", "read\u000Bmcp", "read\u001Cmcp" ]

/-- scope の値 (none はキーが無い) -/
def scopeJsons : List (Option Json) :=
  [none] ++ scopeStrings.map (fun s => some (Json.str s)) ++
    [ some Json.null, some (toJson (1 : Nat)), some (Json.bool true),
      some (Json.arr #[Json.str "mcp"]), some (Json.mkObj [("mcp", Json.bool true)]) ]

def canEditJsons : List (Option Json) :=
  [some (Json.bool true), some (Json.bool false), none, some (Json.str "true")]

def sourceJsons : List (Option Json) :=
  ["live", "token", "unavailable", "client", "LIVE", " live"].map (fun s => some (Json.str s)) ++
    [none]

def roleLists : List (List String) :=
  [[], ["admin"], ["user"], ["user", "owner"], [" admin"]]

def opt (k : String) : Option Json → List (String × Json)
  | some v => [(k, v)]
  | none => []

/-- introspect の答えの claims (CrimeBuster が要る id と username も入れる) -/
def claimsJson (scope canEdit source : Option Json) (roles : List String) : Json :=
  Json.mkObj <|
    [("id", Json.str "1"), ("username", Json.str "user"),
      ("roles", Json.arr (roles.map Json.str).toArray)] ++
    opt "scope" scope ++ opt "can_edit" canEdit ++ opt "roles_source" source

def caseJson (j : Json) : Json :=
  let c := Claims.ofJson j
  Json.mkObj
    [ ("claims", j),
      ("expect", Json.mkObj
        [ ("can_write", Json.bool (canWrite c)),
          ("is_admin", Json.bool (isAdmin admins c)),
          ("can_use_admin_tools", Json.bool (canUseAdminTools admins c)),
          ("connector_require_live", Json.str (connector true admins c).name),
          ("connector_any_source", Json.str (connector false admins c).name) ]) ]

/-- can_edit と scope の組 (Wiki の変更) -/
def writeCases : List Json :=
  scopeJsons.flatMap fun s =>
    canEditJsons.map fun e => caseJson (claimsJson s e (some (Json.str "live")) ["user"])

/-- scope・roles_source・roles の組 (管理) -/
def adminCases : List Json :=
  scopeJsons.flatMap fun s =>
    sourceJsons.flatMap fun src =>
      roleLists.map fun r => caseJson (claimsJson s (some (Json.bool true)) src r)

def rolesAllowEditCases : List Json :=
  [none, some "member"].flatMap fun req =>
    ([[], ["member"], ["x"], ["x", "member"], ["Member"]] : List (List String)).map fun roles =>
      Json.mkObj
        [ ("required", match req with | some r => Json.str r | none => Json.null),
          ("roles", Json.arr (roles.map Json.str).toArray),
          ("expect", Json.bool (rolesAllowEdit req roles)) ]

def all : Json :=
  Json.mkObj
    [ ("description",
        Json.str "TORO の認可判定の試験ベクタ。TORO-Auth の spec/authz (Lean) が `lake exe vectors` で作る。手で編集しない。"),
      ("admin_roles", Json.arr (admins.map Json.str).toArray),
      ("authz", Json.arr (writeCases ++ adminCases).toArray),
      ("roles_allow_edit", Json.arr rolesAllowEditCases.toArray) ]

end Authz.Vectors
