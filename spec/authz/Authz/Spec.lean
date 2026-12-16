/-
TORO の認可判定の仕様。

auth の `POST /introspect` が返す claims を受けて、各サービスが下す判定を 1 か所に書く。
- auth / api / mcp: `canWrite` (Wiki を変更してよいか)
- mcp: `isAdmin`、`canUseAdminTools` (管理用のツール)
- CrimeBuster のコネクタ: `connector` (通す / 403 / 503)
- auth: `rolesAllowEdit` (編集に要るロールを持つか)、`introspect` (claims の作り方)

各実装 (Rust / Go) の試験は、この仕様から作った試験ベクタ (`lake exe vectors`) を読んで、同じ答えを返すことを確かめる。
-/
import Lean.Data.Json

namespace Authz

open Lean

/-- claims の `scope` の形。キーが無いのは、本人が auth で発行した 90 日トークン。 -/
inductive Scope where
  | absent
  | str (s : String)
  /-- null・数・真偽値・配列・オブジェクト。どれも「無い」とは読まない -/
  | other
  deriving Repr, DecidableEq

/-- Unicode の White_Space の 25 文字。Rust の `char::is_whitespace` と Go の `unicode.IsSpace` が使う集合 -/
def whitespace : List Char :=
  [ '\u0009', '\u000A', '\u000B', '\u000C', '\u000D', ' ', '\u0085', ' ', ' ',
    ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ',
    ' ', ' ', ' ', ' ', ' ', ' ', '　' ]

def isWs (c : Char) : Bool := whitespace.contains c

/-- 空白で区切った語 (空の語は捨てる)。Rust の `split_whitespace`、Go の `strings.Fields` と同じ -/
def wordsAux : List Char → List Char → List (List Char)
  | [], cur => if cur.isEmpty then [] else [cur.reverse]
  | c :: cs, cur =>
    if isWs c then
      if cur.isEmpty then wordsAux cs [] else cur.reverse :: wordsAux cs []
    else wordsAux cs (c :: cur)

def words (s : String) : List (List Char) := wordsAux s.toList []

/-- scope に語 `w` がそのまま (大文字小文字も同じに) 入っているか -/
def hasWord (w : String) (s : String) : Bool := (words s).contains w.toList

/-- Wiki の変更を許す scope か (write か mcp) -/
def scopeWrite : Scope → Bool
  | .absent => true
  | .str s => hasWord "write" s || hasWord "mcp" s
  | .other => false

/-- 管理用のツールまで許す scope か (mcp) -/
def scopeAdmin : Scope → Bool
  | .absent => true
  | .str s => hasWord "mcp" s
  | .other => false

/-- scope を読めるか (CrimeBuster は読めない scope を 503 にする) -/
def scopeReadable : Scope → Bool
  | .other => false
  | _ => true

/-- 判定に使う claims の項目 -/
structure Claims where
  scope : Scope
  /-- `can_edit`。真偽値でなければ none (= 編集できない) -/
  canEdit : Option Bool
  /-- `roles` のうち文字列のもの -/
  roles : List String
  /-- `roles_source`。文字列でなければ none -/
  rolesSource : Option String
  deriving Repr

def canEditOf (c : Claims) : Bool := c.canEdit.getD false

/-- Wiki を変更してよいか (auth / api / mcp の `can_write`) -/
def canWrite (c : Claims) : Bool := canEditOf c && scopeWrite c.scope

/-- ロールが、auth がいまの Discord で確かめた値か -/
def isLive (c : Claims) : Bool := c.rolesSource == some "live"

def hasAdminRole (admins : List String) (c : Claims) : Bool :=
  c.roles.any (fun r => admins.contains r)

/-- Admin 以上のロールを持つか (mcp の `is_admin`)。live のロールだけを信じる -/
def isAdmin (admins : List String) (c : Claims) : Bool := isLive c && hasAdminRole admins c

/-- 管理用のツールを使ってよいか (mcp の `can_use_admin_tools`) -/
def canUseAdminTools (admins : List String) (c : Claims) : Bool :=
  scopeAdmin c.scope && isAdmin admins c

/-- CrimeBuster のコネクタの答え -/
inductive Connector where
  | ok
  /-- 403 -/
  | forbidden
  /-- 503 (権限を安全な側に倒す) -/
  | unavailable
  deriving Repr, DecidableEq

def Connector.name : Connector → String
  | .ok => "ok"
  | .forbidden => "forbidden"
  | .unavailable => "unavailable"

/-- CrimeBuster のコネクタの判定 (`Authz.Check`。トークンが有効で id がある場合)。
`requireLive` は `CONNECTOR_REQUIRE_LIVE_ROLES` (既定 true) -/
def connector (requireLive : Bool) (admins : List String) (c : Claims) : Connector :=
  if !scopeReadable c.scope then .unavailable
  else if !scopeAdmin c.scope then .forbidden
  else if requireLive && !isLive c then .unavailable
  else if hasAdminRole admins c then .ok
  else .forbidden

/-- 編集に要るロールを持つか (auth の `roles_allow_edit`)。要るロールが決まっていなければ誰でもよい -/
def rolesAllowEdit (required : Option String) (roles : List String) : Bool :=
  match required with
  | none => true
  | some r => roles.contains r

/-- auth が Discord に尋ねた結果 -/
inductive LiveRoles where
  /-- ギルドのメンバーで、いまのロールが分かった -/
  | live (roles : List String)
  | notMember
  /-- Discord に尋ねられなかった -/
  | unavailable
  /-- Bot トークンが無い (トークンの値のまま) -/
  | notConfigured
  /-- client_credentials のトークン (利用者ではない) -/
  | serviceClient

/-- auth の `/introspect` が claims をどう書き換えるか -/
def introspect (required : Option String) (token : Claims) : LiveRoles → Claims
  | .serviceClient => { token with roles := [], canEdit := some false, rolesSource := some "client" }
  | .live roles =>
    { token with roles := roles, canEdit := some (rolesAllowEdit required roles), rolesSource := some "live" }
  | .notMember => { token with roles := [], canEdit := some false, rolesSource := some "live" }
  | .unavailable => { token with roles := [], canEdit := some false, rolesSource := some "unavailable" }
  | .notConfigured => { token with rolesSource := some "token" }

/-! ## JSON の claims から読む (実装と同じ読み方) -/

def field? (j : Json) (k : String) : Option Json :=
  match j.getObjVal? k with
  | .ok v => some v
  | .error _ => none

def Scope.ofJson? : Option Json → Scope
  | none => .absent
  | some (.str s) => .str s
  | some _ => .other

def Claims.ofJson (j : Json) : Claims where
  scope := Scope.ofJson? (field? j "scope")
  canEdit := match field? j "can_edit" with
    | some (.bool b) => some b
    | _ => none
  roles := match field? j "roles" with
    | some (.arr a) => a.toList.filterMap (fun | .str s => some s | _ => none)
    | _ => []
  rolesSource := match field? j "roles_source" with
    | some (.str s) => some s
    | _ => none

end Authz
