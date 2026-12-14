/-
認可判定の性質の証明。`lake build` が通れば、すべて成り立つ。
-/
import Authz.Spec

namespace Authz

/-- mcp を許す scope は、Wiki の変更も許す -/
theorem scopeAdmin_imp_scopeWrite (s : Scope) (h : scopeAdmin s = true) :
    scopeWrite s = true := by
  cases s with
  | absent => rfl
  | other => simp [scopeAdmin] at h
  | str s => simp [scopeAdmin] at h; simp [scopeWrite, h]

/-- 読めない scope (null・配列など) では、何も許さない -/
theorem other_scope_denies (admins : List String) (rl : Bool) (c : Claims)
    (h : c.scope = .other) :
    canWrite c = false ∧ canUseAdminTools admins c = false ∧
      connector rl admins c = .unavailable := by
  simp [canWrite, canUseAdminTools, connector, scopeWrite, scopeAdmin, scopeReadable, h]

/-- 管理用のツールを使える人は Admin で、ロールは live -/
theorem canUseAdminTools_imp_isAdmin (admins : List String) (c : Claims)
    (h : canUseAdminTools admins c = true) : isAdmin admins c = true := by
  simp [canUseAdminTools] at h
  exact h.2

theorem isAdmin_imp_live (admins : List String) (c : Claims)
    (h : isAdmin admins c = true) : c.rolesSource = some "live" := by
  simp [isAdmin, isLive] at h
  exact h.1

/-- Wiki を変更できる人は can_edit が true -/
theorem canWrite_imp_canEdit (c : Claims) (h : canWrite c = true) : c.canEdit = some true := by
  unfold canWrite canEditOf at h
  cases hc : c.canEdit with
  | none => simp [hc] at h
  | some b => cases b <;> simp_all

/-- CrimeBuster のコネクタ (live 必須) が通すのは、mcp が管理用のツールを許す人と同じ -/
theorem connector_ok_iff (admins : List String) (c : Claims) :
    connector true admins c = .ok ↔ canUseAdminTools admins c = true := by
  unfold connector canUseAdminTools isAdmin
  generalize isLive c = l
  generalize hasAdminRole admins c = r
  generalize c.scope = sc
  cases sc with
  | absent => cases l <;> cases r <;> simp [scopeReadable, scopeAdmin]
  | other => cases l <;> cases r <;> simp [scopeReadable, scopeAdmin]
  | str s =>
    by_cases hm : hasWord "mcp" s = true
    · cases l <;> cases r <;> simp [scopeReadable, scopeAdmin, hm]
    · have hm' : hasWord "mcp" s = false := by simpa using hm
      cases l <;> cases r <;> simp [scopeReadable, scopeAdmin, hm']

/-- live 必須のコネクタが通すなら、ロールは live -/
theorem connector_ok_imp_live (admins : List String) (c : Claims)
    (h : connector true admins c = .ok) : c.rolesSource = some "live" :=
  isAdmin_imp_live admins c
    (canUseAdminTools_imp_isAdmin admins c ((connector_ok_iff admins c).mp h))

/-- live 必須をやめると (`CONNECTOR_REQUIRE_LIVE_ROLES=false`)、mcp が断る人をコネクタが通しうる -/
theorem requireLive_false_widens :
    ∃ c : Claims, connector false ["admin"] c = .ok ∧ canUseAdminTools ["admin"] c = false :=
  ⟨{ scope := .absent, canEdit := none, roles := ["admin"], rolesSource := some "token" },
    by simp [connector, canUseAdminTools, isAdmin, isLive, hasAdminRole, scopeReadable, scopeAdmin]⟩

/-- live 必須をやめても、通す範囲が狭まることは無い -/
theorem connector_live_ok_imp_any_ok (admins : List String) (c : Claims)
    (h : connector true admins c = .ok) : connector false admins c = .ok := by
  revert h
  unfold connector
  generalize isLive c = l
  generalize hasAdminRole admins c = r
  generalize scopeReadable c.scope = a
  generalize scopeAdmin c.scope = m
  cases a <;> cases m <;> cases l <;> cases r <;> simp

/-- コネクタが通すのは、Admin のロールを持つ人だけ (live 必須でもそうでなくても) -/
theorem connector_ok_imp_hasAdminRole (rl : Bool) (admins : List String) (c : Claims)
    (h : connector rl admins c = .ok) : hasAdminRole admins c = true := by
  revert h
  unfold connector
  generalize isLive c = l
  generalize hasAdminRole admins c = r
  generalize scopeReadable c.scope = a
  generalize scopeAdmin c.scope = m
  cases rl <;> cases a <;> cases m <;> cases l <;> cases r <;> simp

/-- auth が Discord で確かめられないとき・ギルドに居ないとき・サービスのトークンのとき、
どのサービスでも変更も管理もできない (コネクタは live 必須をやめていても通さない) -/
theorem introspect_denies (required : Option String) (admins : List String) (rl : Bool)
    (tok : Claims) (lr : LiveRoles)
    (hlr : lr = .notMember ∨ lr = .unavailable ∨ lr = .serviceClient) :
    canWrite (introspect required tok lr) = false ∧
      isAdmin admins (introspect required tok lr) = false ∧
      connector rl admins (introspect required tok lr) ≠ .ok := by
  have hroles : (introspect required tok lr).roles = [] ∧
      (introspect required tok lr).canEdit = some false := by
    rcases hlr with h | h | h <;> subst h <;> simp [introspect]
  refine ⟨?_, ?_, ?_⟩
  · simp [canWrite, canEditOf, hroles.2]
  · simp [isAdmin, hasAdminRole, hroles.1]
  · intro hc
    have hr := connector_ok_imp_hasAdminRole rl admins _ hc
    simp [hasAdminRole, hroles.1] at hr

/-- Bot トークンが無い auth (`roles_source` が token) のとき、mcp は Admin と認めない -/
theorem introspect_notConfigured_not_admin (required : Option String) (admins : List String)
    (tok : Claims) : isAdmin admins (introspect required tok .notConfigured) = false := by
  simp [introspect, isAdmin, isLive]

/-- live のロールで編集できるのは、要るロールを持つ人だけ -/
theorem introspect_live_canWrite (required : Option String) (tok : Claims) (roles : List String)
    (h : canWrite (introspect required tok (.live roles)) = true) :
    rolesAllowEdit required roles = true := by
  simp [introspect, canWrite, canEditOf] at h
  exact h.1

end Authz
