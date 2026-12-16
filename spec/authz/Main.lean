import Authz

/-- 試験ベクタを書き出す。引数があればそのファイルへ、無ければ標準出力へ -/
def main (args : List String) : IO Unit := do
  let out := Authz.Vectors.all.pretty ++ "\n"
  match args with
  | [path] => IO.FS.writeFile path out
  | _ => IO.print out
