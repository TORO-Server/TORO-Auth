#!/usr/bin/env python3
"""spec/authz (Lean) が作ったベクタと、コミットしてあるベクタの中身が同じかを確かめる。

整形 (空白や改行) は比べない。違うときは、食い違う項目を最大 20 件表示して失敗する。
使い方: python3 scripts/check-authz-vectors.py <Lean が作った JSON> <tests/vectors/authz-shared.json>
"""

import json
import sys


def main() -> int:
    generated_path, committed_path = sys.argv[1], sys.argv[2]
    with open(generated_path, encoding="utf-8") as f:
        generated = json.load(f)
    with open(committed_path, encoding="utf-8") as f:
        committed = json.load(f)
    if generated == committed:
        print(f"一致: authz {len(committed['authz'])} 件, roles_allow_edit {len(committed['roles_allow_edit'])} 件")
        return 0
    shown = 0
    for key in sorted(set(generated) | set(committed)):
        a, b = generated.get(key), committed.get(key)
        if a == b:
            continue
        if isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                print(f"{key}: 件数が違う (仕様 {len(a)}, コミット {len(b)})")
            for i, (x, y) in enumerate(zip(a, b)):
                if x != y and shown < 20:
                    print(f"{key}[{i}]\n  仕様:     {json.dumps(x, ensure_ascii=False)}\n  コミット: {json.dumps(y, ensure_ascii=False)}")
                    shown += 1
        else:
            print(f"{key}: 違う")
    print("ベクタが仕様と違います。spec/authz で `lake exe vectors ../../tests/vectors/authz-shared.json` を実行して作り直してください")
    return 1


if __name__ == "__main__":
    sys.exit(main())
