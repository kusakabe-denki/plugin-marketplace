"""データの置き場所（Firestore／Supabase）の検査（標準ライブラリだけ・通信なし。2026-11-25／基準の変更 2026-11-27）

  py -3 checker/data_store.py <プロジェクトのフォルダ>     見つけた使用箇所と指摘を表示する（手元の確認用）

検査用イメージ（run_checks.py）と PC 側（kdeploy.py の data・deploy）の両方がこのファイルを使う（正本は checker/ の 1 つだけ）。
このファイルは全社プラグインとして公開の配布元にも置くので、社内のシステムの名前を書かない。
基準の正本は、組織のルール「データの置き場所」：条件 1〜3 のどれかに当てはまるアプリだけ Supabase、どれにも当てはまらなければ
Firestore。Supabase に置けるのは、管理者が承認したアプリだけ（承認は受付の台帳にある。自分で書いた宣言だけでは通らない）。
Firestore のアプリは Supabase に直接つながない（接続情報も持たない。マスタは、管理者の同期ジョブが Firestore に写した写しを読む）。
ここで出すのは「宣言（.kusakabe/app.json の data）」と「コード」から分かる事実だけ。承認・登録と照らし合わせるのは受付（logic.data_policy）。

  DB1 宣言が無い・形が正しくない
  DB2 宣言とコードの食い違い（firestore と宣言したのに Supabase につなぐコード・接続情報がある／その逆／none なのに使っている／
      両方を使っている）
  DB3 Supabase に置くには管理者の承認が要る（db-supabase-needs-approval）／つなぎ先のプロジェクトが管理者の登録したもの以外
      （db-supabase-project）。どちらも、承認・登録があれば受付が外す
  DB4 Supabase の強い鍵（secret／service_role）・DB の接続文字列の置き方（コード・画面側のファイル・平文の環境変数に置かない。
      Secret Manager から渡す）／secret・service_role キーをアプリの接続に使っている（db-secret-key-connection。
      新しく作る接続は、アプリ・ジョブごとの DB ロールでつなぐ）
  C   宣言した置き場所を使うコードが見つからない／つなぎ先のプロジェクトをコードから確かめられない（注意だけ）
止めるかどうかは受付が決める。秘密の値は結果に入れない。
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
from pathlib import Path

STORES = ("firestore", "supabase", "none")
APP_JSON = ".kusakabe/app.json"
NOTE_MAX = 300
MAX_BYTES = 1_500_000          # これより大きいファイルは読まない（まとめた JS・データ）
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache"}
OUT_NAME = "kusakabe-check.json"

# ------------------------------------------------------------------ 宣言（app.json の data）
STORE_LABEL = {"firestore": "Firestore", "supabase": "Supabase", "none": "DB を使わない"}
RULE_NAME = "組織のルール「データの置き場所」"
DECLARE_HINT = ('.kusakabe/app.json に "data": {"store": "firestore"}（Firestore）・{"store": "supabase"}（Supabase。'
                '管理者の承認が要る）・{"store": "none"}（DB を使わない）のどれかを書く。kdeploy data で書ける')
CONDITIONS_GONE = ("data.conditions（条件の番号）は廃止しました。消してください"
                   "（どの条件に当たるかは、管理者の承認として受付の台帳に持ちます）")


def validate_data(data) -> list[str]:
    """app.json の data の形（None＝宣言なしは、ここでは誤りにしない）。受付の logic.validate_data と同じ内容"""
    if data is None:
        return []
    if not isinstance(data, dict):
        return ["data はオブジェクトにしてください（例：{\"store\": \"firestore\"}）"]
    errs = []
    if data.get("store") not in STORES:
        errs.append("data.store は firestore・supabase・none（DB を使わない）のどれかにしてください")
    if "conditions" in data:
        errs.append(CONDITIONS_GONE)
    note = data.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > NOTE_MAX):
        errs.append(f"data.note は {NOTE_MAX} 文字以内の文字にしてください")
    extra = sorted(set(data) - {"store", "conditions", "note"})
    if extra:
        errs.append("data に書けるのは store・note だけです（" + "・".join(map(str, extra[:5])) + "）")
    return errs


# ------------------------------------------------------------------ 送られたファイル
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".htm", ".gs", ".go"}
DEP_FILES = re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|Pipfile|package\.json)$", re.I)
# 動くアプリに入らないもの（説明・テスト・手元の道具・移行のスクリプト）。使用箇所の検出からは外す（秘密の直書きは全ファイルで見る）
NON_RUNTIME = re.compile(r"(^|/)(docs?|tests?|__tests__|spec|tools?|scripts?|infra|migrations?|samples?|examples?|\.kusakabe|\.github|\.claude)/"
                         r"|(^|/)(test_[^/]+\.py|_tmp_[^/]+|[^/]+[._]test\.[jt]sx?|[^/]+\.spec\.[jt]sx?|conftest\.py)$", re.I)
# ブラウザに配られるファイル（画面側）。強い鍵を置いてはいけない場所
FRONTEND_DIR = re.compile(r"(^|/)(static|public|www|web|frontend|client|assets|templates|dist|build|js|css)/", re.I)
FRONTEND_EXT = {".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx"}


def list_names(root: Path) -> list[str]:
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            rel = (Path(dp) / fn).relative_to(root).as_posix()
            if rel != OUT_NAME:
                out.append(rel)
    return sorted(out)


def _read(root: Path, rel: str) -> str | None:
    p = root / rel
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _is_text_candidate(rel: str) -> bool:
    return not re.search(r"\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|woff2?|ttf|otf|mp[34]|mov|xlsx?|docx?|pptx?|bin|exe|dll|so|pyc)$", rel, re.I)


def is_frontend(rel: str) -> bool:
    ext = Path(rel).suffix.lower()
    return ext in FRONTEND_EXT or (ext in {".js", ".mjs", ".ts"} and bool(FRONTEND_DIR.search(rel)))


def in_runtime(rel: str, source_dir: str) -> bool:
    """Cloud Run で動くアプリに入るファイルか（Dockerfile のあるフォルダの下で、説明・テスト・道具ではない）"""
    src = (source_dir or ".").strip("/").strip("\\").replace("\\", "/") or "."
    if src != "." and not rel.startswith(src + "/"):
        return False
    inner = rel if src == "." else rel[len(src) + 1:]
    return not NON_RUNTIME.search(inner)


# ------------------------------------------------------------------ 使用箇所の検出
COMMENT_LINE = re.compile(r"^\s*(#|//|\*|/\*|<!--|--\s)")
# 社内のアプリで実際に使われている形（2026-11-25 に 30 アプリを調査）：
#   Supabase … 画面の JS から直接つなぐ（CDN の @supabase/supabase-js・supabase.createClient・https://<ref>.supabase.co）。
#               サーバー側（Python の supabase・PostgreSQL への直接接続）は、調査の時点では無いが、決まりの上は使える形なので見る
#   Firestore … Python は関数の中で import（字下げあり）、Node は @google-cloud/firestore、REST（firestore.googleapis.com）が 1 本
# 管理 API（api.supabase.com）や案内のリンク（supabase.com/dashboard）は「データを置いている」ことにならないので数えない
# （システム管理アプリが Supabase の状態を管理 API で見張っているだけで、データは Firestore にある）
SUPABASE_CODE = [
    ("ライブラリ @supabase/…", re.compile(r"""@supabase/(supabase-js|ssr|postgrest-js|auth-js|storage-js|realtime-js|functions-js)""")),
    ("Python の supabase", re.compile(r"""^\s*(from\s+(supabase|postgrest|gotrue|supabase_auth|storage3)(\.\w+)*\s+import\b|import\s+(supabase|postgrest|gotrue|storage3)\b)""")),
    ("createClient", re.compile(r"""\bsupabase(js)?\s*\.\s*createClient\s*\(""", re.I)),
    ("Supabase のプロジェクトのホスト", re.compile(r"""\b[a-z0-9]{15,24}\.supabase\.(co|in)\b|\bpooler\.supabase\.com\b""")),
    ("環境変数 SUPABASE_…", re.compile(r"""\b(os\.environ|os\.getenv|process\.env|Deno\.env)\b[^\n]{0,40}\bSUPABASE_[A-Z_]+""")),
]
SUPABASE_DEP = re.compile(r"""^\s*["']?(@supabase/[a-z-]+|supabase|supabase-py|postgrest|postgrest-py|gotrue|supabase-auth|storage3)["']?\s*([=<>~!\[:,]|$)""", re.I)
# PostgreSQL へ直接つなぐライブラリ（社内の PostgreSQL は Supabase だけ）
POSTGRES_DEP_PY = re.compile(r"""^\s*["']?(psycopg|psycopg2|psycopg2-binary|psycopg-binary|psycopg-pool|asyncpg|pg8000)["']?\s*([=<>~!\[,]|$)""", re.I)
POSTGRES_DEP_JS = re.compile(r"""^\s*"(pg|pg-promise|pg-pool|postgres|slonik)"\s*:\s*\"[\^~]?[0-9]""")
POSTGRES_CODE = [
    ("PostgreSQL の接続", re.compile(r"""^\s*(import\s+(psycopg2?|asyncpg|pg8000)\b|from\s+(psycopg2?|asyncpg|pg8000)(\.\w+)*\s+import\b)""")),
    ("PostgreSQL の接続", re.compile(r"""(require\(\s*|from\s+)["'](pg|pg-promise|pg-pool|postgres|slonik)["']""")),
    ("PostgreSQL の接続文字列", re.compile(r"""\bpostgres(ql)?(\+\w+)?://""", re.I)),
]
# Firestore：サーバー（Python・Node）・ブラウザの Firebase SDK・REST
FIRESTORE_CODE = [
    ("google.cloud.firestore", re.compile(r"""^\s*(from\s+google\.cloud\s+import\s+[^\n]*\b(firestore|firestore_v1|datastore)\b|import\s+google\.cloud\.(firestore|datastore)|from\s+google\.cloud\.(firestore|firestore_v1|datastore)(\.\w+)*\s+import\b)""")),
    ("firebase_admin の firestore", re.compile(r"""^\s*from\s+firebase_admin\s+import\s+[^\n]*\bfirestore\b|\bfirebase_admin\.firestore\b""")),
    ("@google-cloud/firestore", re.compile(r"""["'](@google-cloud/(firestore|datastore)|firebase-admin/firestore|firebase/firestore(/lite)?)["']""")),
    ("Firebase SDK（ブラウザ）", re.compile(r"""firebasejs/[0-9.]+/firebase-firestore|firebase-firestore(-compat)?\.js""")),
    ("Firestore の REST", re.compile(r"""\bfirestore\.googleapis\.com\b""")),
]
FIRESTORE_DEP = re.compile(r"""^\s*["']?(google-cloud-firestore|google-cloud-datastore|@google-cloud/firestore|@google-cloud/datastore)["']?\s*([=<>~!\[:,]|$)""", re.I)


# つなぎ先の Supabase のプロジェクト（<ref>.supabase.co・db.<ref>.supabase.co・プーラーの利用者名 postgres.<ref>）
PROJECT_REF_RE = re.compile(r"""\b([a-z0-9]{15,24})\.supabase\.(?:co|in)\b|\bpostgres\.([a-z0-9]{15,24})(?=[:@])""")


def project_refs(text: str) -> list[str]:
    return [a or b for a, b in PROJECT_REF_RE.findall(str(text))]


def _hit(kind: str, rel: str, line: int) -> dict:
    return {"kind": kind, "path": rel, "line": line}


def detect(root: Path, names: list[str] | None = None, source_dir: str = ".") -> dict:
    """動くアプリのファイルから、Supabase・Firestore を使っている箇所を集める。
    {"supabase": [...], "firestore": [...], "projects": {つなぎ先のプロジェクト: 最初に見つけた箇所}}"""
    names = list_names(root) if names is None else names
    out = {"supabase": [], "firestore": [], "projects": {}}
    for rel in names:
        if rel == APP_JSON or not in_runtime(rel, source_dir):
            continue
        ext = Path(rel).suffix.lower()
        dep = bool(DEP_FILES.search(rel))
        if not dep and ext not in CODE_EXT:
            continue
        text = _read(root, rel)
        if text is None:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:
                continue
            if dep:
                # package.json は「"名前": "版"」、requirements は「名前==版」
                is_pkg = rel.lower().endswith("package.json")
                if SUPABASE_DEP.search(line):
                    out["supabase"].append(_hit("依存ライブラリ", rel, i))
                elif (POSTGRES_DEP_JS if is_pkg else POSTGRES_DEP_PY).search(line):
                    out["supabase"].append(_hit("PostgreSQL の接続ライブラリ", rel, i))
                elif FIRESTORE_DEP.search(line):
                    out["firestore"].append(_hit("依存ライブラリ", rel, i))
                continue
            if COMMENT_LINE.match(line):
                continue
            for ref in project_refs(line):
                out["projects"].setdefault(ref, _hit("つなぎ先のプロジェクト", rel, i))
            for kind, rx in SUPABASE_CODE + POSTGRES_CODE:
                if rx.search(line):
                    out["supabase"].append(_hit(kind, rel, i))
                    break
            for kind, rx in FIRESTORE_CODE:
                if rx.search(line):
                    out["firestore"].append(_hit(kind, rel, i))
                    break
    return out


# app.json の env・secrets の名前のうち、Supabase（社内の PostgreSQL は Supabase だけ）の接続情報を指すもの
APP_JSON_DB_NAME = re.compile(r"^(SUPABASE_|DATABASE_URL|POSTGRES(QL)?_|PG(HOST|PORT|USER|PASSWORD|DATABASE|SSLMODE)$)")
APP_JSON_DB_HOST = re.compile(r"\b[a-z0-9]{15,24}\.supabase\.(co|in)\b|\bpooler\.supabase\.com\b")


def _sect(app: dict | None, name: str) -> dict:
    v = (app or {}).get(name)
    return v if isinstance(v, dict) else {}


def app_json_uses_supabase(app: dict) -> list[dict]:
    """app.json の env・secrets の名前や値が Supabase の接続情報を指しているか
    （SUPABASE_…・DATABASE_URL・POSTGRES_…・PG…、値の <ref>.supabase.co）"""
    out = []
    for sect in ("env", "secrets"):
        for k, v in _sect(app, sect).items():
            if APP_JSON_DB_NAME.match(str(k)) or APP_JSON_DB_HOST.search(str(v)):
                out.append(_hit(f"app.json の {sect}.{k}", APP_JSON, 0))
    return out


def app_json_projects(app: dict) -> dict:
    """app.json の env の値にある、つなぎ先のプロジェクト"""
    out = {}
    for k, v in _sect(app, "env").items():
        for ref in project_refs(v):
            out.setdefault(ref, _hit(f"app.json の env.{k}", APP_JSON, 0))
    return out


# ------------------------------------------------------------------ Supabase の強い鍵・接続文字列（DB4）
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SB_SECRET_RE = re.compile(r"sb_secret_[A-Za-z0-9_-]{20,}")
# パスワードを含む PostgreSQL の接続文字列（スキーム・利用者・パスワード・ホストの順に並ぶ形）
PG_URL_RE = re.compile(r"postgres(?:ql)?(?:\+\w+)?://([^\s:/@\"'`<>{}$]+):([^\s@\"'`]+)@([^\s/\"'`:?]+)", re.I)
PLACEHOLDER_PW = re.compile(r"^(\[?your[-_ ]?password\]?|password|passwd|pass|pw|secret|x{3,}|\*{3,}|\.{3,}|<[^>]*>|\{[^}]*\}|\$\{?[A-Za-z_][^}]*\}?|%s|%\([a-z_]+\)s|changeme|example)$", re.I)
# 強い鍵・接続情報を入れる環境変数の名前（接続の方式は問わない。secret キー・service_role・DB のパスワード・接続文字列）
STRONG_ENV_RE = re.compile(r"(SERVICE_?ROLE|SUPABASE_(SECRET|SERVICE|JWT_SECRET|DB_|DATABASE_|ACCESS_TOKEN)|SB_SECRET"
                           r"|(^|_)(DATABASE|DB|PG|POSTGRES|POSTGRESQL)_?(URL|URI|DSN|PASSWORD|PASSWD|PASS|CONNECTION(_STRING)?|CONN(_STR)?)$"
                           r"|^PGPASSWORD$|^DATABASE_URL|(^|_)DSN$|CONNECTION_STRING$)", re.I)
# secret／service_role キー（RLS を素通りする）を入れる名前。アプリの接続に使わない（新しく作る接続は DB ロール）
SECRET_KEY_NAME_RE = re.compile(r"(SERVICE_?ROLE|SUPABASE_(SECRET|SERVICE)(_|$)|SB_SECRET)", re.I)
# 既存の K3（app.json の env・Dockerfile の ENV の名前に KEY・TOKEN・PASSWORD・SECRET など）が止める名前。二重に出さない
K3_NAME_RE = re.compile(r"(KEY|TOKEN|PASSWORD|PASSWD|SECRET|CREDENTIAL|PRIVATE)", re.I)
ENV_READ_RE = re.compile(r"""(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\s*\(\s*|process\.env\[\s*|Deno\.env\.get\(\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']"""
                         r"""|process\.env\.([A-Za-z_][A-Za-z0-9_]*)""")
# 画面側のファイルが、強い鍵を入れた変数を使っている形（識別子として書かれたものだけ。文章の service_role は拾わない）
FRONTEND_STRONG_RE = re.compile(r"service[_-]?role[_-]?key|supabase[_-]?(secret|service)[_-]?key|\bsb_secret_", re.I)


def is_supabase_strong_jwt(token: str) -> bool:
    """JWT が Supabase の強い鍵（service_role など、anon 以外の役割の鍵）か。署名は確かめない"""
    try:
        seg = token.split(".")[1]
        p = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (ValueError, IndexError):
        return False
    return isinstance(p, dict) and p.get("iss") == "supabase" and p.get("role") not in (None, "anon", "authenticated")


def _f(id_: str, rule: str, severity: str, path: str, line: int, title: str, fix: str, match: str = "") -> dict:
    return {"id": id_, "rule": rule, "severity": severity, "path": path, "line": line, "title": title, "fix": fix, "match": match}


SM_FIX = ("値をファイルから消し、Secret Manager に置いて app.json の secrets で渡す（Cloud Run のサーバー側だけで使う）。"
          "書いてしまった鍵・パスワードは、管理者に連絡して作り直すかどうかを決めてもらう")


def strong_secret_findings(root: Path, names: list[str], app: dict, source_dir: str, skip: set | None = None,
                           uses_supabase: bool = False) -> list[dict]:
    """DB4。skip＝ほかの検査（K1 の gitleaks）が既に指した (ファイル, 行)。同じ行を二重に出さない"""
    skip = skip or set()
    out = []
    env = (app or {}).get("env") if isinstance((app or {}).get("env"), dict) else {}
    secrets = (app or {}).get("secrets") if isinstance((app or {}).get("secrets"), dict) else {}
    # 1. 送られた全ファイル：強い鍵・パスワード入りの接続文字列の直書き
    read_names: dict[str, tuple[str, int]] = {}
    key_names: dict[str, tuple[str, int]] = {}   # secret／service_role キーを入れる名前（接続に使っている形）
    for rel in names:
        if not _is_text_candidate(rel):
            continue
        text = _read(root, rel)
        if text is None:
            continue
        runtime = in_runtime(rel, source_dir)
        front = is_frontend(rel)
        where = "画面側のファイル" if front else "ファイル"
        front_done = False   # 画面側の書き方の指摘は 1 ファイルに 1 件
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 20000:
                continue
            if (rel, i) not in skip:
                if SB_SECRET_RE.search(line) or any(is_supabase_strong_jwt(t) for t in JWT_RE.findall(line)):
                    out.append(_f("DB4", "db-strong-key-literal", "重大", rel, i,
                                  f"Supabase の強い鍵（secret／service_role。RLS を素通りする）が{where}に書いてある", SM_FIX, "strong-key"))
                    continue
                m = PG_URL_RE.search(line)
                if m and not PLACEHOLDER_PW.match(m.group(2)):
                    out.append(_f("DB4", "db-conn-string-literal", "重大", rel, i,
                                  f"パスワード入りの DB の接続文字列（postgresql://…）が{where}に書いてある", SM_FIX, "conn-string"))
                    continue
            if not runtime or COMMENT_LINE.match(line):
                continue
            if front and not front_done and FRONTEND_STRONG_RE.search(line) and (rel, i) not in skip:
                front_done = True
                out.append(_f("DB4", "db-strong-key-in-frontend", "高", rel, i,
                              "画面側のファイルが、Supabase の強い鍵（secret／service_role）を使う書き方になっている",
                              "強い鍵はブラウザに渡さない。画面からは公開用の鍵（publishable／anon）と RLS で読むか、Cloud Run のサーバーを通す",
                              "frontend-strong-key"))
            if not front:
                for m in ENV_READ_RE.finditer(line):
                    name = m.group(1) or m.group(2)
                    if STRONG_ENV_RE.search(name):
                        read_names.setdefault(name, (rel, i))
                    if SECRET_KEY_NAME_RE.search(name):
                        key_names.setdefault(name, (rel, i))
    # 2. 平文の環境変数（app.json の env。名前に KEY・SECRET などを含むものは K3 が止めるので、ここでは出さない）
    for k in env:
        if STRONG_ENV_RE.search(str(k)) and not K3_NAME_RE.search(str(k)):
            out.append(_f("DB4", "db-plain-env", "高", APP_JSON, 0,
                          f"app.json の env の {k} は DB の接続情報の名前です（平文の環境変数に置かない）",
                          "env から消して secrets に移し、値は Secret Manager に置く", str(k)))
    # 3. Dockerfile の ENV・ARG（同じく K3 が見ない名前だけ）
    for rel in names:
        base = rel.rsplit("/", 1)[-1]
        if base != "Dockerfile" and not base.startswith("Dockerfile."):
            continue
        for i, line in enumerate((_read(root, rel) or "").splitlines(), 1):
            m = re.match(r"\s*(ENV|ARG)\s+(.+)", line, re.I)
            for name in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]", (m.group(2) + " ") if m else ""):
                if STRONG_ENV_RE.search(name) and not K3_NAME_RE.search(name):
                    out.append(_f("DB4", "db-plain-env", "高", rel, i,
                                  f"Dockerfile の {m.group(1).upper()} に DB の接続情報の名前 {name} がある",
                                  "イメージに入れず、app.json の secrets（Secret Manager）で渡す", name))
    # 4. サーバーのコードが読む強い鍵・接続情報は、Secret Manager（app.json の secrets）から渡す
    if uses_supabase:
        for name, (rel, i) in sorted(read_names.items()):
            if name in secrets or name in env:   # env にあるものは 2. か K3 が指している
                continue
            out.append(_f("DB4", "db-secret-not-from-sm", "高", rel, i,
                          f"コードが読む {name}（Supabase の強い鍵・接続情報）が、app.json の secrets に無い",
                          f"値を Secret Manager に置き、app.json の secrets に {name} を足して渡す（コード・平文の環境変数・イメージに置かない）",
                          name))
    # 5. secret／service_role キーをアプリの接続に使っている（置き方が正しくても出す。1 アプリに 1 件）
    if uses_supabase:
        for sect in (secrets, env):
            for k in sect:
                if SECRET_KEY_NAME_RE.search(str(k)):
                    key_names.setdefault(str(k), (APP_JSON, 0))
        if key_names:
            first = sorted(key_names)[0]
            rel, i = key_names[first]
            out.append(_f("DB4", "db-secret-key-connection", "高", rel, i,
                          "Supabase の secret／service_role キーでつなぐ作りになっている（" + "・".join(sorted(key_names)[:3]) + "）",
                          "新しく作る接続は、アプリ・ジョブごとの DB ロールでつなぐ（secret／service_role キーは RLS を素通りするので、"
                          "アプリの接続に使わない）。DB ロールは管理者が用意する。すでに動いているアプリは、管理者が替える時期を決めるまでそのまま",
                          "secret-key"))
    return out


# ------------------------------------------------------------------ まとめ
def _where(hits: list[dict], n: int = 3) -> str:
    seen, parts = set(), []
    for h in hits:
        key = (h["path"], h["line"])
        if key in seen:
            continue
        seen.add(key)
        parts.append(f"{h['path']}{':' + str(h['line']) if h['line'] else ''}（{h['kind']}）")
        if len(parts) == n:
            break
    rest = len({(h["path"], h["line"]) for h in hits}) - len(parts)
    return "、".join(parts) + (f" ほか {rest} か所" if rest > 0 else "")


def load_app(root: Path) -> dict | None:
    try:
        app = json.loads((root / APP_JSON).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return app if isinstance(app, dict) else None


def findings(root: Path, names: list[str] | None = None, skip: set | None = None) -> list[dict]:
    """DB1〜DB4 と注意（C）。app.json を読めないときは何も出さない（受付が別に 400 で止める）。
    DB3 は「承認・登録があれば受付が外す」事実として出す（このファイルは台帳を見ない）"""
    root = Path(root)
    app = load_app(root)
    if app is None:
        return []
    names = list_names(root) if names is None else list(names)
    source_dir = app.get("source_dir") if isinstance(app.get("source_dir"), str) else "."
    used = detect(root, names, source_dir)
    sb = used["supabase"] + app_json_uses_supabase(app)
    fs = used["firestore"]
    projects = {**app_json_projects(app), **used["projects"]}
    out: list[dict] = []
    data = app.get("data")
    errs = validate_data(data)
    store = data.get("store") if isinstance(data, dict) and not errs else None

    if data is None:
        seen = "・".join(x for x, hits in (("Supabase", sb), ("Firestore", fs)) if hits) or "なし"
        out.append(_f("DB1", "db-undeclared", "高", APP_JSON, 0,
                      "データの置き場所（Firestore／Supabase）の宣言が app.json に無い",
                      f"コードを読んで{RULE_NAME}の条件 1〜3 を確かめ、{DECLARE_HINT}（コードから見つかった使用：{seen}）", "data"))
    elif errs:
        out.append(_f("DB1", "db-declaration-invalid", "高", APP_JSON, 0,
                      "データの置き場所の宣言（app.json の data）の形が正しくない：" + "／".join(errs)[:300], DECLARE_HINT, "data"))

    # DB2：宣言とコードの食い違い（宣言が無いときは DB1 だけにする。両方を使っているのは宣言に関係なく出す）
    no_direct = ("Firestore のアプリは Supabase に直接つながない（接続情報も持たない）。マスタが要るときは、管理者の同期ジョブが "
                 f"Firestore に写した写しを読む（自分で写さない・写しを書き換えない）。{RULE_NAME}の条件 1〜3 に当てはまると考えるなら、"
                 "管理者に相談する")
    if sb and fs:
        out.append(_f("DB2", "db-both", "高", fs[0]["path"], fs[0]["line"],
                      f"1 つのアプリで Supabase と Firestore の両方を使っている（Supabase：{_where(sb, 2)}／Firestore：{_where(fs, 2)}）",
                      "1 つのアプリのデータを Firestore と Supabase の両方に分けて置かない。" + no_direct
                      + "。移行中のアプリ・同期ジョブは、管理者が承認を登録する", "both"))
    elif store == "firestore" and sb:
        out.append(_f("DB2", "db-mismatch", "高", sb[0]["path"], sb[0]["line"],
                      f"firestore と宣言しているが、Supabase につなぐコード・接続情報がある（{_where(sb)}）", no_direct, "firestore/supabase"))
    elif store == "supabase" and fs:
        out.append(_f("DB2", "db-mismatch", "高", fs[0]["path"], fs[0]["line"],
                      f"supabase と宣言しているが、Firestore を使うコードがある（{_where(fs)}）",
                      "app.json の data を、実際に使っている置き場所に合わせる（または、コードを宣言に合わせる）", "supabase/firestore"))
    elif store == "none" and (sb or fs):
        hits, label = (sb, "Supabase") if sb else (fs, "Firestore")
        out.append(_f("DB2", "db-mismatch", "高", hits[0]["path"], hits[0]["line"],
                      f"DB を使わない（none）と宣言しているが、{label} を使うコードがある（{_where(hits)}）",
                      "app.json の data を、実際に使っている置き場所に合わせる", f"none/{label.lower()}"))
    elif store in ("firestore", "supabase") and not (sb if store == "supabase" else fs):
        out.append(_f("C", "db-declared-unused", "低", APP_JSON, 0,
                      f"{STORE_LABEL[store]} と宣言しているが、使っているコードが見つからない（検査が見落とす書き方のこともある）",
                      "DB を使わないアプリなら data.store を none にする。使っているなら対応は不要", store))

    # DB3：Supabase に置くには管理者の承認が要る／つなぎ先は管理者が登録したプロジェクトだけ（どちらも、あれば受付が外す）
    if store == "supabase":
        out.append(_f("DB3", "db-supabase-needs-approval", "高", APP_JSON, 0,
                      "supabase と宣言している（Supabase に置けるのは、管理者が承認したアプリだけ）",
                      f"{RULE_NAME}の条件 1〜3 のどれにも当てはまらなければ Firestore に置く。当てはまるなら、根拠を添えて管理者に承認を頼む"
                      "（管理者が kdeploy approve-supabase で登録する。承認済みなら受付は止めない）", "supabase"))
    for ref in sorted(projects):
        h = projects[ref]
        out.append(_f("DB3", "db-supabase-project", "高", h["path"], h["line"],
                      f"Supabase のプロジェクト {ref} につないでいる（つなげるのは、管理者が受付に登録したプロジェクトだけ）",
                      "Supabase の DB は増やさない決まり。新しいプロジェクトを作らず、管理者が登録したプロジェクトを使う"
                      "（登録は管理者が kdeploy supabase-project で行う。登録済みなら受付は止めない）", ref))
    if not projects and (store == "supabase" or sb):
        out.append(_f("C", "db-supabase-project-unknown", "低", APP_JSON, 0,
                      "つなぎ先の Supabase のプロジェクトを、コードと app.json から確かめられない（Secret から渡している場合など）",
                      "管理者が登録したプロジェクトにつないでいることを、利用者が確かめる", "project"))

    out += strong_secret_findings(root, names, app, source_dir, skip, uses_supabase=bool(sb) or store == "supabase")
    return out


def summary(root: Path, names: list[str] | None = None) -> dict:
    """手元の確認用：宣言・見つけた使用箇所・つなぎ先のプロジェクト・指摘"""
    root = Path(root)
    app = load_app(root) or {}
    names = list_names(root) if names is None else list(names)
    source_dir = app.get("source_dir") if isinstance(app.get("source_dir"), str) else "."
    used = detect(root, names, source_dir)
    return {"data": app.get("data"), "supabase": used["supabase"] + app_json_uses_supabase(app), "firestore": used["firestore"],
            "projects": sorted({**app_json_projects(app), **used["projects"]}), "findings": findings(root, names)}


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    s = summary(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
    print(json.dumps(s, ensure_ascii=False, indent=1))
