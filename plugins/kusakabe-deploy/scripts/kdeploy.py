"""kusakabe-deploy：デプロイ受付への送信（Python 標準ライブラリだけ・Windows）

  py -3 kdeploy.py login                      Microsoft 365 でサインイン（デバイスコード方式。表示されたコードを
                                              https://microsoft.com/devicelogin に入れる。QR コードの画面を通らない）
  py -3 kdeploy.py login --browser [--account …] [--inprivate]   ブラウザを開く方式（認可コード＋PKCE）
  py -3 kdeploy.py whoami                     サインインしている人
  py -3 kdeploy.py init --name app-xxx [--dir .] [--target prod] [--source-dir .]   名前の予約と .kusakabe/app.json の作成
  py -3 kdeploy.py preview [--dir .] [--port 8080]   app.json の preview どおりに手元で起動する（Cloud Run には触れない）
  py -3 kdeploy.py preview --ok [--dir .]     利用者が画面を確かめて OK を出したことを記録する（deploy の前に必要）
  py -3 kdeploy.py preview --stop [--dir .]   手元で起動したアプリを止める
  py -3 kdeploy.py deploy [--dir .] [--no-wait] [--overwrite] [--skip-preview "理由"]   ソースを送ってデプロイを依頼し、結果が出るまで待つ
  py -3 kdeploy.py status <デプロイ ID> [--dir .]   状態の確認
  py -3 kdeploy.py files [--dir .]             送るファイルの一覧だけを表示（送らない）
  py -3 kdeploy.py pull [--dir .] [--name app-xxx]   GitHub の最新の版を取り込む（空のフォルダならそこに展開、
                                              作業中のフォルダなら .kusakabe/incoming/<版>/ に置いて違いを表示）
  py -3 kdeploy.py merged [--dir .] [--yes]    取り込んだ版と自分の変更を合わせ終えたことを記録する
  py -3 kdeploy.py emergency on --reason "…" [--hours 24]   （管理者）緊急モードを始める（GitHub が止まったときだけ）
  py -3 kdeploy.py emergency off|status        （管理者）緊急モードを終える／状態と、まだ GitHub に戻していない版を見る
  py -3 kdeploy.py bcp-replay [--name app-xxx] [--merge]   （管理者）緊急モードで出した版を bcp/日付 ブランチに記録し、PR を作る
  py -3 kdeploy.py approve-secret --name app-xxx --secret <Secret 名> --reason "…" [--revoke]   （管理者）アプリが新しく使う Secret を承認する
  py -3 kdeploy.py data [--dir .]              データの置き場所の宣言（app.json の data）と、コードから見つけた使用箇所・指摘を表示
  py -3 kdeploy.py data --store firestore|supabase|none [--note "根拠"] [--dir .]   宣言を app.json に書く
  py -3 kdeploy.py approve-supabase --name app-xxx --condition 1|2|3 --reason "…"   （管理者）データを Supabase に置くことを承認する
  py -3 kdeploy.py approve-supabase --name app-xxx --type sync|migrating --reason "…" [--days 180]   （管理者）同期ジョブ／移行中の承認
  py -3 kdeploy.py approve-supabase --name app-xxx --revoke                          （管理者）承認を取り消す
  py -3 kdeploy.py supabase-project [--ref <プロジェクトの ref> --name "呼び名"] [--remove]   （管理者）つなげる Supabase のプロジェクトの一覧・登録・取り外し

データの置き場所（2026-11-25／基準の変更 2026-11-27）：アプリのデータは、組織のルール「データの置き場所」の条件 1〜3 のどれかに
当てはまるアプリだけ Supabase、どれにも当てはまらなければ Firestore に置く。app.json の data には実際の置き場所だけを書く
（条件の番号は書かない）。Supabase に置けるのは、管理者が承認したアプリだけ（approve-supabase。承認は受付の台帳にあり、
自分で書いた宣言だけでは通らない）。Firestore のアプリは Supabase に直接つながない（マスタは、管理者の同期ジョブが Firestore に
写した写しを読む）。つなげる Supabase のプロジェクトは、管理者が登録したものだけ（supabase-project）。
受付は、宣言とコードの整合・承認・つなぎ先・強い鍵の置き方を検査する（DB1〜DB4）。
検出の中身は data_store.py（kdeploy.py と同じフォルダ。正本は受付の checker/）。

Secret の承認（2026-11-10）：app.json の secrets に書いた Secret のうち、そのアプリがまだ読めないものは、管理者の承認が無いと受付が 400 で止める
（受付を使える人が、ほかのアプリの Secret を自分のアプリに割り当てて読むのを防ぐ）。既に読める Secret はそのまま通る。

緊急モード（2026-11-01）：GitHub が止まっている間、管理者の承認（期限つき）で GitHub への記録を後回しにし、検査 → 反映だけを通す。
ソースは受付が保管し、復旧後に bcp-replay で main に戻す。戻るまでは、そのアプリの通常のデプロイは止まる。

上書き防止（2026-11-01）：前回 GitHub に記録された版を .kusakabe/state.json に残して送り、受付は main の先頭と違えば止める
（ほかの人が先に更新した版を、古い版から作ったソースで消さない）。止められたら pull → 合わせる → merged → deploy。

画面の事前確認（2026-11-02）：Cloud Run への反映は数分かかるので、直すたびに出さず、手元で起動した画面を利用者が確かめてから出す。
preview --ok で、確かめたときのファイルの指紋を .kusakabe/state.json に残し、deploy は今のファイルと指紋が同じときだけ送る
（確かめた後に直したら確かめ直す）。画面のない内部 API（auth: iam）は対象外。画面に関係しない変更だけのときは --skip-preview "理由"。
確かめたか・省略した理由は GitHub の記録（コミットのメッセージ）に残る。PC 側の確認なので、すり抜けを防ぐ仕組みではない。

終了コード：0 成功／2 検査で止めた・確認に失敗／3 ほかの人の更新を先に取り込む必要がある／4 画面の確認が済んでいない／1 そのほかの失敗
更新用のトークンは Windows の DPAPI で暗号化して %LOCALAPPDATA%\\kusakabe-deploy\\token.bin に置く（ほかの PC・ほかの人では読めない）。
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import http.server
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

GATEWAY = os.environ.get("KUSAKABE_GATEWAY", "https://deploy-gateway-276054565253.asia-northeast1.run.app")
TENANT = "b825147d-5f85-4b12-bda8-8e3108196121"
CLIENT_ID = "fabe1e6f-4a8a-4f4a-a9b1-6a11d9785d31"
SCOPE = f"api://{CLIENT_ID}/deploy offline_access openid profile"
AUTH = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0"
STORE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "kusakabe-deploy"
MAX_BYTES = 50 * 1024 * 1024
TERMINAL = {"succeeded", "blocked", "probe_failed", "failed", "error"}
MAX_EXTRACT = 200 * 1024 * 1024   # pull で展開する合計の上限
MAX_FILES = 5000
EXCLUDE = re.compile(
    r"(^|/)(\.git|node_modules|__pycache__|\.venv|venv|\.pytest_cache)(/|$)"
    r"|(^|/)\.env($|\.(?!example$|sample$|template$))"
    r"|\.(pem|key|p12|pfx|keystore|jks|log|pyc)$|(^|/)id_(rsa|ed25519)"
    r"|(^|/)\.claude/(settings\.local\.json|worktrees/)|(^|/)key\.json$|(^|/)\.deploy_setup_done$|(^|/)\.clasprc\.json$"
    r"|^\.kusakabe/(state\.json$|state\.json\.[^/]*\.tmp$|incoming/)", re.I)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# ------------------------------------------------------------------ DPAPI
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    src, dst = _Blob(len(data), buf), _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(src), None, None, None, None, 0x01, ctypes.byref(dst))  # CRYPTPROTECT_UI_FORBIDDEN
    if not ok:
        raise OSError("DPAPI で暗号化・復号できません")
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        kernel32.LocalFree(dst.pbData)


def _save_refresh(token: str) -> None:
    STORE.mkdir(parents=True, exist_ok=True)
    (STORE / "token.bin").write_bytes(_dpapi(token.encode("utf-8"), True))


def _load_refresh() -> str | None:
    p = STORE / "token.bin"
    if not p.exists():
        return None
    try:
        return _dpapi(p.read_bytes(), False).decode("utf-8")
    except OSError:
        return None


# ------------------------------------------------------------------ サインイン（認可コード＋PKCE）
def _post_form(url: str, data: dict) -> dict:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        raise SystemExit(f"サインインに失敗しました（{e.code}）：{body[:300]}")


def _open_browser(url: str, inprivate: bool) -> None:
    """InPrivate を選んだときは Edge の InPrivate ウィンドウで開く（普段のアカウントで自動サインインさせない）"""
    if inprivate:
        for exe in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
            if Path(exe).exists():
                subprocess.Popen([exe, "-inprivate", url])
                return
        print("Edge が見つからないので、既定のブラウザで開きます")
    webbrowser.open(url)


def login_device() -> str:
    """デバイスコード方式（既定）：表示されたコードを https://microsoft.com/devicelogin に入れてサインインする。
    アプリがブラウザを開かないので、QR コードの認証画面で止まる問題（この PC の環境で発生）を避けられる"""
    dc = _post_form(f"{AUTH}/devicecode", {"client_id": CLIENT_ID, "scope": SCOPE})
    print("\n  1. ブラウザ（スマートフォンでも可）で " + dc["verification_uri"] + " を開く")
    print("  2. コード  " + dc["user_code"] + "  を入れる")
    print("  3. デプロイに使うアカウントでサインインし、承諾する\n")
    deadline = time.time() + int(dc.get("expires_in", 900))
    interval = int(dc.get("interval", 5))
    while time.time() < deadline:
        time.sleep(interval)
        req = urllib.request.Request(f"{AUTH}/token", method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"},
                                     data=urllib.parse.urlencode({"client_id": CLIENT_ID, "device_code": dc["device_code"],
                                                                  "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}).encode())
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                tok = json.loads(r.read())
        except urllib.error.HTTPError as e:
            err = json.loads(e.read() or b"{}")
            code = err.get("error", "")
            if code == "authorization_pending":
                continue
            if code == "slow_down":
                interval += 5
                continue
            if code in ("invalid_client", "unauthorized_client") or "AADSTS7000218" in err.get("error_description", ""):
                raise SystemExit("デバイスコード方式が許可されていません。Entra のアプリ「デプロイ受付」の［認証］→［パブリック クライアント フローを許可する］を「はい」にしてください")
            raise SystemExit(f"サインインできませんでした：{err.get('error_description', code)[:300]}")
        if tok.get("refresh_token"):
            _save_refresh(tok["refresh_token"])
        return tok["access_token"]
    raise SystemExit("時間切れです。もう一度 login してください")


def login(account: str = "", inprivate: bool = False) -> str:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    got: dict = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            got.update({k: v[0] for k, v in q.items()})
            ok = "code" in got and got.get("state") == state
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = "サインインしました。この画面を閉じて Claude Code に戻ってください。" if ok else "サインインできませんでした。Claude Code の表示を確認してください。"
            self.wfile.write(f"<!doctype html><meta charset=utf-8><p style='font:16px sans-serif;margin:40px'>{msg}</p>".encode())

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    redirect = f"http://localhost:{srv.server_port}"
    params = {"client_id": CLIENT_ID, "response_type": "code", "redirect_uri": redirect, "response_mode": "query",
              "scope": SCOPE, "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
              "prompt": "select_account"}
    if account:
        params.update(login_hint=account, prompt="login")
    url = f"{AUTH}/authorize?" + urllib.parse.urlencode(params)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    print(f"ブラウザで Microsoft 365 の確認画面を開きます（{account or 'デプロイに使うアカウント'}でサインインしてください）...")
    _open_browser(url, inprivate)
    t.join(timeout=300)
    srv.server_close()
    if got.get("state") != state or "code" not in got:
        raise SystemExit("サインインできませんでした：" + got.get("error_description", "時間切れか、取り消されました")[:300])
    tok = _post_form(f"{AUTH}/token", {"client_id": CLIENT_ID, "grant_type": "authorization_code", "code": got["code"],
                                       "redirect_uri": redirect, "code_verifier": verifier, "scope": SCOPE})
    if tok.get("refresh_token"):
        _save_refresh(tok["refresh_token"])
    return tok["access_token"]


_access: dict = {"token": "", "exp": 0.0}


def access_token() -> str:
    if _access["token"] and _access["exp"] - time.time() > 120:
        return _access["token"]
    rt = _load_refresh()
    tok = None
    if rt:
        req = urllib.request.Request(f"{AUTH}/token", method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"},
                                     data=urllib.parse.urlencode({"client_id": CLIENT_ID, "grant_type": "refresh_token",
                                                                  "refresh_token": rt, "scope": SCOPE}).encode())
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                tok = json.loads(r.read())
        except urllib.error.HTTPError:
            tok = None
    if tok:
        if tok.get("refresh_token"):
            _save_refresh(tok["refresh_token"])
        _access.update(token=tok["access_token"], exp=time.time() + int(tok.get("expires_in", 3600)))
        return _access["token"]
    t = login_device()
    _access.update(token=t, exp=time.time() + 3000)
    return t


# ------------------------------------------------------------------ 受付への問い合わせ
class ApiError(SystemExit):
    """受付のエラー応答。表示は従来どおりで、呼び出し側は status・detail で分けられる。
    HTTP のコードを self.code に入れない（SystemExit の code は終了時に表示する文で、数値で上書きすると
    エラーの内容が表示されず、終了コードが 400 などになる。2026-11-11 に R1 の本番確認で発覚）"""
    def __init__(self, status: int, detail):
        super().__init__(f"受付がエラーを返しました（{status}）：{json.dumps(detail, ensure_ascii=False)[:1500]}")
        self.status, self.detail = status, detail


def api(method: str, path: str, body: dict | None = None, timeout: int = 60) -> dict:
    req = urllib.request.Request(GATEWAY + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {access_token()}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        txt = e.read().decode("utf-8", "replace")
        try:
            detail = json.loads(txt).get("detail", txt)
        except json.JSONDecodeError:
            detail = txt
        raise ApiError(e.code, detail)


# ------------------------------------------------------------------ 送るファイル
def list_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, check=True).stdout.decode("utf-8")
        names = [n for n in out.split("\0") if n]
    except (OSError, subprocess.CalledProcessError):
        names = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    if (root / ".kusakabe" / "app.json").exists() and ".kusakabe/app.json" not in names:
        names.append(".kusakabe/app.json")
    return sorted(n for n in set(names) if not EXCLUDE.search(n) and (root / n).is_file())


def make_tar(root: Path, names: list[str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for n in names:
            tf.add(str(root / n), arcname=n, recursive=False)
    return buf.getvalue()


# ------------------------------------------------------------------ もとにした版の記録（.kusakabe/state.json）
def load_state(root: Path) -> dict:
    """読めないときは少し待って読み直す（ほかの kdeploy が書き換えている途中のことがある。読めないまま {} を返して
    save_state で書き戻すと、もとにした版などの記録が消える）"""
    p = root / ".kusakabe" / "state.json"
    for i in range(10):
        if not p.exists():
            return {}
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            time.sleep(0.1 * (i + 1))
    raise SystemExit(f"{p} を読めません。ほかの kdeploy が動いていないか確かめてください")


def save_state(root: Path, **upd) -> dict:
    """この PC のこのフォルダだけの記録（受付には送らない。.kusakabe/.gitignore で git にも入れない）。
    一時ファイルに書いてから置き換える（書いている途中の中身をほかの kdeploy に読ませない）"""
    d = root / ".kusakabe"
    d.mkdir(parents=True, exist_ok=True)
    if not (d / ".gitignore").exists():
        (d / ".gitignore").write_text("state.json\nstate.json.*.tmp\nincoming/\n", encoding="utf-8")
    st = {**load_state(root), **upd, "updated": time.strftime("%Y-%m-%dT%H:%M:%S")}
    tmp = d / f"state.json.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for i in range(10):
        try:
            os.replace(tmp, d / "state.json")
            break
        except PermissionError:   # Windows ではほかが開いている間は置き換えられない
            time.sleep(0.1 * (i + 1))
    else:
        tmp.unlink(missing_ok=True)
        raise SystemExit(f"{d / 'state.json'} を書き換えられません。ほかの kdeploy が動いていないか確かめてください")
    return st


DEPLOY_MARK = ".claude/.last-deploy-sha"
# 「すべてコミット済みか」の判定で数えない記録用のファイル（フックや kdeploy 自身が書き換え、未コミットのまま残りやすい）
BOOKKEEPING = {DEPLOY_MARK, ".kusakabe/.gitignore"}


def committed_head(root: Path, names: list[str]) -> str:
    """送るファイルがすべてコミット済み（未コミットの変更・未追跡のファイルが無い）なら、その版（HEAD）を返す。
    そうでなければ ""。git でないフォルダも ""（送った中身がどの版か言えないため）"""
    try:
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, check=True).stdout.decode("utf-8").strip()
        out = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "-z", "--untracked-files=all"],
                             capture_output=True, check=True).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        return ""
    sent, parts, i = set(names), out.split("\0"), 0
    while i < len(parts):
        e = parts[i]
        i += 1
        if len(e) < 4:
            continue
        if e[0] in "RC":   # 名前の変更・複製は、次の項目が元の名前
            i += 1
        if e[3:] in sent and e[3:] not in BOOKKEEPING:
            return ""
    return head


def mark_deployed(root: Path, head: str) -> None:
    """自動デプロイのフック（~/.claude/hooks/auto-deploy.sh）が見る記録 .claude/.last-deploy-sha を、出した版にする。
    これが古いままだと、そのフォルダのセッションがターンを終えたときに、フックが deploy.sh で同じ中身をもう一度出す
    （2026-11-16、app-attendance-mail の 00010-zej）。deploy.sh の無いフォルダはフックの対象外なので書かない"""
    if not head or not (root / "deploy.sh").is_file():
        return
    try:
        (root / ".claude").mkdir(exist_ok=True)
        (root / DEPLOY_MARK).write_text(head + "\n", encoding="utf-8")
    except OSError:
        pass


def record_commit(root: Path, app_id: str, d: dict) -> None:
    """GitHub に記録された版を、このフォルダの「もとにした版」にする（反映の成否に関係なく main はこの版になっている）"""
    sha = d.get("commit_sha") or ""
    if sha and d.get("app_id") == app_id and load_state(root).get("base_commit") != sha:
        save_state(root, app_id=app_id, base_commit=sha, pending_deployment="")


# ------------------------------------------------------------------ 最新の版の取り込み
def safe_members(data: bytes) -> dict[str, bytes]:
    """受付から受け取った tar.gz を展開する（フォルダの外へ出るパス・リンク・ドライブ名は無視。合計と件数に上限）"""
    out, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf:
            if len(out) >= MAX_FILES:
                raise SystemExit(f"ファイルが多すぎます（{MAX_FILES} 件まで）")
            total += max(m.size, 0)
            if total > MAX_EXTRACT:
                raise SystemExit(f"展開後のソースが大きすぎます（{MAX_EXTRACT // 1024 // 1024} MB まで）")
            name = m.name.replace("\\", "/")
            while name.startswith("./"):
                name = name[2:]
            parts = name.split("/")
            if not m.isfile() or not name or name.startswith("/") or ":" in name or any(x in ("", ".", "..") for x in parts):
                continue
            f = tf.extractfile(m)
            if f:
                out[name] = f.read()
    return out


def write_files(dest: Path, files: dict[str, bytes]) -> None:
    base = dest.resolve()
    for name, data in files.items():
        p = (base / name).resolve()
        if base not in p.parents:
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def compare(root: Path, latest: dict[str, bytes]) -> tuple[list[str], list[str], list[str]]:
    """（最新の版にだけある, 両方にあって中身が違う, このフォルダにだけある）"""
    local = set(list_files(root))
    only_latest = sorted(n for n in latest if n not in local)
    changed = sorted(n for n in latest if n in local and (root / n).read_bytes() != latest[n])
    only_local = sorted(n for n in local if n not in latest)
    return only_latest, changed, only_local


def _print_list(title: str, names: list[str], limit: int = 40) -> None:
    if names:
        print(f"  {title}（{len(names)} 件）")
        for n in names[:limit]:
            print(f"    {n}")
        if len(names) > limit:
            print(f"    … ほか {len(names) - limit} 件")


# ------------------------------------------------------------------ コマンド
def cmd_init(a) -> int:
    root = Path(a.dir).resolve()
    r = api("POST", "/v1/names", {"name": a.name})
    if not r.get("ok"):
        print("この名前は使えません：" + "／".join(r.get("errors", [])))
        if r.get("suggestions"):
            print("候補：" + "、".join(r["suggestions"]))
        return 1
    p = root / ".kusakabe" / "app.json"
    if p.exists():
        cfg = json.loads(p.read_text(encoding="utf-8"))
        cfg["app_id"] = a.name
        cfg["category"] = a.name.split("-", 1)[0]
    else:
        cfg = {"app_id": a.name, "category": a.name.split("-", 1)[0], "target": a.target, "source_dir": a.source_dir,
               "auth": "m365", "cloudrun": {"memory": "512Mi", "cpu": "1", "concurrency": 40, "max_instances": 2, "timeout": 120},
               "env": {}, "secrets": {}, "probe": {"redirect": ["/"], "unauthorized": []}}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"名前 {a.name} を予約しました（{'以前から予約済み' if r.get('already') else '新規'}）。設定：{p}")
    if "data" not in cfg:
        print("データの置き場所（Firestore／Supabase／DB を使わない）の宣言がまだありません。コードを読んで、組織のルール「データの置き場所」の条件 1〜3 を確かめ、"
              "kdeploy data --store … で app.json に書いてください（init は既定の値を入れません）")
    return 0


def cmd_files(a) -> int:
    root = Path(a.dir).resolve()
    names = list_files(root)
    for n in names:
        print(n)
    print(f"--- {len(names)} 件・{len(make_tar(root, names)) // 1024} KB（圧縮後）")
    return 0


# ------------------------------------------------------------------ 画面の事前確認（手元で起動して確かめてから出す）
def source_fingerprint(root: Path) -> str:
    """送るファイル（名前と中身）の指紋。確かめた画面と送るソースが同じかを見る
    （.kusakabe/.gitignore は記録のたびに kdeploy が作るので入れない）"""
    h = hashlib.sha256()
    for n in list_files(root):
        if n == ".kusakabe/.gitignore":
            continue
        h.update(n.encode("utf-8") + b"\0")
        h.update(hashlib.sha256((root / n).read_bytes()).digest())
    return h.hexdigest()


def _port_busy(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _kill_tree(pid: int) -> None:
    """起動したアプリを子プロセスごと止める（uvicorn --reload などは子を作るため）"""
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    else:
        try:
            os.kill(pid, 15)
        except OSError:
            pass


def preview_check(cfg: dict, st: dict, fp: str, skip_reason: str) -> tuple[str, str]:
    """deploy の前の確認。（受付に送る記録, 止める理由）を返す。止める理由が空なら送ってよい"""
    if skip_reason.strip():
        return "skipped:" + " ".join(skip_reason.split())[:180], ""
    if cfg.get("auth") == "iam":
        return "skipped:画面のない内部 API（auth: iam）", ""
    if not isinstance(cfg.get("preview"), dict):
        return "", ("app.json に preview（手元で起動する方法）がありません。preview を書いて kdeploy preview で画面を確かめ、"
                    "利用者の OK を受けて kdeploy preview --ok を実行してから送ってください。画面に関係しない変更だけのときは "
                    '--skip-preview "理由" を付けます')
    if not st.get("preview_ok"):
        return "", "画面の確認が済んでいません。kdeploy preview で起動して利用者に確かめてもらい、OK を受けて kdeploy preview --ok を実行してください"
    if st["preview_ok"] != fp:
        return "", "画面を確かめた後にファイルが変わっています。kdeploy preview で確かめ直し、OK を受けて kdeploy preview --ok を実行してください"
    return "confirmed:" + fp, ""


def cmd_preview(a) -> int:
    root = Path(a.dir).resolve()
    cfgp = root / ".kusakabe" / "app.json"
    if not cfgp.exists():
        raise SystemExit(".kusakabe/app.json がありません。先に init で名前を予約してください")
    cfg = json.loads(cfgp.read_text(encoding="utf-8"))
    st = load_state(root)
    if a.stop:
        pid = st.get("preview_pid")
        save_state(root, preview_pid=0)   # 先に消す（起動した側はこれを見て記録に触らずに終わる）
        if pid:
            _kill_tree(int(pid))
        print("手元のアプリを止めました" if pid else "止めるものはありません")
        return 0
    fp = source_fingerprint(root)
    if a.ok:
        if not st.get("preview_started"):
            raise SystemExit("まだ kdeploy preview で起動していません")
        if st["preview_started"] != fp:
            print("画面を開いた後にファイルが変わっています。kdeploy preview を起動し直して確かめ直してください"
                  "（アプリが動かすたびに書き換わるファイルがあれば .gitignore に入れる）")
            return 4
        save_state(root, preview_ok=fp, preview_ok_at=time.strftime("%Y-%m-%dT%H:%M:%S"))
        print(f"画面の確認を記録しました（指紋 {fp[:12]}）。このまま kdeploy deploy で送れます")
        return 0
    pv = cfg.get("preview")
    if not isinstance(pv, dict) or not pv.get("command"):
        raise SystemExit('app.json に preview がありません。例：'
                         '"preview": {"command": ["py", "-3", "main.py"], "cwd": "cloudrun", "port": 8080, "path": "/", '
                         '"env": {"APP_ENV": "local", "DEV_LOGIN_EMAIL": "自分のアドレス"}}')
    port = int(a.port or pv.get("port") or 8080)
    if _port_busy(port):
        raise SystemExit(f"ポート {port} は使われています。前に起動したものなら kdeploy preview --stop で止めるか、--port で別の番号を指定してください")
    cwd = (root / (pv.get("cwd") or cfg.get("source_dir") or ".")).resolve()
    if root != cwd and root not in cwd.parents:
        raise SystemExit("preview.cwd はプロジェクトの中にしてください")
    env = {k: v for k, v in os.environ.items() if k not in ("K_SERVICE", "K_REVISION", "K_CONFIGURATION")}
    env.update({k: str(v) for k, v in (pv.get("env") or {}).items()})
    env["PORT"] = str(port)
    env.setdefault("PYTHONUTF8", "1")
    cmd = [str(c).replace("{port}", str(port)) for c in pv["command"]]
    if os.name == "nt" and cmd[0].lower() in ("python", "python3"):   # Windows の python はストアへの転送用（終了コード 49）
        cmd = ["py", "-3"] + cmd[1:]
    proc = subprocess.Popen(cmd, cwd=str(cwd), env=env)
    save_state(root, preview_started=fp, preview_ok="", preview_pid=proc.pid)
    url = f"http://localhost:{port}{pv.get('path') or '/'}"
    for _ in range(int(a.wait * 2)):
        if proc.poll() is not None:
            if load_state(root).get("preview_pid") != proc.pid:   # 起動を待つ間に preview --stop で止められた
                return 0
            print(f"アプリが起動しませんでした（終了コード {proc.returncode}）。上の表示を確かめてください")
            save_state(root, preview_pid=0)
            return 1
        if _port_busy(port):
            break
        time.sleep(0.5)
    else:
        print(f"{a.wait} 秒待っても応答がありません。起動の表示を確かめてください（起動は続けています）")
    print(f"\n画面：{url}\n確かめて OK なら kdeploy preview --ok、止めるときは Ctrl+C か kdeploy preview --stop\n", flush=True)
    try:
        rc = proc.wait()
        return 0 if load_state(root).get("preview_pid") != proc.pid else rc   # preview --stop で止めたときは正常終了
    except KeyboardInterrupt:
        _kill_tree(proc.pid)
        return 0
    finally:
        if load_state(root).get("preview_pid") == proc.pid:
            save_state(root, preview_pid=0)


def show(d: dict) -> None:
    print(f"\n状態：{d.get('status')}　{d.get('message', '')}")
    for f in d.get("blocking") or []:
        loc = f"{f.get('path', '')}{':' + str(f['line']) if f.get('line') else ''}"
        print(f"  [止める {f.get('id')}] {loc}\n      {f.get('title')}\n      → {f.get('fix')}\n      指紋 {f.get('fingerprint', '')}")
    if d.get("warnings"):
        print(f"  注意 {len(d['warnings'])} 件：")
        for f in d["warnings"][:15]:
            print(f"    [{f.get('id')}・{f.get('severity')}] {f.get('path', '')}{':' + str(f['line']) if f.get('line') else ''} {f.get('title')}")
    if d.get("commit"):
        print(f"  GitHub の記録：{d['commit']}")
    elif d.get("bcp"):
        print("  GitHub の記録：緊急モードのため後回し（復旧後に管理者が bcp ブランチで記録します）")
    if d.get("url"):
        print(f"  URL：{d['url']}")
    print(f"  デプロイ ID：{d.get('deployment_id')}")


STATUS_TIMEOUT = 180       # 状態の問い合わせ 1 回の待ち時間（受付はこの中で GitHub への記録やビルドの依頼まで進めることがある）
WAIT_LIMIT = 20 * 60       # 応答が返らないまま待つ合計の上限


def wait(dep_id: str, sleep=time.sleep, clock=time.monotonic, on_commit=None) -> int:
    """結果が出るまで状態を問い合わせる。通信のタイムアウト・切断では終わらず問い合わせ直す（受付側の処理は続いているため）。
    GitHub に記録されたら on_commit(状態) を呼ぶ（もとにした版の記録に使う）"""
    last = ""
    stalled_since = None
    while True:
        try:
            d = api("GET", f"/v1/deployments/{dep_id}", timeout=STATUS_TIMEOUT)
            stalled_since = None
        except (TimeoutError, urllib.error.URLError, ConnectionError) as e:   # 受付のエラー応答（HTTPError）は api() が SystemExit にする
            stalled_since = stalled_since or clock()
            if clock() - stalled_since > WAIT_LIMIT:
                print(f"  受付から {WAIT_LIMIT // 60} 分応答がありません。あとで kdeploy status {dep_id} で結果を確かめてください")
                return 1
            print(f"  … 受付が処理中です（応答待ち：{getattr(e, 'reason', e)}）。問い合わせ直します")
            sleep(5)
            continue
        if d.get("status") != last:
            print(f"  … {d.get('status')}　{d.get('message', '')}")
            last = d.get("status")
        if on_commit and d.get("commit_sha"):
            on_commit(d)
        if d.get("status") in TERMINAL:
            show(d)
            return 0 if d["status"] == "succeeded" else (2 if d["status"] in ("blocked", "probe_failed") else 1)
        time.sleep(5)


def cmd_deploy(a) -> int:
    root = Path(a.dir).resolve()
    cfgp = root / ".kusakabe" / "app.json"
    if not cfgp.exists():
        raise SystemExit(".kusakabe/app.json がありません。先に init で名前を予約してください")
    cfg = json.loads(cfgp.read_text(encoding="utf-8"))
    st = load_state(root)
    if st.get("incoming"):
        raise SystemExit(f"取り込んだ最新の版（{st['incoming'][:7]}）をまだ合わせていません。.kusakabe/incoming/ の内容と"
                         "自分の変更を合わせてから kdeploy merged を実行し、送り直してください")
    base = st.get("base_commit", "") if st.get("app_id") in (None, "", cfg["app_id"]) else ""
    preview, why = preview_check(cfg, st, source_fingerprint(root), a.skip_preview)
    if why:
        print("送りませんでした：" + why)
        return 4
    names = list_files(root)
    head = committed_head(root, names)   # 送る時点で決める（待っている間にファイルが変わることがある）
    data = make_tar(root, names)
    if len(data) > MAX_BYTES:
        raise SystemExit(f"ソースが大きすぎます（{len(data) // 1024 // 1024} MB）。大きなファイルを .gitignore に入れてください")
    notes = data_notes(root, names)
    if notes:   # 予告だけ（止めるか、猶予の間は注意にするかは受付が決める）
        print("データの置き場所（Firestore／Supabase）について、受付の検査で次の指摘が出る見込みです（kdeploy data で確かめられます）：")
        _print_data_notes(notes)
    print(f"{cfg['app_id']} を送ります（{len(names)} ファイル・{len(data) // 1024} KB・先：{cfg.get('target')}・"
          f"もとにした版：{base[:7] or '記録なし'}{'・上書きを指定' if a.overwrite else ''}）")
    up = api("POST", "/v1/uploads")
    req = urllib.request.Request(up["url"], data=data, method="PUT", headers={"Content-Type": up.get("content_type", "application/gzip")})
    with urllib.request.urlopen(req, timeout=300) as r:
        if r.status not in (200, 201):
            raise SystemExit(f"アップロードに失敗しました（{r.status}）")
    try:
        dep = api("POST", "/v1/deployments", {"app_id": cfg["app_id"], "upload_id": up["upload_id"],
                                              "base_commit": base, "overwrite": bool(a.overwrite), "preview": preview})
    except ApiError as e:
        if e.status == 409 and isinstance(e.detail, dict) and e.detail.get("code") in ("base_conflict", "bcp_conflict", "bcp_unsettled"):
            print("送りませんでした：" + "／".join(e.detail.get("errors", [])))
            return 3
        raise
    print(f"受付が受け付けました：{dep['deployment_id']}")
    save_state(root, app_id=cfg["app_id"], pending_deployment=dep["deployment_id"])
    if a.no_wait:
        return 0
    rc = wait(dep["deployment_id"], on_commit=lambda d: record_commit(root, cfg["app_id"], d))
    if rc == 0:
        mark_deployed(root, head)
    return rc


# ------------------------------------------------------------------ データの置き場所（Firestore／Supabase）の宣言
def _data_module():
    """検出の中身（data_store.py）。配布したプラグインでは kdeploy.py と同じフォルダ、受付のリポジトリでは checker/ にある。
    無いとき（古い配り方）は None（宣言の確認を飛ばすだけで、送るのは止めない）"""
    here = Path(__file__).resolve().parent
    for d in (here, here.parent / "checker"):
        if (d / "data_store.py").is_file():
            if str(d) not in sys.path:
                sys.path.insert(0, str(d))
            try:
                import data_store
                return data_store
            except ImportError:
                return None
    return None


def data_notes(root: Path, names: list[str]) -> list[dict]:
    """送る前の予告：受付の検査（DB1〜DB4）で出る見込みの指摘。確かめられないときは空（受付が検査する）"""
    ds = _data_module()
    if ds is None:
        return []
    try:
        return [f for f in ds.findings(root, names) if str(f.get("id", "")).startswith("DB")]
    except Exception:  # noqa: BLE001  予告なので、失敗しても送るのは止めない
        return []


def _print_data_notes(notes: list[dict]) -> None:
    for f in notes:
        loc = f"{f.get('path', '')}{':' + str(f['line']) if f.get('line') else ''}"
        print(f"  [{f.get('id')}] {loc}　{f.get('title')}\n      → {f.get('fix')}")


def cmd_data(a) -> int:
    """データの置き場所の宣言を見る／書く。どちらに置くべきかはコードを読んで確かめる（このコマンドは決めない）"""
    root = Path(a.dir).resolve()
    cfgp = root / ".kusakabe" / "app.json"
    if not cfgp.exists():
        raise SystemExit(".kusakabe/app.json がありません。先に init で名前を予約してください")
    ds = _data_module()
    if ds is None:
        raise SystemExit("data_store.py が見つかりません（kdeploy.py と同じフォルダに置きます。プラグインを更新してください）")
    cfg = json.loads(cfgp.read_text(encoding="utf-8"))
    if a.store:
        data = {"store": a.store}
        if a.note.strip():
            data["note"] = " ".join(a.note.split())
        errs = ds.validate_data(data)
        if errs:
            print("書きませんでした：" + "／".join(errs))
            return 1
        # auth の次に入れる（無ければ最後）
        new = {}
        for k, v in cfg.items():
            if k != "data":
                new[k] = v
            if k == "auth":
                new["data"] = data
        new.setdefault("data", data)
        cfgp.write_text(json.dumps(new, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"app.json に書きました：data = {json.dumps(data, ensure_ascii=False)}")
    s = ds.summary(root, list_files(root))
    d = s.get("data")
    if d is None:
        print("宣言：なし（app.json に data がありません）")
    else:
        label = ds.STORE_LABEL.get(d.get("store") if isinstance(d, dict) else None, "形が正しくない")
        print(f"宣言：{label}" + (f"　根拠：{d['note']}" if isinstance(d, dict) and d.get("note") else ""))
    for key, label in (("supabase", "Supabase"), ("firestore", "Firestore")):
        hits = s.get(key) or []
        print(f"コードから見つけた {label} の使用：{len(hits)} か所")
        for h in hits[:12]:
            print(f"    {h['path']}{':' + str(h['line']) if h['line'] else ''}　{h['kind']}")
        if len(hits) > 12:
            print(f"    … ほか {len(hits) - 12} か所")
    if s.get("projects"):
        print("つなぎ先の Supabase のプロジェクト：" + "、".join(s["projects"]))
    notes = s.get("findings") or []
    if notes:
        print("受付の検査で出る見込みの指摘：")
        _print_data_notes(notes)
    else:
        print("受付の検査（DB1〜DB4）で出る見込みの指摘はありません")
    if any(f.get("id") == "DB3" for f in notes):
        print("※ [DB3] は、管理者の承認（approve-supabase）・つなぎ先の登録（supabase-project）が受付にあれば止まりません"
              "（このコマンドは受付の台帳を見ません）")
    print("※ どちらに置くべきか（組織のルール「データの置き場所」の条件 1〜3 に当てはまるか）は、このコマンドでは決まりません。"
          "コードを読んで確かめ、根拠を利用者に示してから書いてください")
    return 0


def cmd_status(a) -> int:
    """状態の確認。このフォルダから送ったデプロイなら、GitHub に記録された版をもとにした版として残す"""
    root = Path(a.dir).resolve()
    cfgp = root / ".kusakabe" / "app.json"
    mine = cfgp.exists() and load_state(root).get("pending_deployment") == a.id
    app_id = json.loads(cfgp.read_text(encoding="utf-8"))["app_id"] if mine else ""
    return wait(a.id, on_commit=(lambda d: record_commit(root, app_id, d)) if mine else None)


def cmd_pull(a) -> int:
    root = Path(a.dir).resolve()
    cfgp = root / ".kusakabe" / "app.json"
    cur = json.loads(cfgp.read_text(encoding="utf-8")).get("app_id", "") if cfgp.exists() else ""
    name = a.name or cur
    if not name:
        raise SystemExit("--name でアプリの名前を指定してください（例 --name app-website-analysis）")
    if cur and cur != name:
        raise SystemExit(f"このフォルダは {cur} です（--name {name} と違います）")
    r = api("POST", f"/v1/apps/{name}/source", timeout=180)
    sha = r["commit"]
    with urllib.request.urlopen(r["url"], timeout=300) as resp:
        data = resp.read(MAX_BYTES * 4 + 1)
    if len(data) > MAX_BYTES * 4:
        raise SystemExit("受け取ったソースが大きすぎます")
    files = safe_members(data)
    if not root.exists() or not any(root.iterdir()):
        write_files(root, files)
        save_state(root, app_id=name, base_commit=sha, incoming="")
        print(f"{name} の最新の版（{sha[:7]}・{len(files)} ファイル）を {root} に展開しました。このフォルダで編集して deploy できます")
        return 0
    st = load_state(root)
    if st.get("base_commit") == sha and not st.get("incoming"):
        print(f"このフォルダはすでに最新の版（{sha[:7]}）をもとにしています")
        return 0
    inc = root / ".kusakabe" / "incoming"
    shutil.rmtree(inc, ignore_errors=True)
    dest = inc / sha[:12]
    write_files(dest, files)
    save_state(root, app_id=name, incoming=sha)
    only_latest, changed, only_local = compare(root, files)
    print(f"{name} の最新の版（{sha[:7]}）を {dest} に置きました。このフォルダがもとにした版：{st.get('base_commit', '')[:7] or '記録なし'}")
    _print_list("最新の版にだけあるファイル（ほかの人が足した可能性。取り込まないと送ったときに消えます）", only_latest)
    _print_list("中身が違うファイル（ほかの人の変更と自分の変更を合わせる）", changed)
    _print_list("このフォルダにだけあるファイル（自分が足した、またはほかの人が消した）", only_local)
    if not (only_latest or changed or only_local):
        print("  違いはありません。kdeploy merged を実行して送り直してください")
    else:
        print("合わせ終わったら kdeploy merged を実行し、送り直してください")
    return 0


def cmd_merged(a) -> int:
    root = Path(a.dir).resolve()
    st = load_state(root)
    sha = st.get("incoming")
    if not sha:
        raise SystemExit("取り込み中の版がありません（先に kdeploy pull を実行してください）")
    dest = root / ".kusakabe" / "incoming" / sha[:12]
    latest = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()} if dest.exists() else set()
    local = set(list_files(root))
    missing = sorted(latest - local)
    if missing and not a.yes:
        _print_list("最新の版にあって、このフォルダに無いファイル（このまま送ると GitHub から消えます）", missing)
        print("消してよい場合は kdeploy merged --yes、取り込む場合はこのフォルダにコピーしてから、もう一度実行してください")
        return 1
    save_state(root, base_commit=sha, incoming="")
    shutil.rmtree(root / ".kusakabe" / "incoming", ignore_errors=True)
    print(f"もとにした版を {sha[:7]} にしました。kdeploy deploy で送れます")
    return 0


def cmd_emergency(a) -> int:
    """（管理者だけ）緊急モード：GitHub が止まっている間、記録を後回しにして検査 → 反映だけを通す"""
    if a.action == "on":
        if not a.reason:
            raise SystemExit("--reason に理由を書いてください（例 --reason \"GitHub の障害で記録できない。〇〇の不具合を急ぎ直す\"）")
        r = api("POST", "/v1/admin/emergency", {"reason": a.reason, "hours": a.hours})
        print(f"緊急モードを始めました（期限 {r.get('expires', '')[:16]}・承認 {r.get('approved_by')}）。理由：{r.get('reason')}")
        print("GitHub が復旧したら kdeploy emergency off → kdeploy bcp-replay で、出した版を GitHub に戻してください")
        return 0
    if a.action == "off":
        r = api("POST", "/v1/admin/emergency/end")
        print(f"緊急モードを終えました（{r.get('ended_by')}）")
        if r.get("pending"):
            print("まだ GitHub に戻していないアプリ：" + "、".join(r["pending"]) + "。kdeploy bcp-replay で戻してください")
        return 0
    r = api("GET", "/v1/admin/emergency")
    last = r.get("last") or {}
    print(f"緊急モード：{'有効' if r.get('active') else '無効'}" + (f"（期限 {last.get('expires', '')[:16]}・理由 {last.get('reason')}）" if r.get("active") else ""))
    for x in r.get("pending") or []:
        print(f"  まだ GitHub に戻していない：{x['app_id']}（{len(x['deployments'])} 件：{', '.join(x['deployments'])}）")
    for x in r.get("open") or []:
        print(f"  main への取り込み待ち：{x['app_id']} {x.get('branch')}　{x.get('pr', '')}")
    return 0


def cmd_bcp_replay(a) -> int:
    """（管理者だけ）緊急モードで出した版を bcp/日付 ブランチに記録し、main への PR を作る"""
    r = api("POST", "/v1/admin/bcp/replay", {"app_id": a.name, "merge": bool(a.merge)}, timeout=600)
    rc = 0
    if not r.get("results"):
        print("GitHub に戻す版はありません")
    for x in r.get("results") or []:
        if x.get("error"):
            print(f"  {x['app_id']}：{x['error']}")
            rc = 1
        elif x.get("merged"):
            print(f"  {x['app_id']}：{x['branch']} に {x['commits']} 件記録し、main に入れました")
        else:
            where = ((x.get("pr") or f"PR を作る画面 {x.get('compare')}（App に PR の権限が無いため、ここから作ってください）")
                     + "。main は Ruleset で守っているので、Owner が「Merge without waiting for requirements to be met (bypass rules)」"
                       "にチェックを入れてマージしてください")
            print(f"  {x['app_id']}：{x['branch']} に {x['commits']} 件記録しました。{where}"
                  + ("　※ main は緊急モードの前から動いています。食い違いを確かめてください" if x.get("main_moved") else ""))
    return rc


def cmd_approve_auth(a) -> int:
    """（管理者だけ）auth: app-login（アプリ独自のログイン）・public（サインインなしの公開画面）での公開を承認する"""
    r = api("POST", "/v1/admin/auth-approvals", {"app_id": a.name, "type": a.type, "reason": a.reason})
    print(f"承認しました：{r.get('app_id')}（{r.get('approved_by')}）理由：{r.get('reason')}")
    return 0


def cmd_approve_cpu(a) -> int:
    """（管理者だけ）CPU の常時割り当て（cloudrun.cpu_always_on: true。原則禁止）を理由と期限を付けて承認する／取り消す"""
    r = api("POST", "/v1/admin/cpu-approvals", {"app_id": a.name, "reason": a.reason, "days": a.days, "revoke": a.revoke})
    if r.get("revoked"):
        print(f"CPU の常時割り当ての承認を取り消しました：{r.get('app_id')}（動いている版はそのまま。次のデプロイから止めます）")
    else:
        print(f"CPU の常時割り当てを承認しました：{r.get('app_id')}（{r.get('approved_by')}・期限 {r.get('expires', '')[:10]}）"
              f"理由：{r.get('reason')}")
    return 0


def cmd_approve_secret(a) -> int:
    """（管理者だけ）アプリが新しく使う Secret を承認する／取り消す（承認の無い Secret は、そのアプリが既に読めるものだけ通る）"""
    r = api("POST", "/v1/admin/secret-approvals", {"app_id": a.name, "secret": a.secret, "reason": a.reason, "revoke": a.revoke})
    if r.get("revoked"):
        where = "、".join(r.get("removed_from") or []) or "なし（付いていなかった）"
        print(f"Secret の承認を取り消しました：{r.get('app_id')} ← {r.get('secret')}（読み取りを外したプロジェクト：{where}）")
    else:
        print(f"Secret を承認しました：{r.get('app_id')} ← {r.get('secret')}（{r.get('approved_by')}）理由：{r.get('reason')}")
        others = [x for x in (r.get("readers") or [])]
        if others:
            print("  いまこの Secret を読める SA：" + "、".join(others) + "（ほかのアプリと共有になる場合は、意図どおりか確かめてください）")
    return 0


def cmd_approve_supabase(a) -> int:
    """（管理者だけ）データを Supabase に置く・Supabase につなぐことを承認する／取り消す。
    --condition は組織のルール「データの置き場所」の条件の番号、--type sync は同期ジョブ、--type migrating は Firestore へ移行中"""
    if a.revoke:
        r = api("POST", "/v1/admin/supabase-approvals", {"app_id": a.name, "revoke": True})
        print(f"Supabase の承認を取り消しました：{r.get('app_id')}（動いている版はそのまま。次のデプロイから検査で止めます）")
        return 0
    if bool(a.condition) == bool(a.type):
        raise SystemExit("--condition（1・2・3 のどれか）か --type（sync・migrating）の、どちらか 1 つを指定してください")
    body = {"app_id": a.name, "kind": a.type or "condition", "reason": a.reason, "days": a.days}
    if a.condition:
        body["condition"] = a.condition
    r = api("POST", "/v1/admin/supabase-approvals", body)
    print(f"Supabase を承認しました：{r.get('app_id')}　{r.get('label')}（{r.get('approved_by')}）理由：{r.get('reason')}")
    return 0


def cmd_supabase_project(a) -> int:
    """（管理者だけ）つなげる Supabase のプロジェクトの一覧・登録・取り外し。アプリのつなぎ先がここに無ければ検査 DB3 で止まる"""
    if a.ref:
        r = api("POST", "/v1/admin/supabase-projects", {"ref": a.ref, "name": a.name, "remove": a.remove})
        print("外しました：" + a.ref if a.remove else "登録しました：" + a.ref)
    else:
        if a.remove:
            raise SystemExit("--remove には --ref が要ります")
        r = api("GET", "/v1/admin/supabase-projects")
    rows = r.get("projects") or []
    print(f"つなげる Supabase のプロジェクト（{len(rows)}／上限 {r.get('max')}）")
    for x in rows:
        print(f"  {x.get('ref')}　{x.get('name') or '（呼び名なし）'}　{x.get('by', '')}　{str(x.get('created', ''))[:10]}")
    if "approvals" in r:
        print(f"承認のあるアプリ（{len(r['approvals'])}）")
        for x in r["approvals"]:
            print(f"  {x.get('app_id')}　{x.get('label')}{'' if x.get('live') else '（期限切れ）'}　理由：{x.get('reason')}")
    return 0


def cmd_except(a) -> int:
    """（管理者だけ）検査の「止める」項目の例外を台帳に登録する（指紋は deploy の結果に表示される）"""
    r = api("POST", "/v1/admin/exceptions", {"app_id": a.name, "fingerprint": a.fingerprint, "reason": a.reason, "days": a.days})
    print(f"例外を登録しました：{r.get('app_id')} {r.get('fingerprint')}（期限 {r.get('expires', '')[:10]}）理由：{r.get('reason')}")
    return 0


def cmd_suspend(a) -> int:
    """（管理者だけ）乗っ取りの疑いがある人の依頼を、発行済みのトークンも含めて即時に止める／解く／一覧"""
    if a.cmd == "suspensions":
        r = api("GET", "/v1/admin/suspensions")
        if not r.get("suspended"):
            print("利用停止中の人はいません")
        for s in r.get("suspended") or []:
            print(f"  {s['upn']}（{s.get('created', '')[:16]}・{s.get('by')}）理由：{s.get('reason')}")
        return 0
    if a.cmd == "unsuspend":
        r = api("POST", "/v1/admin/suspensions/end", {"upn": a.upn})
        print(f"利用停止を解きました：{r.get('upn')}（{r.get('ended_by')}）")
        return 0
    if not a.reason:
        raise SystemExit("--reason に理由を書いてください（例 --reason \"PC が不正なパッケージを実行した疑い\"）")
    r = api("POST", "/v1/admin/suspensions", {"upn": a.upn, "reason": a.reason})
    print(f"利用停止にしました：{r.get('upn')}（{r.get('by')}）。この人の依頼は、発行済みのトークンでも次から受付で断ります")
    if r.get("stopped"):
        print("  止めた検査中のデプロイ：" + "、".join(r["stopped"]))
    if r.get("deploying"):
        print("  反映中のデプロイ（検査は通過済み・止めていません。結果を確かめてください）：" + "、".join(r["deploying"]))
    print("  Entra のサインインの取り消し・鍵の差し替えなど、手順書（261016_System-security/docs/incident-dev-pc.html）の残りも進めてください")
    return 0


def cmd_rebuild(a) -> int:
    """（管理者だけ）本番に出ている版のまま、イメージだけ作り直して反映する（言語本体・OS の修正を取り込む）"""
    if not a.name and not a.all:
        raise SystemExit("--name <アプリ> か --all を指定してください")
    r = api("POST", "/v1/admin/rebuild", {"app_id": a.name, "all": bool(a.all)}, timeout=600)
    started = []
    for x in r.get("results") or []:
        if x.get("deployment_id"):
            print(f"  {x['app_id']}：作り直しを始めました（{x['deployment_id']}・版 {x.get('commit', '')[:12]}）")
            started.append(x)
        else:
            print(f"  {x['app_id']}：{x.get('skipped') or x.get('error')}")
    if a.no_wait or not started:
        return 0 if all(not x.get("error") for x in r.get("results") or []) else 1
    rc = 0
    for x in started:
        print(f"[{x['app_id']}]")
        rc = max(rc, wait(x["deployment_id"]))
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(prog="kdeploy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("login")
    p.add_argument("--browser", action="store_true", help="デバイスコードではなく、ブラウザを開く方式でサインインする")
    p.add_argument("--account", default="", help="（--browser のとき）使うアカウント（例 systemadmin@kusakabe.com）")
    p.add_argument("--inprivate", action="store_true", help="（--browser のとき）Edge の InPrivate ウィンドウで開く")
    sub.add_parser("whoami")
    p = sub.add_parser("init")
    p.add_argument("--name", required=True)
    p.add_argument("--dir", default=".")
    p.add_argument("--target", default="prod", choices=["prod", "dev"])
    p.add_argument("--source-dir", default=".")
    p = sub.add_parser("deploy")
    p.add_argument("--dir", default=".")
    p.add_argument("--no-wait", action="store_true")
    p.add_argument("--overwrite", action="store_true", help="（管理者）ほかの人の更新を承知の上で、最新の版を置き換える")
    p.add_argument("--skip-preview", default="", metavar="理由",
                   help="画面の確認を省く理由（画面に関係しない変更だけのとき。GitHub の記録に残る）")
    p = sub.add_parser("preview", help="手元で起動して画面を確かめる（--ok で確認を記録、--stop で止める）")
    p.add_argument("--dir", default=".")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--wait", type=int, default=60, help="起動を待つ秒数")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--ok", action="store_true", help="利用者が画面を確かめて OK を出したことを記録する")
    g.add_argument("--stop", action="store_true", help="手元で起動したアプリを止める")
    p = sub.add_parser("status")
    p.add_argument("id")
    p.add_argument("--dir", default=".")
    p = sub.add_parser("pull", help="GitHub の最新の版を取り込む")
    p.add_argument("--dir", default=".")
    p.add_argument("--name", default="", help="アプリの名前（.kusakabe/app.json が無いフォルダに取り込むとき）")
    p = sub.add_parser("merged", help="取り込んだ版と自分の変更を合わせ終えたことを記録する")
    p.add_argument("--dir", default=".")
    p.add_argument("--yes", action="store_true", help="最新の版にあってこのフォルダに無いファイルを、消してよいものとして進める")
    p = sub.add_parser("files")
    p.add_argument("--dir", default=".")
    p = sub.add_parser("emergency", help="（管理者）緊急モード（GitHub が止まったときに記録を後回しにする）")
    p.add_argument("action", choices=["on", "off", "status"])
    p.add_argument("--reason", default="")
    p.add_argument("--hours", type=int, default=24, help="期限（時間。最大 72）")
    p = sub.add_parser("bcp-replay", help="（管理者）緊急モードで出した版を GitHub に戻す")
    p.add_argument("--name", default="", help="このアプリだけ戻す（省略すると全部）")
    p.add_argument("--merge", action="store_true", help="main が緊急モードの前から動いていなければ、PR を作らずに main に入れる")
    p = sub.add_parser("except", help="（管理者）検査の「止める」項目の例外を登録する")
    p.add_argument("--name", required=True)
    p.add_argument("--fingerprint", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--days", type=int, default=365)
    p = sub.add_parser("approve-auth", help="（管理者）アプリ独自のログイン（auth: app-login）・公開画面（auth: public）を承認する")
    p.add_argument("--name", required=True)
    p.add_argument("--type", default="app-login", choices=["app-login", "public"])
    p.add_argument("--reason", required=True)
    p = sub.add_parser("approve-cpu", help="（管理者）CPU の常時割り当て（cloudrun.cpu_always_on: true。原則禁止）を承認する")
    p.add_argument("--name", required=True)
    p.add_argument("--reason", default="", help="なぜ応答の後も CPU が要るか（承認するときは必須）")
    p.add_argument("--days", type=int, default=180, help="承認の期限（日。最大 365）")
    p.add_argument("--revoke", action="store_true", help="承認を取り消す")
    p = sub.add_parser("approve-secret", help="（管理者）アプリが新しく使う Secret を承認する（ほかのアプリの Secret を勝手に読ませないため）")
    p.add_argument("--name", required=True)
    p.add_argument("--secret", required=True, help="Secret Manager の Secret の名前")
    p.add_argument("--reason", default="", help="なぜこのアプリがこの Secret を使うか（承認するときは必須）")
    p.add_argument("--revoke", action="store_true", help="承認を取り消し、読み取りの権限も外す")
    p = sub.add_parser("approve-supabase", help="（管理者）データを Supabase に置く・Supabase につなぐことを承認する")
    p.add_argument("--name", required=True)
    p.add_argument("--condition", type=int, choices=[1, 2, 3], default=0,
                   help="当てはまる条件の番号（組織のルール「データの置き場所」の条件 1〜3）")
    p.add_argument("--type", default="", choices=["", "sync", "migrating"],
                   help="sync＝マスタを Firestore に写す同期ジョブ／migrating＝Firestore へ移行中（期限つき）")
    p.add_argument("--reason", default="", help="なぜ Supabase に置く・つなぐのか（承認するときは必須）")
    p.add_argument("--days", type=int, default=180, help="移行中（--type migrating）の承認の期限（日。最大 365）")
    p.add_argument("--revoke", action="store_true", help="承認を取り消す")
    p = sub.add_parser("supabase-project", help="（管理者）つなげる Supabase のプロジェクトの一覧・登録・取り外し")
    p.add_argument("--ref", default="", help="プロジェクトの ref（https://<ref>.supabase.co の <ref>）。省略すると一覧")
    p.add_argument("--name", default="", help="呼び名（一覧に出すだけ）")
    p.add_argument("--remove", action="store_true", help="登録を外す")
    p = sub.add_parser("data", help="データの置き場所（Firestore／Supabase）の宣言を見る・app.json に書く")
    p.add_argument("--dir", default=".")
    p.add_argument("--store", default="", choices=["", "firestore", "supabase", "none"],
                   help="実際の置き場所（none＝DB を使わない。supabase は管理者の承認が要る）")
    p.add_argument("--note", default="", help="根拠（どのファイルのどの処理か。300 文字まで）")
    p = sub.add_parser("suspend", help="（管理者）乗っ取りの疑いがある人の依頼を即時に止める")
    p.add_argument("--upn", required=True)
    p.add_argument("--reason", default="")
    p = sub.add_parser("unsuspend", help="（管理者）利用停止を解く")
    p.add_argument("--upn", required=True)
    sub.add_parser("suspensions", help="（管理者）利用停止の一覧")
    p = sub.add_parser("rebuild", help="（管理者）本番に出ている版のまま、イメージだけ作り直して反映する")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--name", default="")
    g.add_argument("--all", action="store_true")
    p.add_argument("--no-wait", action="store_true")
    a = ap.parse_args()
    if a.cmd == "login":
        login(a.account, a.inprivate) if a.browser else login_device()
        _access["token"] = ""
        print("サインインしました：" + json.dumps(api("GET", "/v1/me"), ensure_ascii=False))
        return 0
    if a.cmd == "whoami":
        print(json.dumps(api("GET", "/v1/me"), ensure_ascii=False))
        return 0
    return {"init": cmd_init, "deploy": cmd_deploy, "preview": cmd_preview,"status": cmd_status, "files": cmd_files, "pull": cmd_pull,
            "merged": cmd_merged, "emergency": cmd_emergency, "bcp-replay": cmd_bcp_replay,
            "approve-auth": cmd_approve_auth, "approve-cpu": cmd_approve_cpu, "approve-secret": cmd_approve_secret, "approve-supabase": cmd_approve_supabase,
            "supabase-project": cmd_supabase_project, "except": cmd_except, "suspend": cmd_suspend, "unsuspend": cmd_suspend,
            "suspensions": cmd_suspend, "rebuild": cmd_rebuild, "data": cmd_data}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
