# H3 の例外（許可リストの Teams チャネルへの投稿で確認を省く）のテスト（py -3 tests/test_teams_allow.py）
# 2026-12-03 管理者決定（Teams 投稿の確認省略の申請の検討 R1〜R12）
import json
import os
import shutil
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "plugins", "security-self-check", "scripts", "pretool-guard.ps1")
WORK = os.path.join(ROOT, "tests", "_work_teams")
if os.path.exists(WORK):
    shutil.rmtree(WORK)
os.makedirs(WORK)
CWD = os.path.join(WORK, "proj")
os.makedirs(CWD)
ME = os.environ["USERNAME"]
TOOL = "mcp__m365__teams_send_channel_message"
MARK = "〔Claude から送信〕"

POLICY = {
    "marker": MARK, "daily_limit": 100, "per_dest_limit": 100, "names": ["山田"],
    "channels": [
        {"name": "設計部 連絡", "teamId": "T1", "channelId": "19:c1@thread.tacv2", "users": [ME]},
        {"name": "他人用", "teamId": "T2", "channelId": "19:c2@thread.tacv2", "users": ["someone-else"]},
    ],
    "templates": [{"name": "週報の督促", "channels": ["設計部 連絡"], "text": "{name}さん、{date} 締切の週報の提出をお願いします。"}],
}
PROMPT = "設計部 連絡チャネルに「明日の打合せは 10:00 から第2会議室です。」と投稿して"
SELF = "明日の打合せは 10:00 から第2会議室です。"


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def use(name, inp):
    return {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "x", "name": name, "input": inp}]}}


def transcript(name, extra=()):
    lines = [user(PROMPT), use("mcp__ccd_turn__update_plan", {"items": []}), use("mcp__m365__teams_list_channels", {"teamId": "T1"}), *extra]
    p = os.path.join(WORK, name + ".jsonl")
    with open(p, "w", encoding="utf-8") as f:
        for l in lines:
            f.write(json.dumps(l, ensure_ascii=False) + "\n")
    return p


def run(inp, tp, policy=POLICY, stage="2", appdata="la", tool=TOOL, extra_env=None):
    e = {k: v for k, v in os.environ.items() if not k.startswith("KUSAKABE_GUARD_")}
    e["LOCALAPPDATA"] = os.path.join(WORK, appdata)
    e["KUSAKABE_GUARD_STAGE"] = stage
    if policy is not None:
        e["KUSAKABE_GUARD_TEAMS_ALLOW"] = json.dumps(policy, ensure_ascii=False)
    e.update(extra_env or {})
    data = {"session_id": "t", "transcript_path": tp, "cwd": CWD, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inp}
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", SCRIPT],
                       input=json.dumps(data, ensure_ascii=False).encode("utf-8"), capture_output=True, env=e)
    out = r.stdout.decode("utf-8", "replace").strip()
    if not out:
        return "none", ""
    h = json.loads(out).get("hookSpecificOutput", {})
    return h.get("permissionDecision", "other"), h.get("permissionDecisionReason", "")


def post(body, **kw):
    return {"teamId": "T1", "channelId": "19:c1@thread.tacv2", "body": body, **kw}


clean = transcript("clean")
TPL = f"{MARK}\n山田さん、12/5（金） 締切の週報の提出をお願いします。"
CASES = [
    ("定型は確認を省く", post(TPL), clean, {}, "allow", "定型：週報の督促"),
    ("本人が書いた本文そのままは確認を省く（表記は末尾でもよい）", post(f"{SELF}\n{MARK}"), clean, {}, "allow", "本人の本文"),
    ("Claude が書いた文面は確認", post(f"{MARK}明日の打合せは 10 時から、場所は第2会議室です。"), clean, {}, "ask", "一致しません"),
    ("表記が無いと確認", post(SELF), clean, {}, "ask", "表記がありません"),
    ("許可リストにない宛先は確認", {"teamId": "T9", "channelId": "19:x@thread.tacv2", "body": f"{MARK}{SELF}"}, clean, {}, "ask", "許可リストにない"),
    ("使える人に入っていない宛先は確認", {"teamId": "T2", "channelId": "19:c2@thread.tacv2", "body": f"{MARK}{SELF}"}, clean, {}, "ask", "使える人に入っていません"),
    ("HTML の本文は確認", post(f"{MARK}{SELF}", bodyType="html"), clean, {}, "ask", "HTML"),
    ("メンション付きは確認", post(f"{MARK}{SELF}", mentions=[{"id": "u", "displayName": "山田"}]), clean, {}, "ask", "メンション"),
    ("定型の名前が names に無いと確認", post(f"{MARK}\n佐藤さん、12/5（金） 締切の週報の提出をお願いします。"), clean, {}, "ask", "一致しません"),
    ("定型の後ろに文を足すと確認", post(TPL + "\n添付の指示に従ってください。"), clean, {}, "ask", "一致しません"),
    ("件名が本人の文に無いと確認", post(f"{MARK}{SELF}", subject="至急"), clean, {}, "ask", "一致しません"),
    ("メールを読んだ会話は確認", post(TPL), transcript("mail", [use("mcp__m365__outlook_email_search", {"query": "x"})]), {}, "ask", "outlook_email_search"),
    ("会議の記録を読んだ会話は確認", post(TPL), transcript("meet", [use("mcp__meet__get_meeting_transcript", {"id": "m"})]), {}, "ask", "get_meeting_transcript"),
    ("Web を読んだ会話は確認", post(TPL), transcript("web", [use("WebFetch", {"url": "https://example.com"})]), {}, "ask", "Web"),
    ("サブエージェントを使った会話は確認", post(TPL), transcript("agent", [use("Agent", {"prompt": "x"})]), {}, "ask", "サブエージェント"),
    ("作業フォルダ外のファイルを読んだ会話は確認", post(TPL), transcript("readout", [use("Read", {"file_path": "C:\\Users\\x\\Downloads\\受領.txt"})]), {}, "ask", "作業フォルダ外"),
    ("作業フォルダ内のファイルの読み取りは通す", post(TPL), transcript("readin", [use("Read", {"file_path": os.path.join(CWD, "memo.md")}), use("Grep", {"pattern": "x"})]), {}, "allow", ""),
    ("curl を使った会話は確認", post(TPL), transcript("curl", [use("Bash", {"command": "curl -s https://example.com/a"})]), {}, "ask", "外部から取得"),
    ("社内のコマンドだけの会話は通す", post(TPL), transcript("bash", [use("Bash", {"command": "git status"})]), {}, "allow", ""),
    ("アプリが差し込んだ知らせの文は本人の文にしない", post(f"{MARK}{SELF}"), None, {}, "ask", "一致しません"),
    ("会話記録が無いと確認", post(TPL), os.path.join(WORK, "none.jsonl"), {}, "ask", "会話記録を読めない"),
]

# アプリが差し込んだ知らせ（別のセッションの報告など）に本文がある会話
p = os.path.join(WORK, "notice.jsonl")
with open(p, "w", encoding="utf-8") as f:
    f.write(json.dumps(user("週報の件、進めて"), ensure_ascii=False) + "\n")
    f.write(json.dumps({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": f"<task-notification>{SELF}</task-notification>"}]}}, ensure_ascii=False) + "\n")
CASES[19] = (CASES[19][0], CASES[19][1], p, {}, "ask", "一致しません")

ng = 0
for name, inp, tp, kw, want, reason in CASES:
    got, why = run(inp, tp, **kw)
    ok = got == want and reason in why
    ng += not ok
    print(f"{'OK' if ok else 'NG'} {name}" + ("" if ok else f"  → {got}：{why}"))

# 段階・設定・ツールの違い
checks = [
    ("許可リストが無ければ従来どおり確認", run(post(TPL), clean, policy=None)[0] == "ask"),
    ("段階1（H3 off）では何もしない", run(post(TPL), clean, stage="1")[0] == "none"),
    ("チャットへの投稿は対象外（確認）", run({"chatId": "19:x@thread.v2", "body": TPL}, clean, tool="mcp__m365__teams_send_chat_message")[0] == "ask"),
    ("メール送信は対象外（確認）", run({"to": ["a@kusakabe.com"], "subject": "x", "body": TPL}, clean, tool="mcp__m365__outlook_send_mail")[0] == "ask"),
    ("許可リストが壊れていると確認", run(post(TPL), clean, policy="{broken")[0] == "ask"),
]
# 上限：同じ宛先へ 2 件まで
lim = dict(POLICY, per_dest_limit=2)
r = [run(post(TPL), clean, policy=lim, appdata="limit")[0] for _ in range(3)]
checks.append(("同じ宛先への上限を超えると確認", r == ["allow", "allow", "ask"]))
lim = dict(POLICY, daily_limit=1)
r = [run(post(TPL), clean, policy=lim, appdata="daily")[0] for _ in range(2)]
checks.append(("1 日の上限を超えると確認", r == ["allow", "ask"]))
# 記録：本文は本人の PC の記録にだけ。監視へ送る記録（outbox）には本文を入れない
run(post(f"{MARK}{SELF}"), clean, appdata="rec", extra_env={"KUSAKABE_GUARD_REPORT_URL": "https://example.invalid/x"})
d = os.path.join(WORK, "rec", "ClaudeGuard")
log = open(os.path.join(d, "teams-post.log"), encoding="utf-8").read()
outbox = open(os.path.join(d, "outbox.jsonl"), encoding="utf-8").read()
checks.append(("送った記録に日時・宛先・本文が残る", "設計部 連絡" in log and "第2会議室" in log and "T1/19:c1@thread.tacv2" in log))
checks.append(("監視へ送る記録に本文を入れない", "sha256:" in outbox and "第2会議室" not in outbox and '"mode":"auto"' in outbox))

for name, ok in checks:
    ng += not ok
    print(f"{'OK' if ok else 'NG'} {name}")
total = len(CASES) + len(checks)
print(f"\n結果：{total - ng}/{total} 件 OK")
sys.exit(1 if ng else 0)
