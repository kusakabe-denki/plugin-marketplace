# H14：ほかの生成 AI の直接の呼び出しを見つける部品（pretool-guard.ps1 から . で読み込む）
# 会社では、生成 AI の API は社内の AI 中継を通して使う（利用者・使えるモデル・月の上限を管理し、利用を記録するため）。中継を通さない次の呼び出しを見つける
#   ・通信するコマンド（curl など）で、AI の API のホストへつなぐ
#   ・実行するスクリプトの中身・コマンドに書いたプログラムが、AI の API へ直接つなぐか、AI の SDK を中継に向けずに使う
#   ・AI の CLI（gemini・codex・ollama など）
#   ・WebFetch・ブラウザの移動・ページ内のスクリプトで、AI の API やチャットの画面を開く
# 組織設定の env（どちらも ; 区切り）
#   KUSAKABE_GUARD_AI_GATEWAY = 中継を使っている印（中継のホスト名・部品の名前）。これが書いてあるプログラムは、SDK を使っていてもよい
#   KUSAKABE_GUARD_AI_EXEMPT  = スクリプトの中身を調べないフォルダ（中継そのものの開発など。パスの一部で書く）
# 文字列の検査なので完全ではない：スクリプトが読み込む別のファイル・実行時に組み立てる宛先・起動済みのサーバーの中の通信は見えない

$script:AiCore = '(?:api\.openai\.com|openai\.azure\.com|services\.ai\.azure\.com|api\.anthropic\.com|aiplatform\.googleapis\.com|generativelanguage\.googleapis\.com|' +
  'bedrock-runtime[\w.-]{0,40}\.amazonaws\.com|openrouter\.ai|api\.mistral\.ai|api\.groq\.com|api\.x\.ai|api\.deepseek\.com|api\.cohere\.(?:com|ai)|api\.perplexity\.ai|' +
  'api\.together\.(?:xyz|ai)|api\.fireworks\.ai|api\.replicate\.com|(?:api-inference|router)\.huggingface\.co|models\.github\.ai|models\.inference\.ai\.azure\.com|' +
  'api\.moonshot\.(?:cn|ai)|dashscope[\w-]{0,20}\.aliyuncs\.com|(?:localhost|127\.0\.0\.1):11434)(?![\w-])'
# チャットの画面。共有された会話（/share/）を読むだけのものは対象外
$script:AiChat = '^(?:https?://)?(?:www\.)?(?:(?:chatgpt\.com|chat\.openai\.com|gemini\.google\.com|aistudio\.google\.com|notebooklm\.google\.com|copilot\.microsoft\.com|perplexity\.ai|grok\.com|' +
  'chat\.deepseek\.com|chat\.mistral\.ai|chat\.qwen\.ai|poe\.com|duck\.ai)(?=[:/?#]|$)(?!/share/)|huggingface\.co/chat(?![\w-])|google\.[a-z.]{2,6}/search\?[^#]*\budm=50\b)'

# 中継を使っている印があるか
function Test-AiGateway([string]$code) {
  $v = [Environment]::GetEnvironmentVariable('KUSAKABE_GUARD_AI_GATEWAY')
  if (-not $v) { $v = 'ai-gateway;AI_GATEWAY' }
  foreach ($p in $v.Split(';')) { if ($p.Trim() -and $code.IndexOf($p.Trim(), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
  return $false
}

# プログラムが、AI の API を直接呼ぶか。呼ぶなら理由、呼ばなければ空
# $context：中継の印だけを探す文字（編集の前のファイルなど）
function Get-AiCodeReason([string]$code, [string]$context = '') {
  $code = [regex]::Replace($code, '(?m)^[ \t]*(?:#|//).*$', '')   # 行まるごとのコメントは除く
  $code = [regex]::Replace($code, '"""[\s\S]*?"""|''''''[\s\S]*?''''''', '""')   # Python の説明文と、ソースを書き換えるための長い文字列も除く
  # 宛先（://…）と、通信する書き方の両方があるときだけ（宛先の一覧や説明を持つだけのプログラムは対象外）
  $m = [regex]::Match($code, '(?:://[^\s"''`/\\<>]{0,60}?|HTTPS?Connection\(\s*["''][^"''\s]{0,60}?)(?<h>' + $script:AiCore + ')', 'IgnoreCase')
  if ($m.Success -and [regex]::IsMatch($code, '\brequests\.|urllib|http\.client|HTTPS?Connection|httpx|aiohttp|urlopen|\bfetch\s*\(|axios|https?\.request|AuthorizedSession|UrlFetchApp|XMLHttpRequest|WebSocket|Invoke-(?:RestMethod|WebRequest)|(?<![\w.-])(?:curl|wget|irm|iwr)(?:\.exe)?[ \t]|HttpClient|WebClient|HttpWebRequest', 'IgnoreCase')) {
    return "AI の API（$($m.Groups['h'].Value.ToLowerInvariant())）へ直接つなぐプログラム"
  }
  $sdk = '(?m)\b(?:import|from)[ \t]+(?<n>openai|anthropic|vertexai|google\.generativeai|google\.genai|mistralai|groq|cohere|ollama|litellm|langchain_(?:openai|anthropic|google_genai|google_vertexai|ollama))\b|' +
    '\bfrom[ \t]+google[ \t]+import[ \t]+[^\n]{0,200}?\b(?<n>genai)\b|' +
    '(?:\bfrom[ \t]*|\brequire\([ \t]*|\bimport\([ \t]*|\bimport[ \t]+)["''](?:npm:)?(?<n>openai|ollama|groq-sdk|@google/genai|@google/generative-ai|@google-cloud/vertexai|@anthropic-ai/(?:sdk|vertex-sdk|bedrock-sdk)|@mistralai/mistralai|@ai-sdk/\w+|@langchain/(?:openai|anthropic|google-\w+))["'']'
  $m = [regex]::Match($code, $sdk)
  if ($m.Success -and [regex]::IsMatch($code, '\b(?:Async)?(?:AzureOpenAI|OpenAI|Anthropic\w*|Client|GenerativeModel|GoogleGenAI|GoogleGenerativeAI|VertexAI|Mistral|Groq|Cohere|ClientV2|Ollama|Chat[A-Z]\w+)[ \t]*\(|\b(?:openai|ollama|litellm)\.\w+|\b(?:completion|generateText|streamText|chat|generate)[ \t]*\(') -and
      -not (Test-AiGateway $code) -and -not (Test-AiGateway $context)) {
    return "AI の SDK（$($m.Groups['n'].Value)）を、社内の AI 中継に向けずに使うプログラム"
  }
  return ''
}

# パスに使えない文字があるときは $null（例外のままにすると、フック全体が止まり、ほかの検査まで素通りになる）
function Resolve-ScriptPath([string]$p, [string]$base) {
  try { return Resolve-ToolPath $p $base } catch { return $null }
}

# コマンドが動かすスクリプトのファイル（py x.py・node x.js・bash x.sh・powershell -File x.ps1・./x.sh）。構文の確認だけのものは除く
function Get-RunScripts([string]$command, [string]$cwd) {
  $found = [System.Collections.Generic.List[string]]::new()
  # S="C:/x"; py "$S/a.py" のように、同じコマンドの中で決めた変数を当てはめる（長い入力で時間がかからないよう 20 個まで）
  $vars = [System.Collections.Generic.Dictionary[string, string]]::new()
  foreach ($m in [regex]::Matches($command, '(?<![\w$./-])(?<n>[A-Za-z_]\w{0,40})=(?:"(?<v>[^"$`\n]{1,300})"|''(?<v>[^''\n]{1,300})''|(?<v>[^\s"''`$;|&()<>]{1,300}))')) {
    if ($vars.Count -ge 20) { break }
    $vars[$m.Groups['n'].Value] = $m.Groups['v'].Value
  }
  foreach ($n in $vars.Keys) { $command = $command.Replace('${' + $n + '}', $vars[$n]); $command = [regex]::Replace($command, '\$' + $n + '(?!\w)', $vars[$n].Replace('$', '$$')) }
  $ext = '\.(?:py|pyw|js|mjs|cjs|ts|mts|ps1|sh)'
  $file = '(?:"(?<f>(?>[^"\n]{1,400}))(?<=' + $ext + ')"|''(?<f>(?>[^''\n]{1,400}))(?<=' + $ext + ')''|(?<f>(?>[^\s"''`;|&()<>]{1,400}))(?<=' + $ext + '))'
  $head = '(?:^|[\s;&|("''`])'
  $cd = $head + '(?<cd>cd|Set-Location|pushd)[ \t]+(?:"(?<d>[^"\n]{1,400})"|''(?<d>[^''\n]{1,400})''|(?<d>[^\s"''`;|&()<>]{1,400}))'
  # 実行するプログラムと、その後ろのオプション（-3・-u・-X utf8・-ExecutionPolicy Bypass など）、最初のスクリプト
  $run = $head + '(?:[\w./:-]{0,200}[/\\])?(?:py|python3?|node|deno|bun|tsx|ts-node|bash|sh|zsh|pwsh|powershell)(?:\.exe)?["'']?(?<o>(?>(?:[ \t]+(?:run(?=[ \t])|(?:-X|-W|-r|-ExecutionPolicy|-ep)[ \t]+[^\s"'']{1,100}|-[^\s"'']{0,100})){0,12}))[ \t]+' + $file
  $direct = '(?:^|[\n;&|(])[ \t]*(?:&[ \t]*|\.[ \t]+|source[ \t]+)?(?:"(?<f>(?>[^"\n]{1,400}))(?<=\.(?:sh|ps1|py))"|(?=[^\s"''`;|&()<>=]{0,400}[/\\])(?<f>(?>[^\s"''`;|&()<>=]{1,400}))(?<=\.(?:sh|ps1|py)))'
  $base = $cwd; $moves = 0
  foreach ($m in [regex]::Matches($command, "(?:$cd|$run|$direct)", 'IgnoreCase')) {
    if ($m.Groups['cd'].Success) { if (++$moves -gt 50) { continue }; $p = Resolve-ScriptPath $m.Groups['d'].Value $base; if ($p) { $base = $p }; continue }
    if ($m.Groups['o'].Success -and [regex]::IsMatch($m.Groups['o'].Value, '(?:^|[ \t])(?:--check|-n|-c|-e|-m)(?:[ \t]|$)')) { continue }
    $p = Resolve-ScriptPath $m.Groups['f'].Value $base
    if ($p -and -not $found.Contains($p)) { $found.Add($p) }
    if ($found.Count -ge 5) { break }
  }
  return , $found
}

# 中身を調べないフォルダのファイルか
function Test-AiExempt([string]$path) {
  $v = [Environment]::GetEnvironmentVariable('KUSAKABE_GUARD_AI_EXEMPT')
  if (-not $v) { return $false }
  $p = $path.Replace('\', '/')
  foreach ($x in $v.Split(';')) { if ($x.Trim() -and $p.IndexOf($x.Trim().Replace('\', '/'), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
  return $false
}

function Read-CodeFile([string]$path) {
  try { if ([IO.File]::Exists($path) -and ([IO.FileInfo]::new($path)).Length -le 1MB) { return [IO.File]::ReadAllText($path, $script:Utf8) } } catch {}
  return ''
}

# コマンドが、ほかの生成 AI を直接呼ぶか。呼ぶなら理由、呼ばなければ空
function Get-AiCommandReason([string]$command, [string]$cwd) {
  $live = Remove-InertText $command   # コミットの説明・文書の本文・検索の語は除く
  # 1. 通信するコマンド
  if (Test-NetCommand $live) {
    $m = [regex]::Match($live, $script:AiCore, 'IgnoreCase')
    if ($m.Success) { return "AI の API（$($m.Value.ToLowerInvariant())）への直接の通信" }
  }
  # 2. AI の CLI。版の確認・使い方の表示は除く
  $cli = '(?:^|[\n;&|(`]|(?:-c|-Command|eval)[ \t]+["'']|(?<![\w-])(?:do|then|else|exec|nohup|time|xargs|env|timeout[ \t]+\S{1,20})[ \t])[ \t]*(?:&[ \t]*)?(?:\w{1,60}=[^\s"'']{0,200}[ \t]+){0,10}(?:"[^"\n]{0,300}[/\\]|["'']?(?:[\w.~:$-]{0,60}[/\\]){0,20})' +
    '(?<n>gemini|codex|ollama|aider|opencode|cursor-agent|copilot|llm|qwen)(?:\.exe|\.cmd|\.ps1)?["'']?(?=[ \t\r\n;|&)]|$)(?![ \t]*(?:[=:,.()\[]|--?(?:version|help|v|h)\b|[^\x00-\x7F]))'
  # 引用符の中の語（grep "a\|gemini" など）は見ない。bash -c '…'・$( ) を含むもの・CLI のパスを囲んだものは残す
  $flat = [regex]::Replace($live, '(?<k>(?<=(?:-c|-Command|eval)[ \t]+)(?:"[^"\n]*"|''[^''\n]*'')|"[^"\n$`]*(?:\$\(|`)[^"\n]*"|"[^"\n]*[/\\](?:gemini|codex|ollama|aider|opencode|cursor-agent|copilot|llm|qwen)(?:\.exe|\.cmd|\.ps1)?")|"[^"\n]*"|''[^''\n]*''', '${k} ')
  $m = [regex]::Match($flat, $cli)
  if ($m.Success) { return "AI の CLI（$($m.Groups['n'].Value)）" }
  $m = [regex]::Match($live, '(?<![\w-])(?:npx|bunx|uvx|pnpm[ \t]+dlx|uv[ \t]+tool|npm[ \t]+(?:i|install|exec|x))[ \t][^\n;|&]{0,200}?(?<n>@google/gemini-cli|@openai/codex|opencode-ai|aider-chat|@github/copilot|@qwen-code/qwen-code)|' +
    '(?<![\w-])(?<n>gh(?:\.exe)?[ \t]+(?:copilot|models)|openai[ \t]+api)[ \t]|(?<![\w-])(?<n>gcloud(?:\.cmd)?[ \t]+(?:alpha[ \t]+|beta[ \t]+)?ai[ \t]+endpoints[ \t]+(?:raw-predict|stream-raw-predict|predict|direct-predict))')
  if ($m.Success) { return "AI の CLI（$($m.Groups['n'].Value)）" }
  # 3. コマンドに書いたプログラム（py -c・node -e・py - <<'EOF' など）
  if ([regex]::IsMatch($live, '(?<![\w.-])(?:py|python3?|node|deno|bun|pwsh|powershell)(?:\.exe)?["'']?[ \t]', 'IgnoreCase')) {
    $why = Get-AiCodeReason $live
    if ($why) { return $why }
  }
  # 4. 実行するスクリプトの中身
  foreach ($f in (Get-RunScripts $live $cwd)) {
    if (Test-AiExempt $f) { continue }
    $code = Read-CodeFile $f
    if (-not $code) { continue }
    $why = Get-AiCodeReason $code
    if ($why) { return "$why（$([IO.Path]::GetFileName($f))）" }
  }
  return ''
}

# WebFetch・ブラウザが開く宛先・ページ内のスクリプト。$raw はフックに渡された JSON
function Get-AiWebReason([string]$raw, [string]$text) {
  foreach ($m in [regex]::Matches($raw, '"url"\s*:\s*"((?:[^"\\]|\\.)*)"')) {
    $u = $m.Groups[1].Value.Replace('\/', '/')
    $c = [regex]::Match($u, $script:AiChat, 'IgnoreCase')
    if ($c.Success) { return "生成 AI のチャットの画面（$([regex]::Replace($c.Value, '^https?://', ''))）を開く操作" }
    $c = [regex]::Match(($u -replace '^[a-z]+://', '' -split '[/?#]')[0], $script:AiCore, 'IgnoreCase')
    if ($c.Success) { return "AI の API（$($c.Value.ToLowerInvariant())）への直接の通信" }
  }
  return Get-AiCodeReason $text
}
