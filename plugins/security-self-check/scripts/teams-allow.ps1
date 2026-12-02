# H3 の例外：Teams のチャネルへの投稿で、確認を省いてよいかを判定する（pretool-guard.ps1 から . で読み込む）
# 2026-12-03 管理者決定（Teams 投稿の確認省略の申請の検討 R1〜R12）。次をすべて満たすときだけ確認を省く
#   1. 宛先が、組織設定の許可リスト（KUSAKABE_GUARD_TEAMS_ALLOW）のチャネルで、その行の users に利用者が入っている
#   2. 本文がテキストで、メンションが無く、決まった表記（marker。既定「〔Claude から送信〕」）が先頭か末尾にある
#   3. 本文（表記を除く）が、管理者が登録した定型に一致するか、利用者がこの会話に書いた本文そのまま
#   4. この会話で外部の内容（メール・Teams・会議・Web・ファイル共有・作業フォルダ外のファイル・サブエージェント）を読んでいない
#   5. 確認なしで送った件数が、1 日の上限（1 人・宛先ごと）を超えていない
# 許可リストの形（JSON。組織設定の env に 1 行で入れる）：
#   {"marker":"〔Claude から送信〕","daily_limit":10,"per_dest_limit":3,"names":["社員名",...],
#    "channels":[{"name":"表示名","teamId":"<GUID>","channelId":"19:...@thread.tacv2","users":["Windows のユーザー名 または メールアドレス"]}],
#    "templates":[{"name":"週報の督促","channels":["表示名"],"subject":"","text":"{name}さん、{date} 締切の週報の提出をお願いします。"}]}
# 定型の差し込み：{date}・{time}・{link}（社内の SharePoint・OneDrive の URL）・{name}（names の社員名）だけ。自由文は差し込めない

$script:TeamsMarkerDefault = '〔Claude から送信〕'
# 読んでも外部の内容を取り込まないコネクタのツール（宛先を調べる・自分の情報・投稿そのもの）
$script:TeamsSafeTools = @('teams_list_teams', 'teams_list_channels', 'get_me', 'get_granted_scopes', 'teams_send_channel_message')

function Get-TeamsSerializer {
  [void][Reflection.Assembly]::LoadWithPartialName('System.Web.Extensions')
  $s = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
  $s.MaxJsonLength = [int]::MaxValue
  return $s
}

function Get-TeamsItem($d, [string]$key) {
  if ($d -is [System.Collections.Generic.IDictionary[string, object]] -and $d.ContainsKey($key)) { return $d[$key] }
  return $null
}

function Get-TeamsList($v) {
  if ($null -eq $v) { return @() }
  if ($v -is [string]) { return @($v) }
  return @($v)
}

# 改行をそろえ、空白の並びを 1 つにする（本人の本文との照合用）
function Get-TeamsNorm([string]$s) {
  return [regex]::Replace($s.Replace("`r`n", "`n").Trim(), '\s+', ' ')
}

# 会話記録の 1 件のツール呼び出しが、外部の内容を読むものか。読むものなら理由を返す
function Get-TeamsTaint([string]$name, $inp, [string]$cwd) {
  if ($name -eq 'WebFetch' -or $name -eq 'WebSearch') { return "Web の取得（$name）" }
  if (@('Agent', 'Task', 'Workflow') -contains $name) { return "サブエージェント（$name）" }
  if (@('Read', 'Grep', 'NotebookRead') -contains $name) {
    $p = [string](Get-TeamsItem $inp 'file_path')
    if (-not $p) { $p = [string](Get-TeamsItem $inp 'path') }
    if (-not $p) { $p = [string](Get-TeamsItem $inp 'notebook_path') }
    if (-not $p -or -not $cwd) { return $null }
    $full = Resolve-ToolPath $p $cwd
    $base = Resolve-ToolPath $cwd ''
    if (-not $full -or -not $base) { return "作業フォルダ外のファイル（$name）" }
    $base = $base.TrimEnd('\') + '\'
    if (-not ($full + '\').StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { return "作業フォルダ外のファイル（$name）" }
    return $null
  }
  if ($name -eq 'Bash' -or $name -eq 'PowerShell') {
    $c = [string](Get-TeamsItem $inp 'command')
    if ([regex]::IsMatch($c, 'https?://|(^|[\s;&|(`])(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)(\.exe)?(\s|$)|(^|[\s;&|(])gh(\.exe)?\s+(issue|pr|api|release|gist|search|repo\s+view)\b|(^|[\s;&|(])git(\.exe)?\s+(clone|pull|fetch)\b', 'IgnoreCase')) {
      return '外部から取得するコマンド'
    }
    return $null
  }
  if ($name.StartsWith('mcp__')) {
    $rest = $name.Substring(5)
    $i = $rest.IndexOf('__')
    $server = if ($i -ge 0) { $rest.Substring(0, $i) } else { $rest }
    $short = if ($i -ge 0) { $rest.Substring($i + 2) } else { $rest }
    if ($server.StartsWith('ccd_') -or $server -eq 'visualize') { return $null }
    if ($script:TeamsSafeTools -contains $short) { return $null }
    return "コネクタ・ブラウザでの読み取り（$short）"
  }
  return $null
}

# 利用者がチャットに書いた文から、アプリが差し込む知らせ（別のセッション・サブエージェント・CI の報告など）を除く
function Get-TeamsPromptText([string]$s) {
  return [regex]::Replace($s, '<(system-reminder|task-notification|side-sessions-event|ci-monitor-event|local-command-stdout|local-command-stderr)\b[^>]*>[\s\S]*?</\1>', ' ')
}

# 定型を正規表現にする。使えない差し込みがあれば $null
function Get-TeamsTemplateRegex([string]$text, $names) {
  $map = @{
    'date' = '(\d{4}[-/年])?\d{1,2}[-/月]\d{1,2}日?([（(][月火水木金土日][）)])?'
    'time' = '\d{1,2}[:：]\d{2}|\d{1,2}時(\d{1,2}分|半)?'
    'link' = 'https://kusakabe(-my)?\.sharepoint\.com/[^\s<>"]+'
  }
  $nameList = @(Get-TeamsList $names | Where-Object { $_ } | ForEach-Object { [regex]::Escape([string]$_) })
  $map['name'] = if ($nameList.Count -gt 0) { '(' + ($nameList -join '|') + ')' } else { '(?!)' }
  $norm = $text.Replace("`r`n", "`n").Trim()
  $sb = [System.Text.StringBuilder]::new('^')
  $pos = 0
  foreach ($m in [regex]::Matches($norm, '\{([a-z]+)\}')) {
    [void]$sb.Append([regex]::Escape($norm.Substring($pos, $m.Index - $pos)))
    $k = $m.Groups[1].Value
    if (-not $map.ContainsKey($k)) { return $null }
    [void]$sb.Append('(?:' + $map[$k] + ')')
    $pos = $m.Index + $m.Length
  }
  [void]$sb.Append([regex]::Escape($norm.Substring($pos)) + '$')
  return $sb.ToString()
}

function Get-TeamsLogPath {
  return [IO.Path]::Combine($env:LOCALAPPDATA, 'ClaudeGuard', 'teams-post.log')
}

# 確認を省いてよいか。@{ Ok = $true/$false; Reason = 省けない理由; ... } を返す
function Test-TeamsAutoPost([string]$raw, [string]$cwd) {
  $ng = { param($r) @{ Ok = $false; Reason = $r } }
  $jss = Get-TeamsSerializer
  try { $policy = $jss.DeserializeObject([Environment]::GetEnvironmentVariable('KUSAKABE_GUARD_TEAMS_ALLOW')) } catch { return (& $ng '許可リストの設定を読めません') }
  try { $hook = $jss.DeserializeObject($raw) } catch { return (& $ng 'ツールへの入力を読めません') }
  $inp = Get-TeamsItem $hook 'tool_input'
  $teamId = [string](Get-TeamsItem $inp 'teamId')
  $channelId = [string](Get-TeamsItem $inp 'channelId')

  # 1. 宛先と利用者
  $entry = $null
  foreach ($c in (Get-TeamsList (Get-TeamsItem $policy 'channels'))) {
    if ([string]::Equals([string](Get-TeamsItem $c 'teamId'), $teamId, 'OrdinalIgnoreCase') -and [string]::Equals([string](Get-TeamsItem $c 'channelId'), $channelId, 'OrdinalIgnoreCase')) { $entry = $c; break }
  }
  if (-not $entry) { return (& $ng '許可リストにない宛先です') }
  $dest = [string](Get-TeamsItem $entry 'name')
  $who = @("$env:USERNAME".ToLowerInvariant())
  if ($env:CLAUDE_CODE_USER_EMAIL) { $who += $env:CLAUDE_CODE_USER_EMAIL.ToLowerInvariant() }
  $users = @(Get-TeamsList (Get-TeamsItem $entry 'users') | ForEach-Object { ([string]$_).ToLowerInvariant() })
  if (-not ($users | Where-Object { $who -contains $_ })) { return (& $ng "この宛先（$dest）を確認なしで使える人に入っていません") }

  # 2. 本文の形と表記
  $bodyType = [string](Get-TeamsItem $inp 'bodyType')
  if ($bodyType -and $bodyType -ne 'text') { return (& $ng 'HTML の本文は対象外です') }
  if (@(Get-TeamsList (Get-TeamsItem $inp 'mentions')).Count -gt 0) { return (& $ng 'メンション付きの投稿は対象外です') }
  $body = ([string](Get-TeamsItem $inp 'body')).Replace("`r`n", "`n").Trim()
  $marker = [string](Get-TeamsItem $policy 'marker')
  if (-not $marker) { $marker = $script:TeamsMarkerDefault }
  if ($body.StartsWith($marker)) { $rest = $body.Substring($marker.Length).Trim() }
  elseif ($body.EndsWith($marker)) { $rest = $body.Substring(0, $body.Length - $marker.Length).Trim() }
  else { return (& $ng "本文の先頭か末尾に「$marker」の表記がありません") }
  if (-not $rest) { return (& $ng '本文が空です') }
  $subject = ([string](Get-TeamsItem $inp 'subject')).Trim()

  # 3・4. 会話記録：外部の内容を読んだか・利用者が書いた文
  $tp = [string](Get-TeamsItem $hook 'transcript_path')
  if (-not $tp -or -not [IO.File]::Exists($tp)) { return (& $ng '会話記録を読めないため、外部の内容を読んでいないか確かめられません') }
  $prompts = [System.Collections.Generic.List[string]]::new()
  try {
    $fs = [IO.FileStream]::new($tp, 'Open', 'Read', 'ReadWrite')
    $sr = [IO.StreamReader]::new($fs, $script:Utf8)
    while ($null -ne ($line = $sr.ReadLine())) {
      if ($line.Contains('"tool_use"')) {
        $o = $jss.DeserializeObject($line)
        foreach ($it in (Get-TeamsList (Get-TeamsItem (Get-TeamsItem $o 'message') 'content'))) {
          if ((Get-TeamsItem $it 'type') -ne 'tool_use') { continue }
          $t = Get-TeamsTaint ([string](Get-TeamsItem $it 'name')) (Get-TeamsItem $it 'input') $cwd
          if ($t) { $sr.Close(); return (& $ng "この会話で外部の内容を読んでいます（$t）") }
        }
      } elseif ([regex]::IsMatch($line, '"type"\s*:\s*"user"') -and -not $line.Contains('"tool_result"')) {
        $o = $jss.DeserializeObject($line)
        if ((Get-TeamsItem $o 'isMeta') -eq $true -or (Get-TeamsItem $o 'isSidechain') -eq $true) { continue }
        $content = Get-TeamsItem (Get-TeamsItem $o 'message') 'content'
        if ($content -is [string]) { $prompts.Add((Get-TeamsNorm (Get-TeamsPromptText $content))) }
        else {
          foreach ($it in (Get-TeamsList $content)) {
            if ((Get-TeamsItem $it 'type') -eq 'text') { $prompts.Add((Get-TeamsNorm (Get-TeamsPromptText ([string](Get-TeamsItem $it 'text'))))) }
          }
        }
      }
    }
    $sr.Close()
  } catch { return (& $ng '会話記録を読めないため、外部の内容を読んでいないか確かめられません') }

  # 3. 定型か、利用者が書いた本文そのままか
  $kind = $null
  foreach ($tpl in (Get-TeamsList (Get-TeamsItem $policy 'templates'))) {
    $chs = @(Get-TeamsList (Get-TeamsItem $tpl 'channels'))
    if ($chs.Count -gt 0 -and -not ($chs -contains $dest)) { continue }
    if ($subject -ne ([string](Get-TeamsItem $tpl 'subject')).Trim()) { continue }
    $re = Get-TeamsTemplateRegex ([string](Get-TeamsItem $tpl 'text')) (Get-TeamsItem $policy 'names')
    if ($re -and [regex]::IsMatch($rest, $re)) { $kind = '定型：' + [string](Get-TeamsItem $tpl 'name'); break }
  }
  if (-not $kind) {
    $nb = Get-TeamsNorm $rest
    $ns = Get-TeamsNorm $subject
    foreach ($p in $prompts) {
      if ($p.Contains($nb) -and (-not $ns -or $p.Contains($ns))) { $kind = '本人の本文'; break }
    }
  }
  if (-not $kind) { return (& $ng '本文が定型にも、利用者がチャットに書いた本文にも一致しません（Claude が書いた文面は確認が要ります）') }

  # 5. 件数の上限
  $daily = [int](Get-TeamsItem $policy 'daily_limit'); if ($daily -le 0) { $daily = 10 }
  $perDest = [int](Get-TeamsItem $policy 'per_dest_limit'); if ($perDest -le 0) { $perDest = 3 }
  $today = [DateTime]::Now.ToString('yyyy-MM-dd')
  $nAll = 0; $nDest = 0
  $log = Get-TeamsLogPath
  if ([IO.File]::Exists($log)) {
    foreach ($l in [IO.File]::ReadAllLines($log, $script:Utf8)) {
      $f = $l.Split("`t")
      if ($f.Count -lt 4 -or -not $f[0].StartsWith($today) -or $f[1] -ne "$env:USERNAME") { continue }
      $nAll++
      if ($f[3] -eq "$teamId/$channelId") { $nDest++ }
    }
  }
  if ($nAll -ge $daily) { return (& $ng "確認なしで送れる 1 日の上限（$daily 件）に達しています") }
  if ($nDest -ge $perDest) { return (& $ng "この宛先（$dest）へ確認なしで送れる 1 日の上限（$perDest 件）に達しています") }

  $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($script:Utf8.GetBytes($body))).Replace('-', '').Substring(0, 16).ToLowerInvariant()
  return @{ Ok = $true; Dest = $dest; DestId = "$teamId/$channelId"; Kind = $kind; Hash = $hash; Len = $body.Length; Body = $body; Subject = $subject }
}

# 確認なしで送った記録。本文は本人の PC の記録にだけ残し、監視へは宛先・種類・ハッシュ・文字数だけを送る
function Write-TeamsAutoLog($r, [string]$tool) {
  try {
    $dir = [IO.Path]::Combine($env:LOCALAPPDATA, 'ClaudeGuard')
    [void][IO.Directory]::CreateDirectory($dir)
    $line = "{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}`t{7}`r`n" -f [DateTime]::Now.ToString('s'), $env:USERNAME, $r.Dest, $r.DestId, $r.Kind, $r.Hash, $r.Len, (ConvertTo-JsonText ($r.Subject + "`n" + $r.Body))
    [IO.File]::AppendAllText((Get-TeamsLogPath), $line, $script:Utf8)
  } catch {}
  Write-GuardLog 'tool-guard' 'H3-auto' "$tool`t$($r.Dest)`t$($r.Kind)"
  Write-GuardEvent 'H3' 'auto' $tool "確認なしの Teams 投稿：$($r.Dest)／$($r.Kind)／sha256:$($r.Hash)／$($r.Len) 文字"
}
