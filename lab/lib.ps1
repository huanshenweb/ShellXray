# 实验室辅助函数(点号引用：. .\lab\lib.ps1)。脚本内容保持 ASCII，避免 PowerShell 5.1 管道编码问题。
$ErrorActionPreference = 'Continue'

# 在容器里执行一段 sh 脚本(通过 stdin 传入，规避多层引号转义)
function RunIn([string]$container, [string]$script) {
    # PowerShell 会在管道文本末尾追加 CRLF：最后补一行注释，让多出来的 \r 落在注释里而不是最后一条命令上
    $script = ($script -replace "`r`n", "`n") + "`n#"
    $script | docker exec -i $container sh 2>&1
}
function RExec([string]$script) { RunIn 'sxlab-router' $script }
function CExec([string]$script) { RunIn 'sxlab-client' $script }

# 通过 LAN 客户端调用面板 API(自带 cookie jar)，返回 "<body>\n[HTTP code]"
function Api([string]$method, [string]$path, [string]$json = '') {
    $sh = "curl -s -m 30 -b /tmp/cj -c /tmp/cj -X $method 'http://192.168.41.1:8090$path' -H 'Content-Type: application/json' -w '\n[HTTP %{http_code}]'"
    if ($json -ne '') { $sh += " -d '$json'" }
    CExec $sh
}

function Wait-Until([scriptblock]$cond, [int]$timeoutSec = 30, [double]$pollSec = 0.5) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        if (& $cond) { return [math]::Round($sw.Elapsed.TotalSeconds, 1) }
        Start-Sleep -Milliseconds ([int]($pollSec * 1000))
    }
    return -1
}

# 路由器上当前是否挂着透明代理钩子
function Hook-Present { (RExec "iptables -t mangle -S PREROUTING 2>/dev/null | grep -c SHELLXRAY_PRE") -match '^[1-9]' }
# 路由器 DNS 是否可用(从 LAN 客户端解析一个域名)
function Client-Dns-Ok { (CExec "nslookup -timeout=2 -retry=0 example.com 192.168.41.1 >/dev/null 2>&1 && echo OK || echo FAIL") -match 'OK' }
# 客户端到目标站的 HTTP 结果(JSON 文本或空)
function Target-Probe { CExec "curl -s -m 6 http://149.28.20.200:8080/" }

# ---- 持续探测(客户端容器里跑 probe.sh)：用来测量故障注入期间的断网 / 直连 / 代理窗口 ----
function Probe-Start {
    docker cp lab\probe.sh sxlab-client:/probe.sh | Out-Null
    docker exec sxlab-client sh -c "pkill -f /probe.sh 2>/dev/null; true" | Out-Null
    docker exec -d sxlab-client sh /probe.sh /tmp/probe.log | Out-Null
    Start-Sleep -Seconds 2
}
function Probe-Stop { docker exec sxlab-client sh -c "pkill -f /probe.sh 2>/dev/null; true" | Out-Null }
# 解析探测日志：返回按时间排序的 (秒, 状态, dns) 对象数组
function Probe-Data {
    $raw = docker exec sxlab-client cat /tmp/probe.log
    $rows = @()
    foreach ($l in $raw) { $p = $l.Trim().Split(' '); if ($p.Count -eq 3) { $rows += [pscustomobject]@{ T = [int64]$p[0]; H = $p[1]; Dns = $p[2] } } }
    $rows
}
# 把探测结果压缩成连续区段，便于一眼看出「代理->断网->直连->代理」的过程
function Probe-Segments($rows, [int64]$since = 0) {
    $segs = @(); $cur = $null
    foreach ($r in ($rows | Where-Object { $_.T -ge $since })) {
        $key = "$($r.H)/dns=$($r.Dns)"
        if ($cur -and $cur.Key -eq $key) { $cur.End = $r.T; $cur.N++ }
        else { if ($cur) { $segs += $cur }; $cur = [pscustomobject]@{ Key = $key; Start = $r.T; End = $r.T; N = 1 } }
    }
    if ($cur) { $segs += $cur }
    $t0 = if ($segs.Count) { $segs[0].Start } else { 0 }
    $segs | ForEach-Object { "{0,4}s ~ {1,4}s  {2,-18} x{3}" -f ($_.Start - $t0), ($_.End - $t0), $_.Key, $_.N }
}
function Now-Epoch { [int64]((RExec "date +%s") -join '').Trim() }
function Panel-Pid  { ((RExec "pidof shellxray") -join ' ').Trim() }
function Xray-Pids  { ((RExec "pidof xray") -join ' ').Trim() }
function Login-Lab  { Api POST /api/auth/login '{"password":"lab-pass-123"}' | Out-Null }
function State-Brief {
    $raw = ((Api GET /api/state) -join '')
    ($raw | Select-String -Pattern '"running":(true|false)|"proxy_enabled":(true|false)|"circuit_open":(true|false)' -AllMatches | ForEach-Object { ($_.Matches.Value) -join ' ' })
}
function Panel-Logs([int]$n = 12) {
    ((Api GET /api/logs) -join '') | Select-String -Pattern '"line":"[^"]*"' -AllMatches | ForEach-Object { $_.Matches.Value } | Select-Object -Last $n
}

# 带 JSON 请求体的 API 调用(正文通过 heredoc 传入，避免 PowerShell/sh 双重转义)
function ApiBody([string]$method, [string]$path, [string]$json) {
    $sh = "curl -s -m 60 -b /tmp/cj -c /tmp/cj -X $method 'http://192.168.41.1:8090$path' -H 'Content-Type: application/json' -w '\n[HTTP %{http_code}]' --data-binary @- <<'SXEOF'`n$json`nSXEOF"
    CExec $sh
}
