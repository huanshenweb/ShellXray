param(
    [ValidateSet("all", "docker", "arm64")]
    [string]$Target = "all",
    # 默认行为不变：构建 amd64 后会热部署进正在运行的 shellxray-router 容器。
    # 加上 -NoDeploy 则只构建、不触碰任何正在运行的容器。
    [switch]$NoDeploy
)

$ErrorActionPreference = "Stop"
$pyScripts = (python -c "import sysconfig; print(sysconfig.get_path('scripts'))").Trim()
$zigDir = (python -c "import ziglang, os; print(os.path.dirname(ziglang.__file__))").Trim()
$env:PATH = "$env:USERPROFILE\.cargo\bin;$zigDir;$pyScripts;$env:LOCALAPPDATA\mise\shims;$env:PATH"

Write-Host "==> [1/3] Building Vue 3 v2rayN-style Frontend..." -ForegroundColor Cyan
Push-Location "$PSScriptRoot\frontend"
npm run build
Pop-Location

New-Item -ItemType Directory -Force -Path "$PSScriptRoot\dist" | Out-Null

Push-Location "$PSScriptRoot\backend"

if ($Target -eq "all" -or $Target -eq "docker") {
    Write-Host "==> [2/3] Cross-compiling static x86_64-unknown-linux-musl (ShellXray + SS-Veil Server)..." -ForegroundColor Cyan
    cargo zigbuild --release --target x86_64-unknown-linux-musl --bins
    Copy-Item -Force "target\x86_64-unknown-linux-musl\release\shellxray" "$PSScriptRoot\dist\shellxray-linux-amd64"
    Copy-Item -Force "target\x86_64-unknown-linux-musl\release\ssveil-server" "$PSScriptRoot\dist\ssveil-server-linux-amd64"
}

if ($Target -eq "all" -or $Target -eq "arm64") {
    Write-Host "==> [3/3] Cross-compiling static aarch64-unknown-linux-musl (for Xiaomi Redmi AX6000)..." -ForegroundColor Cyan
    cargo zigbuild --release --target aarch64-unknown-linux-musl --bin shellxray
    Copy-Item -Force "target\aarch64-unknown-linux-musl\release\shellxray" "$PSScriptRoot\dist\shellxray-linux-arm64"
}

Pop-Location

Get-ChildItem "$PSScriptRoot\dist\*-linux-*" | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}} | Format-Table -AutoSize

if ($NoDeploy) {
    Write-Host "==> -NoDeploy: 仅构建，未触碰任何正在运行的容器。" -ForegroundColor Yellow
}
elseif (($Target -eq "all" -or $Target -eq "docker") -and (docker ps -q -f "name=^shellxray-router$" 2>$null)) {
    Write-Host "==> Hot-deploying shellxray-linux-amd64 into running shellxray-router container..." -ForegroundColor Green
    docker cp "$PSScriptRoot\dist\shellxray-linux-amd64" shellxray-router:/data/ShellXray/shellxray.new
    docker exec shellxray-router sh -c "chmod +x /data/ShellXray/shellxray.new && mv -f /data/ShellXray/shellxray.new /data/ShellXray/shellxray && killall shellxray 2>/dev/null || true"
}
