# Sharizilla-NatNet Windows One-Line Local Launcher (Control Plane)
# Usage: irm https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/install.ps1 | iex
# Safe by design: installs ONLY into your local machine ($HOME\.natnet-cli), never touches any VPS.

$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:NATNET_REPO_URL) { $env:NATNET_REPO_URL } else { "https://github.com/Sharizilla/Sharizilla-NatNet.git" }
$InstallDir = if ($env:NATNET_HOME) { $env:NATNET_HOME } else { Join-Path $HOME ".natnet-cli" }

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Sharizilla-NatNet 本地控制面安装引导 (Windows)" -ForegroundColor Cyan
Write-Host " 安装目录: $InstallDir" -ForegroundColor Gray
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "未检测到 git，请先安装 Git for Windows: https://git-scm.com/download/win"
}

$PyCmd = $null
if (Get-Command python -ErrorAction SilentlyContinue) {
    $PyCmd = "python"
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $PyCmd = "py"
} else {
    throw "未检测到 Python 3.10+，请先安装 Python: https://www.python.org/downloads/"
}

if (Test-Path (Join-Path $InstallDir ".git")) {
    Write-Host "[1/3] 更新现有仓库..." -ForegroundColor Green
    git -C $InstallDir pull --ff-only
} else {
    Write-Host "[1/3] 克隆仓库..." -ForegroundColor Green
    git clone --depth 1 $RepoUrl $InstallDir
}

$VenvDir = Join-Path $InstallDir ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    Write-Host "[2/3] 创建隔离 Python 虚拟环境并安装依赖..." -ForegroundColor Green
    & $PyCmd -m venv $VenvDir
} else {
    Write-Host "[2/3] 校验并同步 Python 依赖..." -ForegroundColor Green
}

& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -r (Join-Path $InstallDir "requirements.txt") --quiet

Write-Host "[3/3] 启动中文交互菜单 (下次可直接运行: & '$VenvPy' '$InstallDir\natnet.py')`n" -ForegroundColor Green
& $VenvPy (Join-Path $InstallDir "natnet.py") menu
