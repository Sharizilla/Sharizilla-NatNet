#!/bin/sh
# Sharizilla-NatNet Local Control Plane Launcher (Linux / macOS)
# Usage: curl -fsSL https://raw.githubusercontent.com/Sharizilla/Sharizilla-NatNet/main/install.sh | sh
# Safe by design: installs ONLY into your local machine ($HOME/.natnet-cli), never touches any VPS.

set -eu

REPO_URL="${NATNET_REPO_URL:-https://github.com/Sharizilla/Sharizilla-NatNet.git}"
INSTALL_DIR="${NATNET_HOME:-$HOME/.natnet-cli}"

printf '==========================================================\n'
printf ' Sharizilla-NatNet 本地控制面安装引导 (Linux/macOS)\n'
printf ' 安装目录: %s\n' "$INSTALL_DIR"
printf '==========================================================\n'

command -v git >/dev/null 2>&1 || {
    printf '[Error] 未检测到 git，请先安装 git。\n' >&2
    exit 1
}

if command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="python"
else
    printf '[Error] 未检测到 Python 3.10+，请先安装 python3。\n' >&2
    exit 1
fi

if [ -d "$INSTALL_DIR/.git" ]; then
    printf '[1/3] 更新现有仓库...\n'
    git -C "$INSTALL_DIR" pull --ff-only
else
    printf '[1/3] 克隆仓库...\n'
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

VENV_DIR="$INSTALL_DIR/.venv"
VENV_PY="$VENV_DIR/bin/python"
if [ ! -x "$VENV_PY" ]; then
    printf '[2/3] 创建隔离 Python 虚拟环境并安装依赖...\n'
    "$PY_BIN" -m venv "$VENV_DIR" || {
        printf '[Error] 创建 venv 失败，Debian/Ubuntu 可先执行: sudo apt install python3-venv\n' >&2
        exit 1
    }
else
    printf '[2/3] 校验并同步 Python 依赖...\n'
fi

"$VENV_PY" -m pip install --upgrade pip --quiet
"$VENV_PY" -m pip install -r "$INSTALL_DIR/requirements.txt" --quiet

printf '[3/3] 启动中文交互菜单 (下次可直接运行: %s %s/natnet.py)\n\n' "$VENV_PY" "$INSTALL_DIR"
if [ ! -t 0 ] && ( : < /dev/tty ) 2>/dev/null; then
    exec "$VENV_PY" "$INSTALL_DIR/natnet.py" menu < /dev/tty
else
    exec "$VENV_PY" "$INSTALL_DIR/natnet.py" menu
fi
