#!/bin/sh
umask 077
LOGF="/var/log/sing-box.log"
if [ -f "$LOGF" ] && [ "$(wc -c < "$LOGF" 2>/dev/null || echo 0)" -gt 524288 ]; then
    if tail -c 204800 "$LOGF" > "${LOGF}.raw" 2>/dev/null && [ -s "${LOGF}.raw" ]; then
        if [ "$(wc -l < "${LOGF}.raw" 2>/dev/null || echo 0)" -gt 1 ]; then
            sed '1d' "${LOGF}.raw" > "${LOGF}.tmp" 2>/dev/null && mv -f "${LOGF}.tmp" "${LOGF}.raw" 2>/dev/null || true
        fi
        cat "${LOGF}.raw" > "$LOGF" 2>/dev/null || : > "$LOGF"
    else
        # 磁盘满 (ENOSPC) 时回退就地清空，避免截断脚本死锁
        : > "$LOGF" 2>/dev/null || true
    fi
    rm -f "${LOGF}.raw" "${LOGF}.tmp" 2>/dev/null || true
    chmod 600 "$LOGF" 2>/dev/null || true
fi
