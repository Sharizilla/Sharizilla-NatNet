#!/bin/sh
# Ensure SSH pubkey-only hardening survives container restarts or runman re-injections
HARDEN_RC=0
if [ -s /root/.ssh/authorized_keys ]; then
    mkdir -p /etc/ssh/sshd_config.d
    rm -f /etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config.d/*runman*.conf
    if [ -f /etc/ssh/sshd_config.d/00-00-hardening.conf ]; then
        cp -p /etc/ssh/sshd_config.d/00-00-hardening.conf /etc/ssh/sshd_config.d/00-00-hardening.conf.bak 2>/dev/null || true
    fi
    cat << 'EOF' > /etc/ssh/sshd_config.d/00-00-hardening.conf.new
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
EOF
    chmod 644 /etc/ssh/sshd_config.d/00-00-hardening.conf.new
    mv -f /etc/ssh/sshd_config.d/00-00-hardening.conf.new /etc/ssh/sshd_config.d/00-00-hardening.conf
    if /usr/sbin/sshd -t 2>/dev/null; then
        rm -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak 2>/dev/null || true
        pid=$(cat /run/sshd.pid 2>/dev/null || pgrep -o sshd)
        [ -n "$pid" ] && kill -HUP "$pid" 2>/dev/null || true
    else
        if [ -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak ]; then
            mv -f /etc/ssh/sshd_config.d/00-00-hardening.conf.bak /etc/ssh/sshd_config.d/00-00-hardening.conf
        else
            rm -f /etc/ssh/sshd_config.d/00-00-hardening.conf
        fi
        HARDEN_RC=1
    fi
fi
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
exit "$HARDEN_RC"
