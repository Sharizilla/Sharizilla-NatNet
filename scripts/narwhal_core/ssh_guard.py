"""SSH/SFTP atomic transport, SSH hardening, and Fail-Closed anti-self-disconnect guard."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import os
import re
import shlex
import socket
import threading
import time
import urllib.parse
import urllib.request
import uuid
import paramiko

from .constants import (
    BOOT_HARDENING_SCRIPT,
    DEFAULT_KNOWN_HOSTS,
    DEFAULT_SSH_KEY,
    DEFAULT_SSH_PUBKEY,
    file_lock,
)
from .registry import load_registry

_KNOWN_HOSTS_LOCK = threading.RLock()
_RELAY_DNS_LOCK = threading.RLock()
_RELAY_HOST_DNS_CACHE: dict[str, set[str]] = {}

# Silence noisy background transport thread tracebacks on TCP RST / banner drops
logging.getLogger("paramiko").setLevel(logging.CRITICAL)


def _sftp_write_atomic(ssh: paramiko.SSHClient, remote_path: str, content: str, mode: int = 0o644) -> None:
    """Atomically write a UTF-8 text file on remote host via .new temp file + chmod + mv -f."""
    tmp_remote = f"{remote_path}.new.{os.getpid()}.{threading.get_ident()}"
    parent = os.path.dirname(remote_path)
    if parent:
        _ssh_exec(ssh, f"mkdir -p {shlex.quote(parent)}")
    sftp = ssh.open_sftp()
    try:
        with sftp.open(tmp_remote, "w") as f:
            f.write(content.replace("\r\n", "\n"))
    finally:
        sftp.close()
    rc, out, err = _ssh_exec(
        ssh,
        f"chmod {mode:o} {shlex.quote(tmp_remote)} && mv -f {shlex.quote(tmp_remote)} {shlex.quote(remote_path)}",
        timeout=15,
    )
    if rc != 0:
        _ssh_exec(ssh, f"rm -f {shlex.quote(tmp_remote)} 2>/dev/null || true", timeout=10)
        raise RuntimeError(f"远端原子写入失败 ({remote_path}): {out} {err}")


def _normalize_ip(addr: str, require_global: bool = False) -> str:
    """Normalize an IPv4/IPv6 literal (unmapping ::ffff:x.x.x.x); optionally require global routable IP."""
    s = str(addr or "").strip()
    if not s:
        return ""
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    ip_obj = ipaddress.ip_address(s)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if require_global and not ip_obj.is_global:
        raise ValueError(f"非公网 IP 地址: {ip_obj}")
    return str(ip_obj)


def _append_known_host_safe(kh_path: str, hostname: str, key) -> None:
    """Thread/process-safe append of a single TOFU host key line without ever truncating user global known_hosts."""
    line = f"{hostname} {key.get_name()} {key.get_base64()}\n"
    with _KNOWN_HOSTS_LOCK, file_lock(kh_path + ".lock"):
        parent = os.path.dirname(kh_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        existing_lines: list[str] = []
        if os.path.isfile(kh_path):
            try:
                with open(kh_path, "r", encoding="utf-8", errors="replace") as rf:
                    existing_lines = rf.readlines()
            except OSError:
                return
        entry_prefix = f"{hostname} {key.get_name()} "
        for ln in existing_lines:
            if ln.startswith(entry_prefix):
                return
        need_nl = bool(existing_lines) and not existing_lines[-1].endswith("\n")
        with open(kh_path, "a", encoding="utf-8", newline="\n") as af:
            if need_nl:
                af.write("\n")
            af.write(line)


def remove_known_host_entries(
    host_ip: str,
    ssh_port: int = None,
    remove_bare_ip: bool = True,
    kh_path: str = DEFAULT_KNOWN_HOSTS,
) -> int:
    """线程/进程安全清理已退役容器的 known_hosts 指纹（支持共享母鸡 IP 场景仅精准移除 [IP]:ssh_port）。"""
    try:
        norm_ip = _normalize_ip(host_ip)
    except ValueError:
        return 0
    if not norm_ip:
        return 0
    ip_l = norm_ip.lower()
    bracket_ip = f"[{ip_l}]"
    bracket_prefix = f"[{ip_l}]:"
    port_val = int(ssh_port) if ssh_port else None

    def _matches_host_token(tok: str) -> bool:
        t = tok.strip().lower()
        if not t:
            return False
        if port_val is not None:
            if t == f"[{ip_l}]:{port_val}":
                return True
            if remove_bare_ip and t in (ip_l, bracket_ip):
                return True
            return False
        if remove_bare_ip and t in (ip_l, bracket_ip):
            return True
        return t.startswith(bracket_prefix)

    with _KNOWN_HOSTS_LOCK, file_lock(kh_path + ".lock"):
        if not os.path.isfile(kh_path):
            return 0
        try:
            with open(kh_path, "r", encoding="utf-8", errors="replace") as rf:
                lines = rf.readlines()
        except OSError:
            return 0

        kept_lines: list[str] = []
        removed_count = 0
        for raw_ln in lines:
            stripped = raw_ln.strip()
            if not stripped or stripped.startswith("#"):
                kept_lines.append(raw_ln)
                continue
            parts = stripped.split(None, 1)
            if len(parts) < 2:
                kept_lines.append(raw_ln)
                continue
            host_field, rest = parts[0], parts[1]
            tokens = host_field.split(",")
            rem_tokens = [tk for tk in tokens if not _matches_host_token(tk)]
            if len(rem_tokens) == len(tokens):
                kept_lines.append(raw_ln)
            elif not rem_tokens:
                removed_count += 1
            else:
                removed_count += 1
                kept_lines.append(f"{','.join(rem_tokens)} {rest}\n")

        if removed_count > 0:
            tmp_kh = f"{kh_path}.tmp.{os.getpid()}.{threading.get_ident()}"
            try:
                with open(tmp_kh, "w", encoding="utf-8", newline="\n") as wf:
                    for ln in kept_lines:
                        wf.write(ln if ln.endswith("\n") else (ln + "\n"))
                os.replace(tmp_kh, kh_path)
            finally:
                if os.path.exists(tmp_kh):
                    try:
                        os.remove(tmp_kh)
                    except OSError:
                        pass
        return removed_count


class _TofuHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):
        client._host_keys.add(hostname, key.get_name(), key)
        kh_file = getattr(client, "_host_keys_filename", None)
        if kh_file and getattr(client, "_host_keys_loaded_ok", True):
            try:
                _append_known_host_safe(kh_file, hostname, key)
            except Exception:
                pass


class _JumpManagedSSHClient(paramiko.SSHClient):
    """SSHClient subclass that automatically closes underlying stdio jump channel & jump SSH client."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._jump_chan = None
        self._jump_ssh = None
        self._via_jump_label = ""

    def close(self):
        try:
            super().close()
        finally:
            if self._jump_chan is not None:
                try:
                    self._jump_chan.close()
                except Exception:
                    pass
                self._jump_chan = None
            if self._jump_ssh is not None:
                try:
                    self._jump_ssh.close()
                except Exception:
                    pass
                self._jump_ssh = None


def _new_ssh_client() -> paramiko.SSHClient:
    ssh = _JumpManagedSSHClient()
    os.makedirs(os.path.dirname(DEFAULT_KNOWN_HOSTS), exist_ok=True)
    loaded_ok = True
    if os.path.exists(DEFAULT_KNOWN_HOSTS):
        try:
            with _KNOWN_HOSTS_LOCK:
                ssh.load_host_keys(DEFAULT_KNOWN_HOSTS)
        except Exception:
            loaded_ok = False
    ssh._host_keys_filename = DEFAULT_KNOWN_HOSTS
    ssh._host_keys_loaded_ok = loaded_ok
    ssh.set_missing_host_key_policy(_TofuHostKeyPolicy())
    return ssh


def _resolve_ssh_jump_plan(target_ip: str, reg: dict = None) -> tuple[list[tuple[str, int, str]], bool]:
    """Return ([(jump_ip, jump_port, jump_label), ...], prefer_jump) from managed registry VMs."""
    try:
        r = reg if isinstance(reg, dict) else load_registry()
    except Exception:
        return [], False
    vms = (r.get("vms") or {}) if isinstance(r, dict) else {}
    target_vm = None
    for vid, vinfo in vms.items():
        if not isinstance(vinfo, dict):
            continue
        raw_h = str(vinfo.get("host") or "").strip()
        if not raw_h:
            continue
        try:
            if _normalize_ip(raw_h, require_global=True) == target_ip:
                target_vm = vinfo
                break
        except ValueError:
            continue

    pref_jump_vid = str((target_vm or {}).get("ssh_jump_vm_id") or "").strip().lower()
    prefer_jump = bool(target_vm and (target_vm.get("cn_direct_blocked") or pref_jump_vid))

    scored: list[tuple[int, str, str, int, str]] = []
    for vid, vinfo in vms.items():
        if not isinstance(vinfo, dict) or vinfo.get("cn_direct_blocked"):
            continue
        raw_h = str(vinfo.get("host") or "").strip()
        if not raw_h:
            continue
        try:
            j_ip = _normalize_ip(raw_h, require_global=True)
        except ValueError:
            continue
        if j_ip == target_ip:
            continue
        j_port = int(vinfo.get("ssh_port") or 22)
        j_lbl = str(vinfo.get("label") or str(vid)[:8])
        vid_l = str(vid).lower()
        is_pref = bool(pref_jump_vid and (vid_l == pref_jump_vid or vid_l.startswith(pref_jump_vid)))
        is_narwhal = str(vinfo.get("provider") or "narwhal").lower() == "narwhal"
        prio = 0 if is_pref else (1 if is_narwhal else 2)
        scored.append((prio, vid_l, j_ip, j_port, j_lbl))

    scored.sort(key=lambda item: (item[0], item[1]))
    return [(ip_s, p_i, lbl_s) for _, _, ip_s, p_i, lbl_s in scored], prefer_jump


def connect_ssh(
    host: str,
    port: int,
    fallback_password: str = None,
    allow_jump: bool = True,
    username: str = "root",
    ssh_key_path: str = None,
) -> paramiko.SSHClient:
    """Connect via SSH key first (persisting TOFU host key safely), with optional single-hop overseas stdio nc jump fallback on CN TCP block."""
    host_str = str(host or "").strip()
    try:
        host = _normalize_ip(host_str, require_global=True)
    except ValueError:
        raise RuntimeError(
            f"[防 AGY 自断联硬熔断] 拒绝连接非原始公网 IP ({host_str!r})！铁律要求仅连原始公网 IP，防止 TUN 误路由进目标隧道触发自杀断联。"
        )
    eff_user = str(username or "root").strip() or "root"
    eff_key = os.path.expanduser(ssh_key_path) if ssh_key_path else DEFAULT_SSH_KEY

    def _attempt_connect(open_sock_fn=None, conn_timeout: int = 12, jump_label: str = "") -> tuple[paramiko.SSHClient | None, Exception | None, Exception | None, bool]:
        """Try key auth (and optional password fallback on AuthenticationException). Returns (ssh, key_err, pw_err, auth_rejected)."""
        k_err = None
        p_err = None
        can_pw_fallback = False
        auth_rejected = False
        if os.path.exists(eff_key):
            ssh_c = _new_ssh_client()
            j_ssh, j_chan = (None, None)
            try:
                pkey = None
                last_key_exc = None
                for kcls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
                    try:
                        pkey = kcls.from_private_key_file(eff_key)
                        break
                    except Exception as ke:
                        last_key_exc = ke
                if pkey is None:
                    raise last_key_exc or ValueError(f"无法解析 SSH 私钥: {eff_key}")
                if open_sock_fn is not None:
                    j_ssh, j_chan = open_sock_fn()
                ssh_c.connect(
                    host,
                    port=int(port),
                    username=eff_user,
                    pkey=pkey,
                    sock=j_chan,
                    allow_agent=False,
                    look_for_keys=False,
                    timeout=conn_timeout,
                    banner_timeout=conn_timeout,
                    auth_timeout=max(15, conn_timeout),
                )
                ssh_c._jump_ssh = j_ssh
                ssh_c._jump_chan = j_chan
                ssh_c._via_jump_label = jump_label
                return ssh_c, None, None, False
            except paramiko.BadHostKeyException:
                for obj in (ssh_c, j_chan, j_ssh):
                    if obj is not None:
                        try:
                            obj.close()
                        except Exception:
                            pass
                raise
            except paramiko.AuthenticationException as e:
                k_err = e
                can_pw_fallback = True
                auth_rejected = True
            except Exception as e:
                k_err = e
            for obj in (ssh_c, j_chan, j_ssh):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass
        else:
            k_err = FileNotFoundError(f"私钥不存在: {DEFAULT_SSH_KEY}")
            can_pw_fallback = True

        if fallback_password and can_pw_fallback:
            ssh_p = _new_ssh_client()
            j_ssh, j_chan = (None, None)
            try:
                if open_sock_fn is not None:
                    j_ssh, j_chan = open_sock_fn()
                ssh_p.connect(
                    host,
                    port=int(port),
                    username=eff_user,
                    password=fallback_password,
                    sock=j_chan,
                    allow_agent=False,
                    look_for_keys=False,
                    timeout=conn_timeout,
                    banner_timeout=conn_timeout,
                    auth_timeout=max(15, conn_timeout),
                )
                ssh_p._jump_ssh = j_ssh
                ssh_p._jump_chan = j_chan
                ssh_p._via_jump_label = jump_label
                return ssh_p, None, None, False
            except paramiko.BadHostKeyException:
                for obj in (ssh_p, j_chan, j_ssh):
                    if obj is not None:
                        try:
                            obj.close()
                        except Exception:
                            pass
                raise
            except paramiko.AuthenticationException as e:
                p_err = e
                auth_rejected = True
            except Exception as e:
                p_err = e
            for obj in (ssh_p, j_chan, j_ssh):
                if obj is not None:
                    try:
                        obj.close()
                    except Exception:
                        pass
        return None, k_err, p_err, auth_rejected

    def _try_jumps(candidates: list[tuple[str, int, str]]) -> tuple[paramiko.SSHClient | None, list[str], bool]:
        j_errors: list[str] = []
        for j_ip, j_port, j_lbl in candidates:
            def _open_jump_sock(j_ip=j_ip, j_port=j_port):
                j_client = connect_ssh(j_ip, j_port, allow_jump=False)
                tr = j_client.get_transport()
                if tr is None or not tr.is_active():
                    j_client.close()
                    raise RuntimeError("jump SSH transport inactive")
                chan = tr.open_session()
                chan.exec_command(f"nc -w 10 {shlex.quote(host)} {int(port)}")
                return j_client, chan

            client, jk_err, jp_err, j_auth_rej = _attempt_connect(
                open_sock_fn=_open_jump_sock, conn_timeout=12, jump_label=j_lbl
            )
            if client is not None:
                return client, j_errors, False
            j_errors.append(f"jump({j_lbl})={jp_err or jk_err}")
            if j_auth_rej:
                return None, j_errors, True
        return None, j_errors, False

    jump_candidates, prefer_jump = _resolve_ssh_jump_plan(host) if allow_jump else ([], False)
    jump_err_notes: list[str] = []
    key_err = None
    pw_err = None

    if prefer_jump and jump_candidates:
        jumped_client, jump_err_notes, auth_rej = _try_jumps(jump_candidates)
        if jumped_client is not None:
            return jumped_client
        if not auth_rej:
            direct_client, key_err, pw_err, _ = _attempt_connect(open_sock_fn=None, conn_timeout=6)
            if direct_client is not None:
                return direct_client
    else:
        direct_client, key_err, pw_err, auth_rej = _attempt_connect(open_sock_fn=None, conn_timeout=12)
        if direct_client is not None:
            return direct_client
        if allow_jump and (not auth_rej) and jump_candidates:
            jumped_client, jump_err_notes, _ = _try_jumps(jump_candidates)
            if jumped_client is not None:
                return jumped_client

    err_parts = [
        f"{label}={err}" for label, err in (("key", key_err), ("password", pw_err)) if err is not None
    ] + jump_err_notes
    err_details = "; ".join(err_parts)
    err_lower = err_details.lower()
    diag_hint = ""
    if any(k in err_lower for k in ("error reading ssh protocol banner", "eoferror", "banner", "timed out", "10054", "reset")):
        diag_hint = "（可能原因：① 目标公网 IP 大陆方向 TCP 被阻断/重置；② 本机 TUN 正选中该目标节点触发 NAT Hairpin 自环）"
    raise RuntimeError(f"无法连接 SSH {host}:{port} [{err_details}]{diag_hint}")


def _ssh_exec(ssh: paramiko.SSHClient, cmd: str, timeout: int = 30):
    _, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
    chan = stdout.channel
    chan.settimeout(0.5)
    out_chunks = []
    err_chunks = []
    deadline = time.monotonic() + float(timeout)
    try:
        while True:
            drained = False
            while chan.recv_ready():
                out_chunks.append(chan.recv(65536))
                drained = True
            while chan.recv_stderr_ready():
                err_chunks.append(chan.recv_stderr(65536))
                drained = True
            if (chan.exit_status_ready() or chan.closed) and not chan.recv_ready() and not chan.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                raise TimeoutError(f"SSH 远端命令执行超时 ({timeout}s)")
            if not drained:
                time.sleep(0.05)
        while chan.recv_ready():
            out_chunks.append(chan.recv(65536))
        while chan.recv_stderr_ready():
            err_chunks.append(chan.recv_stderr(65536))
        rc = chan.recv_exit_status() if chan.exit_status_ready() else -1
    finally:
        try:
            chan.close()
        except Exception:
            pass
    out_text = b"".join(out_chunks).decode("utf-8", errors="replace").strip()
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
    return rc, out_text, err_text


def _get_managed_vm_ips(reg: dict = None) -> set[str]:
    try:
        r = reg if isinstance(reg, dict) else load_registry()
        ips = set()
        for v in (r.get("vms") or {}).values():
            h = str(v.get("host") or "").strip()
            if not h:
                continue
            try:
                ips.add(_normalize_ip(h))
            except ValueError:
                ips.add(h)
        return ips
    except Exception:
        return set()


def _is_local_port_open(port: int, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_env_local_proxy_specs() -> dict[int, str]:
    """解析当前进程环境变量 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY 指向本机的代理端口与协议方案。"""
    specs: dict[int, str] = {}
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        raw = str(os.environ.get(key) or "").strip()
        if not raw:
            continue
        try:
            parsed = urllib.parse.urlparse(raw if "://" in raw else f"http://{raw}")
            host = (parsed.hostname or "").strip().lower()
            if host in ("127.0.0.1", "localhost", "::1") and parsed.port:
                scheme = (parsed.scheme or "http").lower()
                specs.setdefault(int(parsed.port), scheme)
        except Exception:
            continue
    return specs


def _parse_env_local_proxy_ports() -> set[int]:
    """兼容旧调用：返回环境变量指向本机的代理端口集合。"""
    return set(_parse_env_local_proxy_specs().keys())


def _detect_egress_detailed(timeout: int = 5) -> tuple[list[str], list[str], list[str], bool]:
    """
    并发探测本机/AGY 当前活跃出口 IP 集合（覆盖纯 IPv4 端点、CF trace、环境变量非常规端口与 SOCKS5/HTTP 代理）。
    返回 (found_ips, failed_proxy_ports, env_failed_proxy_ports, has_ipv4)。
    """
    ipv4_probes = (
        ("https://api.ipify.org", "plain"),
        ("https://ipv4.icanhazip.com", "plain"),
        ("https://ipinfo.io/ip", "plain"),
    )
    cf_probe = ("https://www.cloudflare.com/cdn-cgi/trace", "trace")
    ua = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    try:
        import requests as _req_mod
    except ImportError:
        _req_mod = None

    def _parse_ip(txt: str, mode: str) -> str:
        if mode == "trace":
            for ln in txt.splitlines():
                if ln.startswith("ip="):
                    cand = ln.split("=", 1)[1].strip()
                    return _normalize_ip(cand)
            return ""
        cand = txt.splitlines()[0].strip() if txt else ""
        if cand:
            return _normalize_ip(cand)
        return ""

    def _parse_trace_loc(txt: str) -> str:
        for ln in txt.splitlines():
            if ln.startswith("loc="):
                return ln.split("=", 1)[1].strip().upper()
        return ""

    def _fetch_text(url: str, proxy_url: str = None) -> str:
        if proxy_url and _req_mod is not None:
            with _req_mod.Session() as sess:
                sess.trust_env = False
                resp = sess.get(url, headers=ua, proxies={"http": proxy_url, "https": proxy_url}, timeout=timeout)
                resp.raise_for_status()
                return resp.text.strip()
        if proxy_url:
            if proxy_url.startswith("socks"):
                raise RuntimeError("urllib 不支持 SOCKS 代理探活且缺少 requests/PySocks")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
            req = urllib.request.Request(url, headers=ua)
            with opener.open(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace").strip()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers=ua)
        with opener.open(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace").strip()

    def _probe_system() -> tuple[list[str], str]:
        ips: list[str] = []
        cf_loc = ""
        for url, mode in ipv4_probes:
            try:
                txt = _fetch_text(url)
                cand = _parse_ip(txt, mode)
                if cand:
                    if cand not in ips:
                        ips.append(cand)
                    if ipaddress.ip_address(cand).version == 4:
                        break
            except Exception:
                continue
        try:
            txt = _fetch_text(cf_probe[0])
            cand = _parse_ip(txt, cf_probe[1])
            cf_loc = _parse_trace_loc(txt)
            if cand and cand not in ips:
                ips.append(cand)
        except Exception:
            pass
        return ips, cf_loc

    env_specs = _parse_env_local_proxy_specs()
    env_proxy_ports = set(env_specs.keys())
    candidate_ports: list[int] = []
    for p in list(env_specs.keys()) + [2080, 7897, 10808, 7890, 6789]:
        if p not in candidate_ports:
            candidate_ports.append(p)
    open_ports = [p for p in candidate_ports if _is_local_port_open(p)]

    def _probe_port(port: int) -> tuple[int, list[str], bool]:
        scheme = env_specs.get(port)
        if scheme:
            if scheme == "socks5":
                schemes_to_try = ["socks5h", "socks5"]
            elif scheme.startswith("socks"):
                schemes_to_try = [scheme]
            else:
                schemes_to_try = [scheme, "socks5h", "socks5"]
        else:
            schemes_to_try = ["http", "socks5h", "socks5"]
        ips: list[str] = []
        ok = False
        for sch in schemes_to_try:
            proxy_url = f"{sch}://127.0.0.1:{port}"
            for url, mode in (ipv4_probes[0], cf_probe, ipv4_probes[1]):
                try:
                    txt = _fetch_text(url, proxy_url=proxy_url)
                    cand = _parse_ip(txt, mode)
                    if cand:
                        if cand not in ips:
                            ips.append(cand)
                        ok = True
                        if ipaddress.ip_address(cand).version == 4:
                            return port, ips, True
                except Exception:
                    continue
            if ok:
                break
        return port, ips, ok

    found: list[str] = []
    succeeded_proxy_ports: list[int] = []
    raw_failed_proxy_ports: list[int] = []
    sys_cf_loc = ""

    def _add(ip_val: str) -> None:
        if ip_val and ip_val not in found:
            found.append(ip_val)

    workers = max(1, min(6, 1 + len(open_ports)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut_sys = ex.submit(_probe_system)
        fut_ports = [ex.submit(_probe_port, p) for p in open_ports]
        sys_ips, sys_cf_loc = fut_sys.result()
        for ip_v in sys_ips:
            _add(ip_v)
        for fut in fut_ports:
            p, pips, ok = fut.result()
            for ip_v in pips:
                _add(ip_v)
            if ok:
                succeeded_proxy_ports.append(p)
            else:
                raw_failed_proxy_ports.append(p)

    # 环境变量明确指向的本地代理端口即使当前未开放监听或探活失败，也纳入 env_failed_proxy_ports（严格 Fail-Closed）
    env_failed_proxy_ports: list[str] = []
    for p in sorted(env_proxy_ports):
        if p not in succeeded_proxy_ports:
            env_failed_proxy_ports.append(f"127.0.0.1:{p}")

    failed_proxy_ports: list[str] = list(env_failed_proxy_ports)
    for port in raw_failed_proxy_ports:
        label_p = f"127.0.0.1:{port}"
        if label_p not in failed_proxy_ports:
            failed_proxy_ports.append(label_p)

    has_v4 = any(ipaddress.ip_address(ip).version == 4 for ip in found)
    return found, failed_proxy_ports, env_failed_proxy_ports, has_v4


def _detect_egress_with_status(timeout: int = 5) -> tuple[list[str], list[str]]:
    """探测本机/AGY 当前活跃出口 IP 集合（向后兼容 2 元组接口）。"""
    found, failed_proxy_ports, _, _ = _detect_egress_detailed(timeout=timeout)
    return found, failed_proxy_ports


def detect_active_proxy_egress_ips(timeout: int = 5) -> list[str]:
    """探测本机 / AGY 当前活跃出口公网 IP 集合（兼顾 TUN/系统代理 与 本地应用代理端口场景）。"""
    found, _ = _detect_egress_with_status(timeout=timeout)
    return found


def _resolve_server_ips_cached(host_or_ip: str) -> set[str]:
    """将节点/relay server（IP 字面量或域名）规范化解析为公网 IP 集合，供链式首跳反查使用（线程安全且不缓存空失败结果）。"""
    s = str(host_or_ip or "").strip()
    if not s:
        return set()
    try:
        return {_normalize_ip(s)}
    except ValueError:
        pass
    key = s.lower()
    with _RELAY_DNS_LOCK:
        cached = _RELAY_HOST_DNS_CACHE.get(key)
        if cached:
            return set(cached)
    resolved: set[str] = set()
    res_box: list = []

    def _lookup() -> None:
        try:
            res_box.append(socket.getaddrinfo(s, None, type=socket.SOCK_STREAM))
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=2.5)
    if res_box:
        for info in res_box[0]:
            addr = info[4][0] if info and info[4] else ""
            if addr:
                try:
                    resolved.add(_normalize_ip(addr))
                except ValueError:
                    pass
    if resolved:
        with _RELAY_DNS_LOCK:
            _RELAY_HOST_DNS_CACHE[key] = set(resolved)
    return resolved


def _find_chain_entry_ips_for_exit(reg: dict, exit_ip: str) -> list[tuple[str, str]]:
    """根据当前出口 IP 递归反查所有上游链式 detour 及 relay_pools（支持域名解析反查）服务端中转入口节点 [(entry_ip, entry_title), ...]。"""
    if not exit_ip:
        return []
    try:
        norm_exit = _normalize_ip(exit_ip)
    except ValueError:
        norm_exit = str(exit_ip).strip()
    nodes = reg.get("nodes") or []
    vms = reg.get("vms") or {}
    title_to_node = {str(n.get("title") or "").strip(): n for n in nodes if n.get("title")}
    found = {}
    queue = [norm_exit]
    visited_ips = {norm_exit}

    while queue:
        cur_ip = queue.pop(0)
        # 1. 反查客户端 detour 链式节点（支持多跳）
        for n in nodes:
            if not n.get("detour"):
                continue
            n_srv = str(n.get("server") or "").strip()
            if cur_ip not in _resolve_server_ips_cached(n_srv):
                continue
            det = str(n.get("detour")).strip()
            parent = title_to_node.get(det)
            parent_srv = str((parent or {}).get("server") or "").strip()
            for eip in _resolve_server_ips_cached(parent_srv):
                if eip and eip != norm_exit:
                    found[eip] = det
                    if eip not in visited_ips:
                        visited_ips.add(eip)
                        queue.append(eip)
        # 2. 反查服务端 relay_pools 落地出口 -> 入口 VM（支持 IP 与域名解析匹配；域名 DNS 解析失败且出口不在纳管 IP 时按 Fail-Closed 保护入口机）
        managed_ips_local = _get_managed_vm_ips(reg)
        for pid, pcfg in (reg.get("relay_pools") or {}).items():
            entry_vid = str(pcfg.get("entry_vm_id") or "")
            entry_vm = vms.get(entry_vid) or {}
            eip_raw = str(entry_vm.get("host") or "").strip()
            try:
                eip = _normalize_ip(eip_raw) if eip_raw else ""
            except ValueError:
                eip = eip_raw
            if not eip or eip == norm_exit:
                continue
            for ex in (pcfg.get("exits") or []):
                ex_srv = str(ex.get("server") or "").strip()
                if not ex_srv:
                    continue
                resolved_ex = _resolve_server_ips_cached(ex_srv)
                dns_failed_for_domain = (not resolved_ex) and (cur_ip not in managed_ips_local)
                if cur_ip in resolved_ex or dns_failed_for_domain:
                    found[eip] = f"{entry_vm.get('label') or entry_vid[:8]} (relay:{pid})"
                    if eip not in visited_ips:
                        visited_ips.add(eip)
                        queue.append(eip)
                    break
    return list(found.items())


def guard_against_self_disconnect(
    target_ip: str,
    label: str = "",
    active_egress_ip: str = None,
    allow_self_restart: bool = False,
    check_chain_entries: bool = True,
    allow_chain_entries: bool = False,
) -> str:
    """
    防 AGY 自断联硬熔断（Fail-Closed）：
    1. 拒绝非原始公网 IP 字面量目标（统一规范化 IPv4/IPv6）；
    2. 探测出口失败、环境变量代理端口失活、或 IPv4 目标缺失 IPv4 出口探测时直接拦截，杜绝 Fail-Open；
    3. 命中当前活跃代理出口所在 VPS 时直接抛出 RuntimeError 中止操作；
    4. check_chain_entries=True 且 allow_chain_entries=False 时同时拦截指向当前活跃出口的链式/服务端中转前置入口节点。
    """
    tgt_raw = str(target_ip or "").strip()
    tgt = ""
    tgt_is_v4 = False
    if tgt_raw:
        try:
            tgt = _normalize_ip(tgt_raw, require_global=True)
            tgt_is_v4 = ipaddress.ip_address(tgt).version == 4
        except ValueError:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 目标地址 {tgt_raw!r} 不是合法原始公网 IP，禁止用域名或私网地址绕过防断联校验！"
            )
    failed_proxy_ports: list[str] = []
    env_failed_proxy_ports: list[str] = []
    has_v4 = False
    if active_egress_ip is not None:
        cur_ips = []
        if active_egress_ip:
            try:
                norm_active = _normalize_ip(active_egress_ip)
                cur_ips = [norm_active]
                has_v4 = ipaddress.ip_address(norm_active).version == 4
            except ValueError:
                cur_ips = [str(active_egress_ip).strip()]
    else:
        cur_ips, failed_proxy_ports, env_failed_proxy_ports, has_v4 = _detect_egress_detailed()
    managed_ips = _get_managed_vm_ips()
    has_v6 = any(
        ipaddress.ip_address(ip).version == 6
        for ip in cur_ips
        if _is_valid_ip_literal(ip)
    )
    eff_check_chain = bool(check_chain_entries and not allow_chain_entries)
    if not allow_self_restart:
        name = f"{label} ({tgt})" if label else (tgt or "目标节点")
        if not cur_ips:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 无法探测当前本机/AGY 活跃代理出口 IP，为防误断联已拒绝操作 {name}！\n"
                "请先确认本机网络/代理出口并非目标节点后再重试，或显式传 --allow-self-restart 覆盖。"
            )
        if env_failed_proxy_ports:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 环境变量配置的本地代理端口 ({', '.join(env_failed_proxy_ports)}) 无法完成出口探活，"
                f"无论其他通道是否可用，为防误断联当前 AGY 会话已拒绝操作 {name}！\n"
                "请检查 HTTP_PROXY/HTTPS_PROXY 对应代理端口状态，或确认安全后显式传 --allow-self-restart。"
            )
        if tgt and tgt_is_v4 and not has_v4:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 仅探测到 IPv6 出口 ({', '.join(cur_ips)})、所有纯 IPv4 出口探针均失败，"
                f"无法排除 IPv4 目标节点 {name} 是当前双栈出口！请恢复 IPv4 探测后再试或显式传 --allow-self-restart。"
            )
        if tgt and (not tgt_is_v4) and not has_v6:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 仅探测到 IPv4 出口 ({', '.join(cur_ips)})、缺失 IPv6 出口探测，"
                f"无法排除 IPv6 目标节点 {name} 是当前双栈出口！请确认 IPv6 路由后再试或显式传 --allow-self-restart。"
            )
        if failed_proxy_ports:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 检测到本机开放代理端口 ({', '.join(failed_proxy_ports)}) 但无法通过 HTTP/SOCKS5 探测代理出口 IP"
                f"（当前仅探测到 {', '.join(cur_ips)}），为防多代理并存场景误操作当前代理节点已拒绝操作 {name}！\n"
                "请检查本地代理端口状态或确认安全后显式传 --allow-self-restart。"
            )
        if tgt and tgt in cur_ips:
            raise RuntimeError(
                f"[防 AGY 自断联硬熔断] 当前本机/AGY 活跃代理出口正是目标节点 {name}！\n"
                "严禁直接停止、删除端口或重启当前所走代理节点（绝不允许赌“闪断自动重连”）。\n"
                "💡 优先无损热部署：仅改门户订阅/分流/客户端限速请用 `update_worker_portal.py` 或 `sync-users --portal-only`；"
                "仅更新流量上报器/密钥请用 `sync-users --hot-only`（全程零重启）；确需改服务端 sing-box 配置请先切走本地代理或加 `--skip-active`。"
            )
        if eff_check_chain and tgt:
            reg_cur = load_registry()
            for cip in cur_ips:
                chain_entries = _find_chain_entry_ips_for_exit(reg_cur, cip)
                matched_entry = next(((eip, etitle) for eip, etitle in chain_entries if eip == tgt), None)
                if matched_entry:
                    raise RuntimeError(
                        f"[防 AGY 自断联硬熔断 · 链式首跳保护] 目标节点 {name} 是当前活跃出口 ({cip}) 的跨洲链式/中转前置入口 ({matched_entry[1]})！\n"
                        "若你当前正通过中转落地链路连接 AGY，停/重启该前置节点同样会立刻断联。\n"
                        "请先切换至非中转直连节点后再操作，或确认当前走直连而非经该首跳中转后显式加 --allow-chain-entries。"
                    )
    for cip in cur_ips:
        if cip in managed_ips:
            return cip
    return cur_ips[0] if cur_ips else ""


def _verify_remote_sshd_hardened(ssh: paramiko.SSHClient) -> None:
    """使用 sshd -T 核验实际生效配置，确保禁用密码登录未被主 sshd_config 顺序或缺失 Include 静默覆盖。"""
    rc, out, err = _ssh_exec(
        ssh,
        "sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) ' || true",
        timeout=15,
    )
    kv = {}
    for ln in (out or "").splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2:
            kv[parts[0].lower()] = parts[1].strip().lower()
    if not kv:
        raise RuntimeError(f"无法通过 sshd -T 核验 SSH 生效加固状态 (rc={rc}): {err}")
    pw_auth = kv.get("passwordauthentication", "")
    root_login = kv.get("permitrootlogin", "")
    if pw_auth != "no" or root_login not in ("prohibit-password", "without-password", "no"):
        raise RuntimeError(
            f"SSH 禁密加固未实际生效（可能主 sshd_config 缺少 Include 或前序配置覆盖）："
            f"passwordauthentication={pw_auth!r}, permitrootlogin={root_login!r}"
        )


def _is_valid_ip_literal(addr: str) -> bool:
    try:
        ipaddress.ip_address(str(addr or "").strip())
        return True
    except ValueError:
        return False


def inject_ssh_pubkey(ssh: paramiko.SSHClient, pubkey_path: str = DEFAULT_SSH_PUBKEY) -> bool:
    """Atomically inject local Ed25519 public key into /root/.ssh/authorized_keys (shared by OpenRC & systemd)."""
    if not pubkey_path or not os.path.exists(pubkey_path):
        return False
    with open(pubkey_path, "r", encoding="utf-8") as f:
        pubkey = f.read().strip()
    if not pubkey:
        return False
    _ssh_exec(
        ssh,
        "mkdir -p /root/.ssh && chmod 700 /root/.ssh && touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys",
    )
    sftp = ssh.open_sftp()
    try:
        with sftp.open("/root/.ssh/authorized_keys", "r") as rf:
            existing_keys = [
                line.strip()
                for line in rf.read().decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
    finally:
        sftp.close()
    if pubkey not in existing_keys:
        existing_keys.append(pubkey)
        _sftp_write_atomic(ssh, "/root/.ssh/authorized_keys", "\n".join(existing_keys) + "\n", mode=0o600)
        print("  -> 已原子注入本地 SSH 公钥至 /root/.ssh/authorized_keys")
    return True


def harden_ssh_access(ssh: paramiko.SSHClient, pubkey_path: str = DEFAULT_SSH_PUBKEY) -> None:
    """注入本地 Ed25519 公钥（原子写入），加固 sshd (00-00-hardening.conf) 并以 sshd -T 核验禁密实效，激活 OpenRC local 开机持久化自愈服务。"""
    inject_ssh_pubkey(ssh, pubkey_path=pubkey_path)

    rc, _, _ = _ssh_exec(ssh, "test -s /root/.ssh/authorized_keys")
    if rc != 0:
        print("  -> [Warning] 远端 /root/.ssh/authorized_keys 为空，跳过禁用密码登录以防失联")
        return

    _ssh_exec(ssh, "mkdir -p /etc/local.d /etc/ssh/sshd_config.d")
    _sftp_write_atomic(ssh, "/etc/local.d/00-ssh-hardening.start", BOOT_HARDENING_SCRIPT, mode=0o755)

    cmd = (
        "(rc-update add local default >/dev/null 2>&1 || true) && "
        "/etc/local.d/00-ssh-hardening.start && "
        "/usr/sbin/sshd -t"
    )
    rc, out, err = _ssh_exec(ssh, cmd)
    if rc != 0:
        raise RuntimeError(f"sshd 加固脚本执行或语法校验失败 (rc={rc}): {out} {err}")
    _verify_remote_sshd_hardened(ssh)
    print("  -> 已完成 sshd 公钥加固 (00-00-hardening.conf，sshd -T 实效核验通过) 及 OpenRC local 服务激活")


def _read_remote_reality_privkey(ssh: paramiko.SSHClient) -> str:
    rc, raw, _ = _ssh_exec(ssh, "cat /etc/sing-box/config.json 2>/dev/null")
    if rc == 0 and raw:
        try:
            cfg = json.loads(raw)
            for ib in cfg.get("inbounds", []):
                if ib.get("type") == "vless":
                    return (((ib.get("tls") or {}).get("reality") or {}).get("private_key")) or ""
        except Exception:
            pass
    return ""


def _read_remote_warp_config(ssh: paramiko.SSHClient):
    """检测远端是否已配置 Zero Trust WARP (/root/zero_trust_credentials.json 或现网 config.json 中的 warp-ep & warp-user)。"""
    warp_ep = None
    remote_warp_uuid = ""
    rc, raw_cfg, _ = _ssh_exec(ssh, "cat /etc/sing-box/config.json 2>/dev/null")
    if rc == 0 and raw_cfg:
        try:
            cfg = json.loads(raw_cfg)
            for ep in cfg.get("endpoints", []):
                if ep.get("tag") == "warp-ep" and ep.get("type") == "wireguard" and ep.get("private_key"):
                    warp_ep = ep
                    break
            for ib in cfg.get("inbounds", []):
                if ib.get("type") == "vless":
                    for u in ib.get("users", []):
                        if u.get("name") == "warp-user" and u.get("uuid"):
                            remote_warp_uuid = u["uuid"]
                            break
        except Exception:
            pass
    if warp_ep is None:
        rc_zt, raw_zt, _ = _ssh_exec(ssh, "cat /root/zero_trust_credentials.json 2>/dev/null")
        if rc_zt == 0 and raw_zt:
            try:
                zt = json.loads(raw_zt)
                if zt.get("private_key"):
                    addrs = [a for a in (zt.get("v4_addr"), zt.get("v6_addr")) if a]
                    peer = {
                        "address": zt.get("peer_endpoint", "162.159.193.3"),
                        "port": int(zt.get("peer_port", 2408)),
                        "public_key": zt.get("peer_pub", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                    }
                    if zt.get("reserved"):
                        peer["reserved"] = zt["reserved"]
                    warp_ep = {
                        "type": "wireguard",
                        "tag": "warp-ep",
                        "name": "wg0",
                        "private_key": zt["private_key"],
                        "address": addrs or ["100.96.0.1/32"],
                        "peers": [peer],
                        "mtu": 1280,
                    }
            except Exception:
                pass
    return warp_ep, remote_warp_uuid


def _read_remote_text_or_none(ssh: paramiko.SSHClient, remote_path: str):
    """通过 SFTP 安全读取远端文本文件（不存在或读取失败时返回 None）。"""
    sftp = ssh.open_sftp()
    try:
        with sftp.open(remote_path, "r") as rf:
            raw = rf.read()
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)
    except OSError:
        return None
    finally:
        sftp.close()


def _is_remote_singbox_config_unchanged(
    ssh: paramiko.SSHClient,
    expected_config: dict,
    remote_path: str = "/etc/sing-box/config.json",
) -> bool:
    """语义化比对远端现役 /etc/sing-box/config.json 与目标配置是否完全一致（一致则无需重启 sing-box）。"""
    raw_remote = _read_remote_text_or_none(ssh, remote_path)
    if not raw_remote:
        return False
    try:
        remote_obj = json.loads(raw_remote)
        remote_canon = json.dumps(remote_obj, sort_keys=True, separators=(",", ":"))
        expected_canon = json.dumps(expected_config, sort_keys=True, separators=(",", ":"))
        return remote_canon == expected_canon
    except Exception:
        return False


def _write_remote_if_changed(
    ssh: paramiko.SSHClient,
    remote_path: str,
    content: str,
    mode: int = 0o644,
    read_fn=None,
    write_fn=None,
) -> bool:
    """仅当远端文件缺失或内容不一致时才执行 SFTP 原子写盘，返回是否发生了写盘变更。"""
    expected = content.replace("\r\n", "\n")
    _reader = read_fn or _read_remote_text_or_none
    _writer = write_fn or _sftp_write_atomic
    current = _reader(ssh, remote_path)
    if current is not None and current.replace("\r\n", "\n") == expected:
        return False
    _writer(ssh, remote_path, expected, mode=mode)
    return True


def _detect_cgroup_and_sockbuf_limits(ssh: paramiko.SSHClient, exec_fn=None) -> tuple[int, int]:
    """探测容器严格 cgroup memory.max (MiB, 无硬限返回 0) 与内核最大单套接字缓冲字节数 (rmem_max/wmem_max/tcp_*mem)。"""
    _exec = exec_fn or _ssh_exec
    _, out, _ = _exec(
        ssh,
        "CG_MAX=$(cat /sys/fs/cgroup/memory.max 2>/dev/null | head -n 1 || echo ''); "
        "[ -n \"$CG_MAX\" ] || CG_MAX=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null | head -n 1 || echo max); "
        "printf 'CGMAX %s\\n' \"$CG_MAX\"; "
        "for f in /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max /proc/sys/net/ipv4/tcp_rmem /proc/sys/net/ipv4/tcp_wmem; do "
        "[ -r \"$f\" ] && awk '{print \"SBUF\", $NF}' \"$f\" 2>/dev/null || true; "
        "done",
        timeout=10,
    )
    strict_cg_mb = 0
    max_sbuf = 0
    for ln in (out or "").splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2 and parts[0] == "CGMAX" and parts[1].isdigit():
            raw_cg = int(parts[1])
            if 0 < raw_cg < (1 << 50):
                strict_cg_mb = max(1, int(round(raw_cg / (1024 * 1024))))
        elif len(parts) >= 2 and parts[0] == "SBUF" and parts[1].isdigit():
            max_sbuf = max(max_sbuf, int(parts[1]))
    return strict_cg_mb, max_sbuf


def _read_remote_singbox_gomem_env(ssh: paramiko.SSHClient, exec_fn=None) -> tuple[bool, dict]:
    """读取远端活跃 sing-box 进程 /proc/$PID/environ 的 GOMEMLIMIT 与 GOGC，返回 (process_alive_and_readable, env_map)。"""
    _exec = exec_fn or _ssh_exec
    _, out, _ = _exec(
        ssh,
        "PID=$(pidof sing-box 2>/dev/null | awk '{print $1}'); "
        "[ -n \"$PID\" ] || PID=$(pgrep -x sing-box 2>/dev/null | head -n 1 || true); "
        "if [ -n \"$PID\" ] && [ -r \"/proc/$PID/environ\" ]; then "
        "  echo \"SB_ENV_ALIVE=1\"; "
        "  tr '\\0' '\\n' < \"/proc/$PID/environ\" 2>/dev/null | grep -E '^GO(MEMLIMIT|GC)=' || true; "
        "else echo \"SB_ENV_ALIVE=0\"; fi",
        timeout=10,
    )
    alive_readable = False
    env_map = {}
    for ln in (out or "").splitlines():
        s = ln.strip()
        if s == "SB_ENV_ALIVE=1":
            alive_readable = True
        elif "=" in s:
            k, v = s.split("=", 1)
            if k in ("GOMEMLIMIT", "GOGC"):
                env_map[k] = v
    return alive_readable, env_map


def _is_remote_singbox_gomem_applied(ssh: paramiko.SSHClient, gomem_mib: int, gogc_val: int, exec_fn=None) -> bool:
    """核验现役 sing-box 进程内存中实际生效的 GOMEMLIMIT / GOGC 是否与目标一致（Fail-Closed：存活进程缺变量也判 False）。"""
    alive_readable, env_map = _read_remote_singbox_gomem_env(ssh, exec_fn=exec_fn)
    if not alive_readable:
        return True
    return env_map.get("GOMEMLIMIT") == f"{gomem_mib}MiB" and env_map.get("GOGC") == str(gogc_val)


def _read_remote_singbox_pid(ssh: paramiko.SSHClient) -> str:
    _, out, _ = _ssh_exec(
        ssh,
        "pid=$(pidof sing-box 2>/dev/null | awk '{print $1}'); "
        "[ -n \"$pid\" ] || pid=$(pgrep -x sing-box 2>/dev/null | head -n 1); echo \"$pid\"",
        timeout=10,
    )
    return (out or "").strip()


def _verify_remote_singbox_alive(
    host_ip: str,
    ssh_host_port: int,
    fallback_password: str = None,
    is_systemd: bool = False,
    prev_pid: str = "",
    restarted: bool = True,
) -> None:
    """独立 SSH 重连核验正式 sing-box 服务与 PID 存活（restarted=False 热部署模式下免等待秒级校验）。"""
    if restarted:
        time.sleep(5)
    status_cmd = (
        "(systemctl is-active --quiet sing-box.service && echo 'systemd: sing-box active') && "
        if is_systemd
        else "rc-service sing-box status && "
    ) + (
        "pid=$(pidof sing-box 2>/dev/null | awk '{print $1}'); "
        "[ -n \"$pid\" ] || pid=$(pgrep -x sing-box 2>/dev/null | head -n 1); "
        "[ -n \"$pid\" ] && echo \"sing-box PID=$pid\""
    )
    last_err = None
    for _ in range(10 if restarted else 3):
        try:
            v_ssh = connect_ssh(host_ip, ssh_host_port, fallback_password=fallback_password)
            try:
                rc, out, err = _ssh_exec(v_ssh, status_cmd, timeout=15)
            finally:
                v_ssh.close()
            if rc == 0:
                m_pid = re.search(r"sing-box PID=(\d+)", out or "")
                new_pid = m_pid.group(1) if m_pid else ""
                if restarted and prev_pid and new_pid and new_pid == prev_pid:
                    last_err = RuntimeError(f"sing-box PID 仍为旧值 {prev_pid}，等待新进程拉起...")
                    time.sleep(3)
                    continue
                tag = "重启后独立存活校验通过" if restarted else "热部署无损存活校验通过 (零重启)"
                print(f"  -> {tag}: {out.replace(chr(10), ' | ')}")
                return
            last_err = RuntimeError(f"sing-box 状态异常: {out} {err}")
        except Exception as e:
            last_err = e
        time.sleep(3 if restarted else 1)
    raise RuntimeError(f"sing-box {'重启后' if restarted else '热部署后'}存活校验失败: {last_err}")
