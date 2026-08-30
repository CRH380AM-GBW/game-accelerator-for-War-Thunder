# -*- coding: utf-8 -*-
"""
战争雷霆网络加速助手 (War Thunder Accelerator Assistant)

定位：本地网络优化 + 延迟监测 + 路由诊断 + 代理规则配置。
不修改游戏文件、不注入游戏进程、不提供代理节点。
"""

import base64
import copy
import csv
import ctypes
import json
import os
import platform
import queue
import random
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import winreg
from collections import deque
from datetime import datetime

# 打包运行时 (PyInstaller onefile) 需要显式指定 Tcl/Tk 数据目录，
# 否则 tkinter 无法找到 init.tcl。
if getattr(sys, "frozen", False):
    _base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    _tcl_lib = os.path.join(_base, "tcl", "tcl8.6")
    _tk_lib = os.path.join(_base, "tcl", "tk8.6")
    if os.path.isdir(_tcl_lib):
        os.environ.setdefault("TCL_LIBRARY", _tcl_lib)
    if os.path.isdir(_tk_lib):
        os.environ.setdefault("TK_LIBRARY", _tk_lib)

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, scrolledtext
    TK_OK = True
    TK_ERROR = ""
except Exception as e:
    TK_OK = False
    TK_ERROR = str(e)

APP_NAME = "战争雷霆网络加速助手"
APP_VERSION = "1.0.0"

CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "WTBooster")
SERVERS_FILE = os.path.join(CONFIG_DIR, "servers.json")
SETTINGS_FILE = os.path.join(CONFIG_DIR, "settings.json")
BACKUP_FILE = os.path.join(CONFIG_DIR, "backup.json")
LOG_FILE = os.path.join(CONFIG_DIR, "wtbooster.log")
SELFTEST_FILE = os.path.join(os.environ.get("TEMP", os.path.expanduser("~")), "wtbooster_selftest.json")

HIGH_PERF_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
GAME_EXE = "aces.exe"
GAME_UDP_RANGES = [(20000, 30000), (3478, 3480), (16172, 16172)]

WT_DOMAINS = ["warthunder.com", "gaijin.net", "gaijinent.com"]
WT_CIDRS = [
    "185.106.204.0/24",
    "185.106.206.0/24",
    "172.240.109.0/24",
    "207.244.116.0/24",
    "188.42.39.0/24",
    "89.43.104.0/24",
]

DEFAULT_SERVERS = [
    {"region": "俄服 CIS", "name": "CIS 莫斯科", "ip": "185.106.204.4"},
    {"region": "俄服 CIS", "name": "CIS 备用", "ip": "185.106.206.4"},
    {"region": "欧服 EU", "name": "EU 法兰克福", "ip": "172.241.71.100"},
    {"region": "欧服 EU", "name": "EU 备用", "ip": "188.42.39.196"},
    {"region": "美服 NA", "name": "NA 美东", "ip": "172.240.109.60"},
    {"region": "美服 NA", "name": "NA 备用", "ip": "207.244.116.1"},
]

DNS_CANDIDATES = [
    ("阿里 DNS", "223.5.5.5"),
    ("腾讯 DNS", "119.29.29.29"),
    ("百度 DNS", "180.76.76.76"),
    ("Cloudflare", "1.1.1.1"),
    ("Google DNS", "8.8.8.8"),
]

TCP_TWEAKS = {"TcpAckFrequency": 1, "TCPNoDelay": 1, "TcpDelAckTicks": 0}
TCP_KEY_PATH = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
MM_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
THROTTLE_KEYS = {"NetworkThrottlingIndex": 0xFFFFFFFF, "SystemResponsiveness": 0x10}

HIGH_PRIORITY_CLASS = 0x00000080
PROCESS_SET_INFORMATION = 0x0200

CREATE_NO_WINDOW = 0x08000000

COLORS = ["#d62728", "#1f77b4", "#2ca02c", "#ff7f0e", "#9467bd", "#8c564b",
          "#e377c2", "#17becf", "#bcbd22", "#7f7f7f"]


# ---------------------------------------------------------------- 基础工具

def log_line(msg):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def run_cmd(args, timeout=30):
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW,
                           encoding="gbk", errors="replace")
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return None, "", "TIMEOUT"
    except Exception as e:
        return None, "", str(e)


def run_ps(script, timeout=30):
    return run_cmd(["powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)


# ---------------------------------------------------------------- 延迟测速

def _icmp_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def _icmp_echo_once(ip, timeout=1.5):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        ident = os.getpid() & 0xFFFF
        payload = struct.pack("!d", time.time())
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        ck = _icmp_checksum(hdr + payload)
        hdr = struct.pack("!BBHHH", 8, 0, ck, ident, 1)
        sock.sendto(hdr + payload, (ip, 1))
        deadline = time.time() + timeout
        while time.time() < deadline:
            data, _ = sock.recvfrom(2048)
            ihl = (data[0] & 0x0F) * 4
            icmp = data[ihl:]
            if len(icmp) < 16:
                continue
            if icmp[0] == 0 and struct.unpack("!H", icmp[4:6])[0] == ident:
                t0 = struct.unpack("!d", icmp[8:16])[0]
                return max(0.0, (time.time() - t0) * 1000.0)
        return None
    except Exception:
        return None
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass


_PING_MS_RE = re.compile(r"(\d+)\s*ms", re.I)
_PING_LOSS_RE = re.compile(r"\((\d+)%\s*(?:丢失|loss|失)\)", re.I)
_PING_LOSS_RE2 = re.compile(r"(\d+)%\s*(?:丢失|loss|失)", re.I)


def _ping_system(ip, count, timeout_ms):
    code, out, err = run_cmd(["ping", "-n", str(count), "-w", str(timeout_ms), ip],
                             timeout=count * (timeout_ms // 1000 + 1) + 10)
    if code is None:
        return None
    text = out + "\n" + err
    ms = []
    for line in text.splitlines():
        low = line.lower()
        if "回复" in low or "reply" in low:
            m = _PING_MS_RE.search(line)
            if m:
                ms.append(float(m.group(1)))
    m = _PING_LOSS_RE.search(text) or _PING_LOSS_RE2.search(text)
    loss = float(m.group(1)) if m else 0.0
    if not ms:
        return {"samples": [], "min": None, "avg": None, "max": None, "loss": loss}
    return {"samples": ms, "min": min(ms), "avg": sum(ms) / len(ms),
            "max": max(ms), "loss": loss}


def ping_host(target, count=4, timeout=1.5):
    """对目标(IP或域名)做 count 次 ICMP 探测, 返回统计。"""
    ip = target.strip()
    try:
        socket.inet_aton(ip)
    except OSError:
        try:
            ip = socket.gethostbyname(target.strip())
        except Exception:
            return {"ip": target.strip(), "error": "无法解析地址",
                    "samples": [], "min": None, "avg": None, "max": None, "loss": 100.0}

    if is_admin():
        raw = [_icmp_echo_once(ip, timeout) for _ in range(count)]
        ok = [x for x in raw if x is not None]
        loss = (count - len(ok)) * 100.0 / count
        if not ok:
            return {"ip": ip, "samples": [], "min": None, "avg": None, "max": None, "loss": loss}
        return {"ip": ip, "samples": ok, "min": min(ok), "avg": sum(ok) / len(ok),
                "max": max(ok), "loss": loss}

    res = _ping_system(ip, count, int(timeout * 1000))
    if res is None:
        return {"ip": ip, "samples": [], "min": None, "avg": None, "max": None, "loss": 100.0}
    res["ip"] = ip
    return res


# ---------------------------------------------------------------- DNS

def _dns_query(domain):
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(struct.pack("!B", len(p)) + p.encode("ascii", "ignore")
                     for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1), tid


def dns_query_time(server, domain="login.warthunder.com", timeout=2.0):
    try:
        q, tid = _dns_query(domain)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        t0 = time.time()
        sock.sendto(q, (server, 53))
        while True:
            data, _ = sock.recvfrom(4096)
            if len(data) >= 2 and struct.unpack("!H", data[0:2])[0] == tid:
                return (time.time() - t0) * 1000.0
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return None


def get_dns_info():
    script = ("Get-DnsClientServerAddress -AddressFamily IPv4 | "
              "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
              "Select-Object InterfaceAlias,@{n='Servers';e={$_.ServerAddresses -join ','}} | "
              "ConvertTo-Json -Compress")
    code, out, err = run_ps(script, timeout=25)
    try:
        data = json.loads(out.strip())
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    result = []
    for d in data:
        alias = d.get("InterfaceAlias")
        servers = [s for s in str(d.get("Servers", "")).split(",") if s]
        if alias and servers:
            result.append({"adapter": alias, "servers": servers})
    return result


def set_dns(adapter, servers):
    joined = ",".join('"%s"' % s for s in servers)
    script = "Set-DnsClientServerAddress -InterfaceAlias '{0}' -ServerAddresses ({1})".format(
        adapter.replace("'", "''"), joined)
    code, out, err = run_ps(script, timeout=25)
    return code == 0


def pick_fastest_dns():
    results = []
    for name, ip in DNS_CANDIDATES:
        t = dns_query_time(ip)
        results.append((name, ip, t))
    valid = [r for r in results if r[2] is not None]
    valid.sort(key=lambda x: x[2])
    return valid, results


def restore_dns(backup):
    if not isinstance(backup, list):
        return 0
    ok = 0
    for item in backup:
        adapter = item.get("adapter")
        servers = item.get("servers") or []
        if adapter and servers and set_dns(adapter, servers):
            ok += 1
    return ok


# ---------------------------------------------------------------- 备份

def load_backup():
    try:
        with open(BACKUP_FILE, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def save_backup(data):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(BACKUP_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ---------------------------------------------------------------- 系统优化

def _iter_tcp_interfaces():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCP_KEY_PATH) as base:
            n = winreg.QueryInfoKey(base)[0]
            for i in range(n):
                yield winreg.EnumKey(base, i)
    except Exception:
        return


def _interface_active(name):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCP_KEY_PATH + "\\" + name) as k:
            try:
                winreg.QueryValueEx(k, "DhcpIPAddress")
                return True
            except FileNotFoundError:
                pass
            try:
                ip = winreg.QueryValueEx(k, "IPAddress")[0]
                if isinstance(ip, (list, tuple)):
                    ip = ip[0]
                return bool(ip and ip != "0.0.0.0")
            except Exception:
                return False
    except Exception:
        return False


def backup_tcp_tweaks():
    backup = {}
    for name in _iter_tcp_interfaces():
        if not _interface_active(name):
            continue
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCP_KEY_PATH + "\\" + name) as k:
                vals = {}
                for key in TCP_TWEAKS:
                    try:
                        vals[key] = winreg.QueryValueEx(k, key)[0]
                    except FileNotFoundError:
                        pass
                backup[name] = vals
        except Exception:
            pass
    return backup


def apply_tcp_tweaks():
    applied, skipped = [], []
    for name in _iter_tcp_interfaces():
        if not _interface_active(name):
            continue
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCP_KEY_PATH + "\\" + name,
                                0, winreg.KEY_SET_VALUE) as k:
                for key, val in TCP_TWEAKS.items():
                    winreg.SetValueEx(k, key, 0, winreg.REG_DWORD, val)
            applied.append(name)
        except PermissionError:
            skipped.append(name)
        except Exception:
            skipped.append(name)
    return applied, skipped


def restore_tcp_tweaks(backup):
    restored, failed = [], []
    for name, vals in (backup or {}).items():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCP_KEY_PATH + "\\" + name,
                                0, winreg.KEY_SET_VALUE) as k:
                for key in TCP_TWEAKS:
                    try:
                        winreg.DeleteValue(k, key)
                    except FileNotFoundError:
                        pass
                for key, val in vals.items():
                    winreg.SetValueEx(k, key, 0, winreg.REG_DWORD, val)
            restored.append(name)
        except Exception:
            failed.append(name)
    return restored, failed


def backup_throttle():
    vals = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MM_KEY) as k:
            for key in THROTTLE_KEYS:
                try:
                    vals[key] = winreg.QueryValueEx(k, key)[0]
                except FileNotFoundError:
                    pass
    except Exception:
        pass
    return vals


def apply_throttle():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MM_KEY, 0, winreg.KEY_SET_VALUE) as k:
            for key, val in THROTTLE_KEYS.items():
                winreg.SetValueEx(k, key, 0, winreg.REG_DWORD, val)
        return True
    except Exception:
        return False


def restore_throttle(backup):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MM_KEY, 0, winreg.KEY_SET_VALUE) as k:
            for key in THROTTLE_KEYS:
                try:
                    winreg.DeleteValue(k, key)
                except FileNotFoundError:
                    pass
            for key, val in (backup or {}).items():
                winreg.SetValueEx(k, key, 0, winreg.REG_DWORD, val)
        return True
    except Exception:
        return False


def get_active_scheme_guid():
    code, out, err = run_cmd(["powercfg", "/getactivescheme"], timeout=15)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                  r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    return m.group(1).lower() if m else None


def set_power_scheme(guid):
    code, out, err = run_cmd(["powercfg", "/setactive", guid], timeout=20)
    return code == 0


def flush_dns():
    code, out, err = run_cmd(["ipconfig", "/flushdns"], timeout=20)
    return code == 0


# ---------------------------------------------------------------- 游戏集成

def _steam_library_paths():
    paths = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as k:
            steam = winreg.QueryValueEx(k, "SteamPath")[0]
        paths.append(steam)
        vdf = os.path.join(steam, "steamapps", "libraryfolders.vdf")
        if os.path.isfile(vdf):
            try:
                with open(vdf, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
                for m in re.finditer(r'"path"\s+"([^"]+)"', text):
                    p = m.group(1).replace("\\\\", "\\")
                    if os.path.isdir(p):
                        paths.append(p)
            except Exception:
                pass
    except Exception:
        pass
    return paths


def find_game_path():
    exe = GAME_EXE
    candidates = []
    for lib in _steam_library_paths():
        candidates.append(os.path.join(lib, "steamapps", "common", "War Thunder", exe))
    for env in ("ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"):
        base = os.environ.get(env)
        if base:
            candidates.append(os.path.join(base, "War Thunder", exe))
            candidates.append(os.path.join(base, "Steam", "steamapps", "common", "War Thunder", exe))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def get_game_pids():
    code, out, err = run_cmd(["tasklist", "/FI", "IMAGENAME eq aces.exe",
                              "/FO", "CSV", "/NH"], timeout=15)
    pids = []
    for row in csv.reader(out.splitlines()):
        if len(row) >= 2 and row[0].strip().lower() == GAME_EXE and row[1].strip().isdigit():
            pids.append(int(row[1].strip()))
    return pids


_UDP_RE = re.compile(r"^\s*UDP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+(\d+)\s*$")


def _in_game_port(port):
    return any(lo <= port <= hi for lo, hi in GAME_UDP_RANGES)


def get_game_connections():
    pids = set(get_game_pids())
    if not pids:
        return []
    code, out, err = run_cmd(["netstat", "-ano", "-p", "UDP"], timeout=25)
    found = {}
    for line in out.splitlines():
        m = _UDP_RE.match(line)
        if not m:
            continue
        local, lport, remote, rport, pid = m.groups()
        try:
            pid_n = int(pid)
            rport_n = int(rport)
        except ValueError:
            continue
        if pid_n not in pids:
            continue
        if remote in ("*", "0.0.0.0", "127.0.0.1", "::", "[::]"):
            continue
        if not _in_game_port(rport_n):
            continue
        ip = remote.strip("[]")
        if ip.startswith(("224.", "239.", "255.")):
            continue
        found.setdefault(ip, set()).add(rport_n)
    return [{"ip": ip, "ports": sorted(ports)} for ip, ports in found.items()]


def set_game_priority():
    applied = []
    for pid in get_game_pids():
        h = ctypes.windll.kernel32.OpenProcess(PROCESS_SET_INFORMATION, False, pid)
        if h:
            if ctypes.windll.kernel32.SetPriorityClass(h, HIGH_PRIORITY_CLASS):
                applied.append(pid)
            ctypes.windll.kernel32.CloseHandle(h)
    return applied


# ---------------------------------------------------------------- 代理测试

def test_socks5(host, port, user="", password="", target="login.warthunder.com",
                tport=443, timeout=6):
    s = None
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        t0 = time.time()
        method = b"\x02" if user else b"\x00"
        s.sendall(b"\x05\x01" + method)
        resp = s.recv(2)
        if len(resp) < 2 or resp[0] != 0x05:
            return None, "节点不是 SOCKS5 协议"
        if resp[1] == 0x02:
            if not user:
                return None, "节点要求用户名密码认证，请填写"
            u = user.encode()
            p = password.encode()
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            auth = s.recv(2)
            if len(auth) < 2 or auth[1] != 0x00:
                return None, "代理认证失败"
        elif resp[1] != 0x00:
            return None, "节点拒绝了当前认证方式"
        try:
            ip = socket.gethostbyname(target)
        except Exception:
            return None, "无法解析目标地址 %s" % target
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", tport))
        r = s.recv(10)
        if len(r) < 2 or r[1] != 0x00:
            code = r[1] if len(r) > 1 else -1
            return None, "代理连接目标失败 (code=%s)" % code
        return (time.time() - t0) * 1000.0, None
    except socket.timeout:
        return None, "连接超时"
    except Exception as e:
        return None, str(e)
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def test_http_proxy(host, port, user="", password="", target="login.warthunder.com",
                    tport=443, timeout=6):
    s = None
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        t0 = time.time()
        auth = ""
        if user:
            token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
            auth = "Proxy-Authorization: Basic %s\r\n" % token
        req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%s\r\n"
               % (target, tport, target, tport, auth))
        s.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(1024)
            if not chunk:
                break
            buf += chunk
        head = buf.split(b"\r\n", 1)[0].decode("gbk", "ignore")
        if " 200 " in head:
            return (time.time() - t0) * 1000.0, None
        return None, "代理响应: %s" % head
    except socket.timeout:
        return None, "连接超时"
    except Exception as e:
        return None, str(e)
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def test_proxy(p_type, host, port, user, password, target, tport):
    if p_type == "SOCKS5":
        return test_socks5(host, port, user, password, target, tport)
    return test_http_proxy(host, port, user, password, target, tport)


# ---------------------------------------------------------------- Clash 规则

def generate_clash_config(node_name="my-node", node_type="socks5", server="",
                          port=1080, username="", password=""):
    lines = [
        "# 战争雷霆加速规则 - 由 %s 生成" % APP_NAME,
        "# 使用方法: 将下面内容合并进 Clash 配置 (如 Clash Verge / Clash Meta),",
        "# 并开启 TUN 模式(虚拟网卡)才能代理游戏的 UDP 流量。",
        "# 注意: 节点为你自己的代理服务器, 本工具不提供节点。",
        "",
        "proxies:",
        '  - name: "%s"' % node_name,
        "    type: %s" % node_type,
        "    server: %s" % (server or "你的节点地址"),
        "    port: %d" % int(port or 0),
    ]
    if username and node_type in ("SOCKS5", "HTTP"):
        lines.append("    username: %s" % username)
        lines.append("    password: %s" % password)
    lines += [
        "",
        "proxy-groups:",
        '  - name: "WT加速"',
        "    type: select",
        "    proxies:",
        '      - "%s"' % node_name,
        "      - DIRECT",
        "",
        "rules:",
    ]
    for d in WT_DOMAINS:
        lines.append("  - DOMAIN-SUFFIX,%s,WT加速" % d)
    for c in WT_CIDRS:
        lines.append("  - IP-CIDR,%s,WT加速,no-resolve" % c)
    lines.append("  - MATCH,DIRECT")
    return "\n".join(lines)


# ---------------------------------------------------------------- 诊断报告

def _os_version():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            name = winreg.QueryValueEx(k, "ProductName")[0]
            ver = winreg.QueryValueEx(k, "DisplayVersion")[0]
            build = winreg.QueryValueEx(k, "CurrentBuildNumber")[0]
        return "%s (版本 %s, 内部版本 %s)" % (name, ver, build)
    except Exception:
        return platform.platform()


def build_report(ping_lines=None, tracert_text="", route_stats="", extra=""):
    lines = []
    lines.append("=" * 60)
    lines.append("战争雷霆网络诊断报告")
    lines.append("生成时间: %s" % now_str())
    lines.append("操作系统: %s" % _os_version())
    lines.append("是否管理员: %s" % ("是" if is_admin() else "否"))
    dns_info = get_dns_info()
    for item in dns_info:
        lines.append("网络适配器 [%s] DNS: %s" % (item["adapter"], ", ".join(item["servers"])))
    if ping_lines:
        lines.append("-" * 60)
        lines.append("延迟监测结果:")
        lines.extend(ping_lines)
    if tracert_text:
        lines.append("-" * 60)
        lines.append("路由追踪:")
        lines.append(tracert_text)
    if route_stats:
        lines.append("-" * 60)
        lines.append("持续丢包检测:")
        lines.append(route_stats)
    if extra:
        lines.append("-" * 60)
        lines.append(extra)
    lines.append("=" * 60)
    return "\n".join(lines)


# ---------------------------------------------------------------- 配置读写

def load_servers():
    try:
        with open(SERVERS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list) and data:
            return data
    except Exception:
        pass
    return copy.deepcopy(DEFAULT_SERVERS)


def save_servers(servers):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(SERVERS_FILE, "w", encoding="utf-8") as f:
            json.dump(servers, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def load_settings():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def save_settings(settings):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ---------------------------------------------------------------- 监测线程

class MonitorWorker(threading.Thread):
    def __init__(self, app, interval, live):
        super().__init__(daemon=True)
        self.app = app
        self.interval = max(3, int(interval))
        self.live = live
        self.stop_event = threading.Event()

    def run(self):
        from concurrent.futures import ThreadPoolExecutor
        while not self.stop_event.is_set():
            targets = []
            try:
                for s in list(self.app.servers):
                    ip = (s.get("ip") or "").strip()
                    if ip:
                        targets.append({"region": s.get("region", ""),
                                        "name": s.get("name", ""), "ip": ip})
                if self.live:
                    for c in get_game_connections():
                        targets.append({"region": "对局实时", "name": "游戏服务器", "ip": c["ip"]})
            except Exception:
                pass
            results = []
            if targets:
                try:
                    with ThreadPoolExecutor(max_workers=min(10, len(targets))) as ex:
                        futures = {ex.submit(ping_host, t["ip"], 4, 1.5): t for t in targets}
                        for f in futures:
                            t = futures[f]
                            try:
                                r = f.result()
                            except Exception as e:
                                r = {"error": str(e)}
                            results.append({"region": t["region"], "name": t["name"],
                                            "ip": t["ip"], **r})
                except Exception:
                    pass
            self.app.queue.put({"type": "monitor", "results": results, "ts": time.time()})
            for _ in range(int(self.interval * 10)):
                if self.stop_event.is_set():
                    return
                time.sleep(0.1)


# ---------------------------------------------------------------- 界面

class App:
    def __init__(self, root):
        self.root = root
        self.queue = queue.Queue()
        self.monitor = None
        self.history = {}
        self.last_monitor = []
        self.servers = load_servers()
        self.settings = load_settings()
        self.game_path = find_game_path() or ""
        self.tracert_proc = None
        self.tracert_buf = []
        self.route_stop = threading.Event()

        root.title("%s v%s" % (APP_NAME, APP_VERSION))
        root.geometry("1020x700")
        root.minsize(900, 620)
        icon = resource_path("app.ico")
        if os.path.isfile(icon):
            try:
                root.iconbitmap(default=icon)
            except Exception:
                pass

        self._build_ui()
        self._refresh_netinfo()
        self._update_game_label()
        self.root.after(150, self._poll_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------------- UI 构建

    def _build_ui(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("vista")
        except Exception:
            pass

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=6, pady=(6, 0))

        self._build_overview_tab()
        self._build_monitor_tab()
        self._build_optimize_tab()
        self._build_route_tab()
        self._build_proxy_tab()
        self._build_about_tab()

        self.statusbar = ttk.Label(self.root, text="就绪", relief="sunken", anchor="w")
        self.statusbar.pack(fill="x", side="bottom")

    def _build_overview_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  概览  ")

        left = ttk.Frame(f)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        right = ttk.Frame(f)
        right.pack(side="right", fill="both", expand=True)

        g = ttk.LabelFrame(left, text="游戏状态")
        g.pack(fill="x", pady=(0, 8))
        self.lbl_game_path = ttk.Label(g, text="正在检测游戏目录...", wraplength=520)
        self.lbl_game_path.pack(anchor="w", padx=10, pady=(8, 4))
        self.lbl_game_run = ttk.Label(g, text="")
        self.lbl_game_run.pack(anchor="w", padx=10, pady=(0, 4))
        btns = ttk.Frame(g)
        btns.pack(fill="x", padx=10, pady=(4, 10))
        ttk.Button(btns, text="浏览游戏目录...", command=self._browse_game).pack(side="left")
        ttk.Button(btns, text="启动游戏", command=self._launch_game).pack(side="left", padx=6)
        ttk.Button(btns, text="刷新状态", command=self._refresh_game).pack(side="left")

        n = ttk.LabelFrame(left, text="当前网络")
        n.pack(fill="x")
        self.lbl_netinfo = ttk.Label(n, text="", justify="left", wraplength=520)
        self.lbl_netinfo.pack(anchor="w", padx=10, pady=8)

        q = ttk.LabelFrame(right, text="一键加速")
        q.pack(fill="both", expand=True)
        tk.Button(q, text="一键加速\n(优化网络 + 开始延迟监测)",
                  font=("Microsoft YaHei UI", 14, "bold"),
                  bg="#2f6fdb", fg="white", activebackground="#1f4fbb",
                  activeforeground="white", relief="flat", cursor="hand2",
                  command=self.quick_boost).pack(fill="x", padx=16, pady=(14, 8))
        tip = ttk.Label(q, justify="left", wraplength=440,
                        text="点击后自动完成：\n"
                             "1. TCP 延迟参数优化（需管理员）\n"
                             "2. 关闭系统网络带宽限制\n"
                             "3. 清理 DNS 缓存\n"
                             "4. 若游戏在运行则提升进程优先级\n"
                             "5. 启动对各区服服务器的延迟监测")
        tip.pack(anchor="w", padx=16, pady=(4, 10))
        ttk.Button(q, text="打开工具日志目录", command=self._open_log_dir).pack(anchor="w", padx=16, pady=(0, 12))

    def _build_monitor_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  延迟监测  ")

        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(4, 4))
        ttk.Label(bar, text="监测间隔(秒):").pack(side="left")
        self.var_interval = tk.StringVar(value=str(self.settings.get("interval", 5)))
        ttk.Spinbox(bar, from_=3, to=60, width=5, textvariable=self.var_interval).pack(side="left", padx=(2, 12))
        self.btn_monitor = ttk.Button(bar, text="开始监测", command=self.toggle_monitor)
        self.btn_monitor.pack(side="left")
        self.var_live = tk.BooleanVar(value=bool(self.settings.get("live", True)))
        ttk.Checkbutton(bar, text="自动识别游戏对局服务器", variable=self.var_live).pack(side="left", padx=12)
        ttk.Button(bar, text="添加服务器", command=self._add_server).pack(side="right")
        ttk.Button(bar, text="编辑选中", command=self._edit_server).pack(side="right", padx=4)
        ttk.Button(bar, text="删除选中", command=self._delete_server).pack(side="right")

        cols = ("region", "name", "ip", "avg", "loss", "status")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", height=8)
        heads = {"region": ("区域", 90), "name": ("名称", 130), "ip": ("地址", 130),
                 "avg": ("平均延迟", 90), "loss": ("丢包率", 80), "status": ("状态", 90)}
        for c in cols:
            self.tree.heading(c, text=heads[c][0])
            self.tree.column(c, width=heads[c][1], anchor="center")
        self.tree.pack(fill="x", padx=4)
        self.tree.bind("<Double-1>", lambda e: self._edit_server())

        self.chart = tk.Canvas(f, height=190, bg="white", highlightthickness=1,
                               highlightbackground="#cccccc")
        self.chart.pack(fill="x", padx=4, pady=(6, 2))
        self.chart.bind("<Configure>", lambda e: self._draw_chart())

        tip = ttk.Label(f, justify="left", wraplength=960,
                        text="提示：亚服/对局服务器 IP 会在游戏进行时自动识别（勾选上方选项）；"
                             "也可以手动添加服务器（如从游戏日志或资源监视器看到的地址）。"
                             "曲线图为最近约 10 分钟延迟变化。")
        tip.pack(anchor="w", padx=6, pady=(0, 4))

    def _build_optimize_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  一键优化  ")

        top = ttk.Frame(f)
        top.pack(fill="x", pady=4)
        self.var_tcp = tk.BooleanVar(value=True)
        self.var_throttle = tk.BooleanVar(value=True)
        self.var_dnsflush = tk.BooleanVar(value=True)
        self.var_priority = tk.BooleanVar(value=True)
        self.var_power = tk.BooleanVar(value=False)
        self.var_dns = tk.BooleanVar(value=False)

        opts = [
            (self.var_tcp, "TCP 延迟参数优化（TcpAckFrequency=1 / TCPNoDelay / TcpDelAckTicks，重启后完全生效）"),
            (self.var_throttle, "关闭 Windows 系统网络带宽限制（多媒体配置）"),
            (self.var_dnsflush, "清理 DNS 缓存"),
            (self.var_priority, "游戏进程优先级设为“高”（游戏运行时生效，可随时重新应用）"),
            (self.var_power, "电源计划切换为“高性能”（自动备份，可恢复）"),
            (self.var_dns, "DNS 测速优选（自动测出延迟最低的公共 DNS 并应用，自动备份，可恢复）"),
        ]
        for var, text in opts:
            ttk.Checkbutton(top, text=text, variable=var).pack(anchor="w")

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="开始优化", command=self.start_optimize).pack(side="left")
        ttk.Button(btns, text="恢复默认设置", command=self.restore_defaults).pack(side="left", padx=8)

        self.opt_log = scrolledtext.ScrolledText(f, height=15, state="disabled",
                                                 font=("Microsoft YaHei UI", 9))
        self.opt_log.pack(fill="both", expand=True)
        self._append_opt_log("提示：以上修改都会写入系统配置，恢复按钮可还原优化前状态。\n")

    def _build_route_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  路由诊断  ")

        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=4)
        ttk.Label(bar, text="目标(IP或域名):").pack(side="left")
        self.var_route_target = tk.StringVar(value=self.settings.get("route_target", "185.106.204.4"))
        ttk.Entry(bar, textvariable=self.var_route_target, width=30).pack(side="left", padx=4)
        ttk.Button(bar, text="路由追踪 tracert", command=self.start_tracert).pack(side="left", padx=4)
        ttk.Button(bar, text="持续丢包检测(30次)", command=self.start_route_ping).pack(side="left", padx=4)
        ttk.Button(bar, text="停止", command=self.stop_route).pack(side="left", padx=4)
        ttk.Button(bar, text="导出诊断报告", command=self.export_report).pack(side="right")

        self.route_out = scrolledtext.ScrolledText(f, height=20, font=("Consolas", 9))
        self.route_out.pack(fill="both", expand=True)
        tip = ttk.Label(f, justify="left", wraplength=980,
                        text="说明：路由追踪用于定位高延迟/丢包发生在哪一跳（国内段、国际出口、还是游戏机房）。"
                             "若第 2~5 跳(运营商内部)就出现高延迟，通常是本地线路问题；"
                             "若靠近目标才丢包，则多为游戏服务器或对端线路问题。诊断报告可发给宽带客服协助处理。")
        tip.pack(anchor="w", pady=4)

    def _build_proxy_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  代理节点  ")

        g = ttk.LabelFrame(f, text="节点信息（你自己的代理服务器，本工具不提供节点）")
        g.pack(fill="x", pady=(4, 6))
        grid = ttk.Frame(g)
        grid.pack(fill="x", padx=8, pady=6)

        self.var_p_type = tk.StringVar(value=self.settings.get("proxy_type", "SOCKS5"))
        self.var_p_host = tk.StringVar(value=self.settings.get("proxy_host", ""))
        self.var_p_port = tk.StringVar(value=str(self.settings.get("proxy_port", 1080)))
        self.var_p_user = tk.StringVar(value=self.settings.get("proxy_user", ""))
        self.var_p_pass = tk.StringVar(value=self.settings.get("proxy_pass", ""))
        self.var_p_target = tk.StringVar(value=self.settings.get("proxy_target", "login.warthunder.com:443"))

        ttk.Label(grid, text="类型:").grid(row=0, column=0, sticky="e", padx=4, pady=3)
        ttk.Combobox(grid, textvariable=self.var_p_type, values=("SOCKS5", "HTTP"), width=8,
                     state="readonly").grid(row=0, column=1, sticky="w")
        ttk.Label(grid, text="服务器地址:").grid(row=0, column=2, sticky="e", padx=4)
        ttk.Entry(grid, textvariable=self.var_p_host, width=26).grid(row=0, column=3, sticky="w")
        ttk.Label(grid, text="端口:").grid(row=0, column=4, sticky="e", padx=4)
        ttk.Entry(grid, textvariable=self.var_p_port, width=8).grid(row=0, column=5, sticky="w")

        ttk.Label(grid, text="用户名:").grid(row=1, column=0, sticky="e", padx=4, pady=3)
        ttk.Entry(grid, textvariable=self.var_p_user, width=18).grid(row=1, column=1, sticky="w")
        ttk.Label(grid, text="密码:").grid(row=1, column=2, sticky="e", padx=4)
        ttk.Entry(grid, textvariable=self.var_p_pass, width=18, show="*").grid(row=1, column=3, sticky="w")
        ttk.Label(grid, text="测试目标:").grid(row=1, column=4, sticky="e", padx=4)
        ttk.Entry(grid, textvariable=self.var_p_target, width=18).grid(row=1, column=5, sticky="w")

        bar = ttk.Frame(g)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bar, text="测试节点连通性", command=self.test_proxy_now).pack(side="left")
        ttk.Label(bar, text="节点名称:").pack(side="left", padx=(18, 2))
        self.var_node_name = tk.StringVar(value=self.settings.get("node_name", "my-node"))
        ttk.Entry(bar, textvariable=self.var_node_name, width=16).pack(side="left")
        ttk.Button(bar, text="生成 Clash 加速规则", command=self.generate_clash).pack(side="left", padx=10)
        ttk.Button(bar, text="保存规则文件...", command=self.save_clash_file).pack(side="left")

        self.proxy_out = scrolledtext.ScrolledText(f, height=15, font=("Consolas", 9), state="disabled")
        self.proxy_out.pack(fill="both", expand=True)
        tip = ttk.Label(f, justify="left", wraplength=980,
                        text="重要说明：游戏对战流量主要是 UDP，普通 HTTP/SOCKS5 代理只支持 TCP。"
                             "要让 UDP 走代理，需要配合支持 TUN 模式的客户端（如 Clash Verge、Netch、SSTap 等）"
                             "开启虚拟网卡，并把生成的规则加载进去。规则里的 IP 段来自社区整理的战争雷霆服务器地址，"
                             "域名规则覆盖登录/下载等 TCP 流量。")
        tip.pack(anchor="w", pady=4)

    def _build_about_tab(self):
        f = ttk.Frame(self.notebook)
        self.notebook.add(f, text="  说明  ")
        txt = scrolledtext.ScrolledText(f, wrap="word", font=("Microsoft YaHei UI", 10))
        txt.pack(fill="both", expand=True, padx=6, pady=6)
        txt.insert("end", ABOUT_TEXT)
        txt.config(state="disabled")

    # ---------------- 状态栏与日志

    def push_log(self, text):
        self.queue.put({"type": "log", "text": text})

    def set_status(self, text):
        self.statusbar.config(text=text)

    def _append_opt_log(self, text):
        self.opt_log.config(state="normal")
        self.opt_log.insert("end", text)
        self.opt_log.see("end")
        self.opt_log.config(state="disabled")

    def _append_proxy_out(self, text):
        self.proxy_out.config(state="normal")
        self.proxy_out.insert("end", text)
        self.proxy_out.see("end")
        self.proxy_out.config(state="disabled")

    def _append_route(self, text):
        self.route_out.insert("end", text + "\n")
        self.route_out.see("end")

    def _poll_queue(self):
        try:
            while True:
                msg = self.queue.get_nowait()
                t = msg.get("type")
                if t == "monitor":
                    self._on_monitor(msg)
                elif t == "log":
                    self._append_opt_log(msg.get("text", "") + "\n")
                elif t == "tracert":
                    self._append_route(msg.get("text", ""))
                elif t == "route_ping":
                    self._append_route(msg.get("text", ""))
                elif t == "proxy_result":
                    elapsed, err = msg.get("elapsed"), msg.get("error")
                    if err:
                        self._append_proxy_out("[%s] 节点测试失败：%s\n" % (now_str(), err))
                    elif elapsed is not None:
                        self._append_proxy_out("[%s] 节点连通正常，握手耗时 %.0f ms\n" % (now_str(), elapsed))
                elif t == "proxy_log":
                    self._append_proxy_out(msg.get("text", ""))
                elif t == "done":
                    messagebox.showinfo(APP_NAME, msg.get("text", "完成"))
                elif t == "start_monitor":
                    self.start_monitor()
                elif t == "status":
                    self.set_status(msg.get("text", ""))
                elif t == "goto_tab":
                    try:
                        self.notebook.select(self.notebook.tabs()[msg.get("index", 1)])
                    except Exception:
                        pass
        except queue.Empty:
            pass
        self.root.after(150, self._poll_queue)

    # ---------------- 概览页

    def _refresh_game(self):
        self.game_path = find_game_path() or self.game_path
        self._update_game_label()

    def _update_game_label(self):
        if self.game_path:
            self.lbl_game_path.config(text="游戏目录: %s" % self.game_path)
        else:
            self.lbl_game_path.config(text="未自动找到游戏目录，可点击下方按钮手动指定 aces.exe 所在目录。")
        pids = get_game_pids()
        if pids:
            self.lbl_game_run.config(text="游戏运行中 (进程 PID: %s)" % ", ".join(str(p) for p in pids),
                                     foreground="#1e8e3e")
        else:
            self.lbl_game_run.config(text="游戏未运行", foreground="#888888")

    def _browse_game(self):
        path = filedialog.askopenfilename(title="选择 aces.exe",
                                          filetypes=[("游戏程序", "aces.exe"), ("所有文件", "*.*")])
        if path and os.path.isfile(path):
            self.game_path = path
            self._update_game_label()

    def _launch_game(self):
        if not self.game_path or not os.path.isfile(self.game_path):
            messagebox.showwarning(APP_NAME, "未找到游戏，请先浏览指定 aces.exe 的位置。")
            return
        try:
            os.startfile(self.game_path)  # noqa
            self.push_log("正在启动游戏: %s" % self.game_path)
        except Exception as e:
            messagebox.showerror(APP_NAME, "启动失败: %s" % e)

    def _refresh_netinfo(self):
        try:
            hostname = socket.gethostname()
            local_ip = "未知"
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("223.5.5.5", 80))
                local_ip = s.getsockname()[0]
                s.close()
            except Exception:
                pass
            dns_info = get_dns_info()
            dns_txt = "、".join("%s: %s" % (d["adapter"], ", ".join(d["servers"]))
                                for d in dns_info[:3]) or "未获取到"
            self.lbl_netinfo.config(
                text="主机名: %s\n本机 IP: %s\nDNS 服务器: %s\n管理员权限: %s"
                     % (hostname, local_ip, dns_txt, "是" if is_admin() else "否"))
        except Exception as e:
            self.lbl_netinfo.config(text="获取网络信息失败: %s" % e)

    def _open_log_dir(self):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            os.startfile(CONFIG_DIR)  # noqa
        except Exception as e:
            messagebox.showerror(APP_NAME, "打开失败: %s" % e)

    def quick_boost(self):
        threading.Thread(target=self._quick_boost_worker, daemon=True).start()

    def _quick_boost_worker(self):
        self.push_log("=== 一键加速开始 %s ===" % now_str())
        backup = load_backup()
        backup["tcp"] = backup_tcp_tweaks()
        applied, skipped = apply_tcp_tweaks()
        self.push_log("→ TCP 参数: 已优化 %d 个网络接口%s" % (
            len(applied), "（%d 个接口失败/跳过）" % len(skipped) if skipped else ""))
        backup["throttle"] = backup_throttle()
        if apply_throttle():
            self.push_log("→ 已关闭系统网络带宽限制")
        if flush_dns():
            self.push_log("→ 已清理 DNS 缓存")
        save_backup(backup)
        applied_pids = set_game_priority()
        if applied_pids:
            self.push_log("→ 游戏进程优先级已设为“高” (PID: %s)" % ", ".join(str(p) for p in applied_pids))
        else:
            self.push_log("→ 游戏未运行，跳过进程优先级（游戏运行后可在优化页重新应用）")
        self.push_log("→ 开始延迟监测...")
        self.queue.put({"type": "log", "text": ""})
        self.queue.put({"type": "start_monitor"})
        self.queue.put({"type": "goto_tab", "index": 1})
        self.queue.put({"type": "status", "text": "一键加速完成，正在监测各区服延迟"})

    # ---------------- 监测页

    def toggle_monitor(self):
        if self.monitor and self.monitor.is_alive():
            self.monitor.stop_event.set()
            self.btn_monitor.config(text="开始监测")
            self.set_status("监测已停止")
            return
        self.start_monitor()

    def start_monitor(self):
        if self.monitor and self.monitor.is_alive():
            self.monitor.stop_event.set()
        try:
            interval = int(self.var_interval.get())
        except Exception:
            interval = 5
        self.monitor = MonitorWorker(self, interval, bool(self.var_live.get()))
        self.monitor.start()
        self.btn_monitor.config(text="停止监测")
        self.set_status("延迟监测运行中 (间隔 %d 秒)" % interval)

    def _on_monitor(self, msg):
        results = msg.get("results", [])
        self.last_monitor = results
        now = datetime.now().strftime("%H:%M:%S")
        live_count = sum(1 for r in results if r.get("region") == "对局实时")
        seen = set()
        for r in results:
            ip = r.get("ip", "")
            seen.add(ip)
            avg = r.get("avg")
            loss = r.get("loss", 0.0)
            if avg is not None:
                self.history.setdefault(ip, deque(maxlen=120)).append(avg)
            if r.get("error"):
                status = "解析失败"
            elif loss >= 100:
                status = "全部超时"
            elif loss > 5:
                status = "严重丢包"
            elif loss > 0:
                status = "有丢包"
            elif avg is None:
                status = "超时"
            elif avg < 150:
                status = "流畅"
            elif avg < 300:
                status = "偏高"
            else:
                status = "很高"
            avg_txt = "%.0f ms" % avg if avg is not None else "—"
            loss_txt = "%.0f%%" % loss if loss is not None else "—"
            vals = (r.get("region", ""), r.get("name", ""), ip, avg_txt, loss_txt, status)
            if self.tree.exists(ip):
                self.tree.item(ip, values=vals)
            else:
                self.tree.insert("", "end", iid=ip, values=vals)
        for iid in list(self.tree.get_children("")):
            if iid not in seen and iid not in {s.get("ip") for s in self.servers}:
                self.tree.delete(iid)
        self._draw_chart()
        self.set_status("最后更新 %s | 监测 %d 个目标 | 游戏对局连接 %d 个"
                        % (now, len(results), live_count))

    def _draw_chart(self):
        c = self.chart
        c.delete("all")
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 80 or h < 60:
            return
        left, top, right, bottom = 8, 26, w - 10, h - 22
        plot_w = right - left
        plot_h = bottom - top
        max_samples = 120
        values = [v for deq in self.history.values() for v in deq]
        max_val = max([50.0] + values)
        max_val = max(50.0, (max_val // 50 + 1) * 50)

        c.create_line(left, bottom, right, bottom, fill="#888888")
        c.create_line(left, top, left, bottom, fill="#888888")
        for i in range(5):
            y = bottom - plot_h * i / 4
            c.create_line(left, y, right, y, fill="#eeeeee")
            c.create_text(left - 4, y, anchor="e", text=str(int(max_val * i / 4)))

        servers = [s for s in self.servers if (s.get("ip") or "").strip()]
        idx = 0
        legend_col = 0
        legend_row = 0
        for s in servers:
            ip = s["ip"].strip()
            deq = self.history.get(ip)
            if not deq:
                idx += 1
                continue
            color = COLORS[idx % len(COLORS)]
            idx += 1
            n = len(deq)
            pts = []
            for j, v in enumerate(deq):
                px = left + j * plot_w / (max_samples - 1)
                py = bottom - (min(v, max_val) / max_val) * plot_h
                pts.append((px, py))
            if len(pts) == 1:
                c.create_oval(pts[0][0] - 2, pts[0][1] - 2, pts[0][0] + 2, pts[0][1] + 2, fill=color)
            else:
                for k in range(len(pts) - 1):
                    c.create_line(pts[k][0], pts[k][1], pts[k + 1][0], pts[k + 1][1],
                                  fill=color, width=2)
            last = deq[-1]
            label = "%s %s %.0fms" % (s.get("region", ""), s.get("name", ""), last)
            c.create_text(left + 6 + legend_col * 230, 5 + legend_row * 12,
                          anchor="w", text=label, fill=color,
                          font=("Microsoft YaHei UI", 8))
            legend_col += 1
            if legend_col >= 3:
                legend_col = 0
                legend_row += 1

    def _server_dialog(self, server=None, title="添加服务器"):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.transient(self.root)
        win.grab_set()
        win.resizable(False, False)
        rv = {"ok": False, "data": None}

        var_region = tk.StringVar(value=server.get("region", "俄服 CIS") if server else "俄服 CIS")
        var_name = tk.StringVar(value=server.get("name", "") if server else "")
        var_ip = tk.StringVar(value=server.get("ip", "") if server else "")

        ttk.Label(win, text="区域:").grid(row=0, column=0, sticky="e", padx=6, pady=6)
        ttk.Combobox(win, textvariable=var_region, width=16, state="readonly",
                     values=("俄服 CIS", "欧服 EU", "美服 NA", "亚服 SA", "自定义")).grid(row=0, column=1, sticky="w")
        ttk.Label(win, text="名称:").grid(row=1, column=0, sticky="e", padx=6, pady=6)
        ttk.Entry(win, textvariable=var_name, width=20).grid(row=1, column=1, sticky="w")
        ttk.Label(win, text="IP 地址:").grid(row=2, column=0, sticky="e", padx=6, pady=6)
        ttk.Entry(win, textvariable=var_ip, width=20).grid(row=2, column=1, sticky="w")

        def ok():
            rv["data"] = {"region": var_region.get(), "name": var_name.get(), "ip": var_ip.get().strip()}
            rv["ok"] = True
            win.destroy()

        ttk.Button(win, text="确定", command=ok).grid(row=3, column=0, padx=6, pady=10)
        ttk.Button(win, text="取消", command=win.destroy).grid(row=3, column=1, sticky="w")
        win.wait_window()
        return rv

    def _add_server(self):
        rv = self._server_dialog(title="添加服务器")
        if rv["ok"] and rv["data"].get("ip"):
            self.servers.append(rv["data"])
            save_servers(self.servers)
            self.push_log("已添加服务器: %s (%s)" % (rv["data"]["name"], rv["data"]["ip"]))

    def _edit_server(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先在列表中选择要编辑的服务器。")
            return
        ip = sel[0]
        target = next((s for s in self.servers if s.get("ip") == ip), None)
        if not target:
            return
        rv = self._server_dialog(target, "编辑服务器")
        if rv["ok"] and rv["data"].get("ip"):
            target.update(rv["data"])
            save_servers(self.servers)

    def _delete_server(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "请先选择要删除的服务器。")
            return
        ip = sel[0]
        self.servers = [s for s in self.servers if s.get("ip") != ip]
        self.history.pop(ip, None)
        save_servers(self.servers)
        self.tree.delete(ip)

    # ---------------- 优化页

    def start_optimize(self):
        threading.Thread(target=self._optimize_worker, daemon=True).start()

    def _optimize_worker(self):
        self.push_log("=== 开始优化 %s ===" % now_str())
        backup = load_backup()

        if self.var_tcp.get():
            backup["tcp"] = backup_tcp_tweaks()
            applied, skipped = apply_tcp_tweaks()
            self.push_log("→ TCP 参数: 已优化 %d 个接口%s" % (
                len(applied), "（%d 个跳过，需要管理员权限）" % len(skipped) if skipped else ""))
        if self.var_throttle.get():
            backup["throttle"] = backup_throttle()
            self.push_log("→ 带宽限制: %s" % ("已关闭" if apply_throttle() else "设置失败"))
        if self.var_dnsflush.get():
            self.push_log("→ DNS 缓存: %s" % ("已清理" if flush_dns() else "清理失败"))
        if self.var_power.get():
            old = get_active_scheme_guid()
            if old:
                backup["power"] = old
                self.push_log("→ 电源计划: %s" % ("已切换高性能" if set_power_scheme(HIGH_PERF_GUID) else "切换失败"))
            else:
                self.push_log("→ 电源计划: 未识别到当前方案，跳过")
        if self.var_dns.get():
            self.push_log("→ DNS 测速中（约 10 秒）...")
            valid, all_res = pick_fastest_dns()
            for name, ip, t in all_res:
                self.push_log("   %s %s: %s" % (name, ip, "%.0f ms" % t if t is not None else "超时"))
            if valid:
                backup["dns"] = get_dns_info()
                name, ip, t = valid[0]
                adapters = backup["dns"]
                adapter = adapters[0]["adapter"] if adapters else None
                if adapter and set_dns(adapter, [ip]):
                    self.push_log("→ 已将 [%s] 的 DNS 设为 %s (%s, %.0f ms)" % (adapter, name, ip, t))
                else:
                    self.push_log("→ DNS 设置失败，请检查网卡名称")
            else:
                self.push_log("→ 所有 DNS 均测速失败，跳过")
        save_backup(backup)

        if self.var_priority.get():
            pids = set_game_priority()
            if pids:
                self.push_log("→ 游戏进程优先级已设为“高” (PID: %s)" % ", ".join(str(p) for p in pids))
            else:
                self.push_log("→ 游戏未运行，跳过进程优先级")
        self.push_log("=== 优化完成 %s ===" % now_str())
        self.push_log("提示：TCP 参数需重启电脑或重新连接网络后完全生效。\n")
        self.queue.put({"type": "done", "text": "优化完成。\n\nTCP 参数需重启电脑或重新连接网络后完全生效。"})
        log_line("optimize done")

    def restore_defaults(self):
        threading.Thread(target=self._restore_worker, daemon=True).start()

    def _restore_worker(self):
        backup = load_backup()
        if not backup:
            self.queue.put({"type": "done", "text": "没有找到优化备份，无法恢复。\n（只有本工具优化过的项才会被记录）"})
            return
        self.push_log("=== 恢复默认设置 %s ===" % now_str())
        if backup.get("tcp"):
            restored, failed = restore_tcp_tweaks(backup["tcp"])
            self.push_log("→ TCP 参数: 已恢复 %d 个接口%s" % (
                len(restored), "（%d 个失败）" % len(failed) if failed else ""))
        if backup.get("throttle"):
            self.push_log("→ 带宽限制: %s" % ("已恢复" if restore_throttle(backup["throttle"]) else "恢复失败"))
        if backup.get("power"):
            self.push_log("→ 电源计划: %s" % ("已恢复" if set_power_scheme(backup["power"]) else "恢复失败"))
        if backup.get("dns"):
            n = restore_dns(backup["dns"])
            self.push_log("→ DNS: 已恢复 %d 个适配器" % n)
        flush_dns()
        save_backup({})
        self.push_log("=== 恢复完成 %s ===\n" % now_str())
        self.queue.put({"type": "done", "text": "已恢复优化前的系统设置。"})
        log_line("restore done")

    # ---------------- 路由页

    def start_tracert(self):
        target = self.var_route_target.get().strip()
        if not target:
            messagebox.showinfo(APP_NAME, "请输入目标 IP 或域名。")
            return
        self.route_out.delete("1.0", "end")
        self.tracert_buf = []
        threading.Thread(target=self._tracert_worker, args=(target,), daemon=True).start()

    def _tracert_worker(self, target):
        self.queue.put({"type": "tracert", "text": "===== 路由追踪 %s =====" % target})
        try:
            proc = subprocess.Popen(["tracert", "-d", "-h", "25", target],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="gbk", errors="replace",
                                    creationflags=CREATE_NO_WINDOW)
            self.tracert_proc = proc
            for line in proc.stdout:
                line = line.rstrip()
                self.tracert_buf.append(line)
                self.queue.put({"type": "tracert", "text": line})
            proc.wait()
        except Exception as e:
            self.queue.put({"type": "tracert", "text": "错误: %s" % e})
        finally:
            self.tracert_proc = None
            self.queue.put({"type": "tracert", "text": "===== 追踪完成 ====="})

    def start_route_ping(self):
        target = self.var_route_target.get().strip()
        if not target:
            messagebox.showinfo(APP_NAME, "请输入目标 IP 或域名。")
            return
        self.route_stop.clear()
        threading.Thread(target=self._route_ping_worker, args=(target,), daemon=True).start()

    def _route_ping_worker(self, target):
        self.route_stop = threading.Event()
        self.queue.put({"type": "route_ping", "text": "===== 持续丢包检测 %s (30 次) =====" % target})
        samples = []
        for i in range(30):
            if self.route_stop.is_set():
                break
            r = ping_host(target, count=1, timeout=1.5)
            if r.get("error"):
                self.queue.put({"type": "route_ping", "text": "第 %02d 次: %s" % (i + 1, r["error"])})
                continue
            if r.get("avg") is not None:
                samples.append(r["avg"])
                self.queue.put({"type": "route_ping",
                                "text": "第 %02d 次: %.0f ms" % (i + 1, r["avg"])})
            else:
                self.queue.put({"type": "route_ping", "text": "第 %02d 次: 超时" % (i + 1)})
            for _ in range(10):
                if self.route_stop.is_set():
                    break
                time.sleep(0.1)
        if samples:
            loss = (30 - len(samples)) * 100.0 / 30
            summary = ("结果: 有效 %d/30, 平均 %.0f ms, 最小 %.0f ms, 最大 %.0f ms, 丢包 %.0f%%"
                       % (len(samples), sum(samples) / len(samples), min(samples),
                          max(samples), loss))
        else:
            summary = "结果: 全部超时"
        self.queue.put({"type": "route_ping", "text": summary})
        self.queue.put({"type": "route_ping", "text": "===== 检测完成 ====="})

    def stop_route(self):
        self.route_stop.set()
        if self.tracert_proc:
            try:
                self.tracert_proc.kill()
            except Exception:
                pass
            self.tracert_proc = None

    def export_report(self):
        ping_lines = []
        for r in self.last_monitor:
            avg = r.get("avg")
            loss = r.get("loss", 0.0)
            ping_lines.append("  %s | %s | %s | 平均 %s | 丢包 %.0f%%" % (
                r.get("region", ""), r.get("name", ""), r.get("ip", ""),
                "%.0f ms" % avg if avg is not None else "—", loss))
        tracert_text = "\n".join(self.tracert_buf)
        report = build_report(ping_lines=ping_lines, tracert_text=tracert_text)
        default_name = "WT诊断报告_%s.txt" % datetime.now().strftime("%Y%m%d_%H%M")
        path = filedialog.asksaveasfilename(title="保存诊断报告", defaultextension=".txt",
                                            initialfile=default_name,
                                            filetypes=[("文本文件", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(report)
            messagebox.showinfo(APP_NAME, "诊断报告已保存:\n%s" % path)
        except Exception as e:
            messagebox.showerror(APP_NAME, "保存失败: %s" % e)

    # ---------------- 代理页

    def test_proxy_now(self):
        host = self.var_p_host.get().strip()
        try:
            port = int(self.var_p_port.get().strip())
        except Exception:
            messagebox.showwarning(APP_NAME, "端口格式不正确。")
            return
        if not host:
            messagebox.showwarning(APP_NAME, "请先填写节点服务器地址。")
            return
        target_full = self.var_p_target.get().strip() or "login.warthunder.com:443"
        target, _, tport_s = target_full.partition(":")
        try:
            tport = int(tport_s) if tport_s else 443
        except Exception:
            tport = 443
        threading.Thread(target=self._proxy_test_worker,
                         args=(self.var_p_type.get(), host, port,
                               self.var_p_user.get(), self.var_p_pass.get(),
                               target, tport), daemon=True).start()

    def _proxy_test_worker(self, p_type, host, port, user, password, target, tport):
        self.queue.put({"type": "proxy_log",
                        "text": "[%s] 正在测试 %s://%s:%d ...\n"
                                % (now_str(), p_type.lower(), host, port)})
        elapsed, err = test_proxy(p_type, host, port, user, password, target, tport)
        self.queue.put({"type": "proxy_result", "elapsed": elapsed, "error": err})
        log_line("proxy test %s:%s -> %s" % (host, port, "OK" if not err else err))

    def generate_clash(self):
        text = self._clash_text()
        self._append_proxy_out("\n----- 生成的 Clash 规则 -----\n" + text + "\n")
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self._append_proxy_out("(已复制到剪贴板，可粘贴到 Clash 配置中)\n")
        except Exception:
            pass
        self._save_settings()

    def save_clash_file(self):
        text = self._clash_text()
        path = filedialog.asksaveasfilename(title="保存规则文件", defaultextension=".yaml",
                                            initialfile="warthunder-clash.yaml",
                                            filetypes=[("YAML 配置", "*.yaml"), ("文本文件", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            messagebox.showinfo(APP_NAME, "规则文件已保存:\n%s" % path)
        except Exception as e:
            messagebox.showerror(APP_NAME, "保存失败: %s" % e)

    def _clash_text(self):
        try:
            port = int(self.var_p_port.get().strip())
        except Exception:
            port = 1080
        p_type = "socks5" if self.var_p_type.get() == "SOCKS5" else "http"
        return generate_clash_config(
            node_name=self.var_node_name.get().strip() or "my-node",
            node_type=p_type,
            server=self.var_p_host.get().strip(),
            port=port,
            username=self.var_p_user.get().strip(),
            password=self.var_p_pass.get().strip())

    # ---------------- 保存与退出

    def _save_settings(self):
        try:
            interval = int(self.var_interval.get())
        except Exception:
            interval = 5
        settings = {
            "interval": interval,
            "live": bool(self.var_live.get()),
            "route_target": self.var_route_target.get().strip(),
            "proxy_type": self.var_p_type.get(),
            "proxy_host": self.var_p_host.get().strip(),
            "proxy_port": self.var_p_port.get().strip(),
            "proxy_user": self.var_p_user.get().strip(),
            "proxy_pass": self.var_p_pass.get().strip(),
            "proxy_target": self.var_p_target.get().strip(),
            "node_name": self.var_node_name.get().strip(),
        }
        save_settings(settings)

    def _on_close(self):
        if self.monitor and self.monitor.is_alive():
            self.monitor.stop_event.set()
        if self.tracert_proc:
            try:
                self.tracert_proc.kill()
            except Exception:
                pass
        self._save_settings()
        save_servers(self.servers)
        self.root.destroy()


ABOUT_TEXT = """战争雷霆网络加速助手 v1.0.0

【它能做什么】
1. 延迟监测：对俄服/欧服/美服等已知服务器持续测速并绘制曲线；游戏进行时自动识别
   aces.exe 正在连接的服务器 IP 并测速。
2. 一键优化：TCP 延迟参数、关闭系统网络带宽限制、清理 DNS 缓存、游戏进程高优先级、
   DNS 测速优选、高性能电源计划（均可备份恢复）。
3. 路由诊断：tracert 定位高延迟/丢包跳点，持续丢包检测，一键导出诊断报告供联系
   宽带运营商时使用。
4. 代理节点配合：填写你自己的 SOCKS5/HTTP 节点并测试连通性，生成 Clash 加速规则；
   开启 Clash 的 TUN 模式后即可让游戏 UDP 流量走代理。

【它不能做什么】
- 不能凭空缩短物理距离。延迟主要取决于你到服务器的线路，本工具只优化本地和线路质量。
- 不包含代理节点。真正的"加速"需要你自备节点或使用运营商优化线路。
- 不修改游戏文件、不注入游戏进程，不涉及 War Thunder 客户端本身的任何改动。

【注意事项】
- 需要 Windows 10/11，建议以管理员身份运行（UAC 提示时点"是"）。
- TCP 参数修改后需重启电脑或重新连接网络才能完全生效。
- 修改 DNS / 电源计划前会自动备份，可在"一键优化"页点击"恢复默认"还原。
- 若杀毒软件误报，请将程序加入信任列表（PyInstaller 打包的绿色程序常见此情况）。
- 服务器 IP 列表来自社区公开整理，可能随游戏更新变化，可用"对局实时"识别或自行添加。
"""


# ---------------------------------------------------------------- 自检

def selftest():
    out = {
        "version": APP_VERSION,
        "time": now_str(),
        "admin": is_admin(),
        "tk": TK_OK,
        "tk_error": TK_ERROR if not TK_OK else "",
        "os": _os_version(),
        "frozen": bool(getattr(sys, "frozen", False)),
    }
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", "")
        out["meipass"] = base
        for rel in ("_tkinter.pyd", "tcl86t.dll", "tk86t.dll",
                    "tcl", "tcl/tcl8.6/init.tcl", "tcl/tk8.6"):
            out["has_" + rel.replace("/", "_").replace(".", "_")] = os.path.exists(
                os.path.join(base, rel))
    out["game_path"] = find_game_path()
    out["game_pids"] = get_game_pids()
    out["game_conns"] = get_game_connections()
    out["dns_info"] = get_dns_info()
    out["active_tcp_interfaces"] = [n for n in _iter_tcp_interfaces() if _interface_active(n)]
    out["backup"] = {"tcp": backup_tcp_tweaks(), "throttle": backup_throttle(),
                     "power": get_active_scheme_guid()}
    out["ping_ali"] = ping_host("223.5.5.5", 3, 1.0)
    out["ping_wt_cis"] = ping_host("185.106.204.4", 3, 1.0)
    out["dns_query_ms"] = dns_query_time("223.5.5.5")
    try:
        with open(SELFTEST_FILE, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print("write selftest failed:", e)
        return 1
    return 0


def guismoke():
    """创建并运行界面 2 秒, 成功则写出标记文件 (用于打包后验证 GUI 可用)。"""
    ok_file = os.path.join(os.environ.get("TEMP", os.path.expanduser("~")),
                           "wtbooster_guismoke.txt")
    try:
        root = tk.Tk()

        def _finish():
            with open(ok_file, "w", encoding="utf-8") as f:
                f.write("GUI OK " + now_str())
            root.destroy()

        root.after(2000, _finish)
        root.mainloop()
        return 0
    except Exception as e:
        try:
            with open(ok_file, "w", encoding="utf-8") as f:
                f.write("GUI FAIL: %s" % e)
        except Exception:
            pass
        return 1


def _fatal(msg):
    try:
        ctypes.windll.user32.MessageBoxW(None, msg, APP_NAME, 0x10)
    except Exception:
        pass


# ---------------------------------------------------------------- 入口

def main():
    if "--selftest" in sys.argv:
        sys.exit(selftest())

    if not TK_OK:
        _fatal("缺少图形界面组件，无法启动。\n\n%s" % TK_ERROR)
        sys.exit(1)
    if "--guismoke" in sys.argv:
        sys.exit(guismoke())

    if not is_admin() and "--noelevate" not in sys.argv:
        try:
            args = " ".join('"%s"' % a for a in sys.argv)
            ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                                      args, None, 1)
            if ret > 32:
                sys.exit(0)
        except Exception:
            pass

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    try:
        root = tk.Tk()
        App(root)
        root.mainloop()
    except Exception as e:
        log_line("fatal: %s" % e)
        _fatal("程序启动失败:\n\n%s" % e)


if __name__ == "__main__":
    main()
