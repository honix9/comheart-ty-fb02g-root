#!/usr/bin/env python3
"""ont_root — 天邑 COMHEART TY-FB02G (TY-F802G) 等光猫 root 获取与管理 CLI 工具

依赖: 仅 Python 3 标准库（支持 Linux / macOS / Windows）。
"""

import argparse
import os
import re
import select
import socket
import subprocess
import sys
import time
import urllib.request
from typing import List, Optional, Sequence, Tuple

DEFAULT_HOST = "192.168.1.1"
DEFAULT_WEB_PORT = "8080"
DEFAULT_TELNET_PORT = 23
DEFAULT_TELNET_USER = "telnetadmin"
DEFAULT_TELNET_PASS = "telnetadmin"
DEFAULT_UA = "curl/8.0"

# 5 组 SU 字符表（社区逆向，天邑 TY / TEWA 系列通用）
SU_TABLES: Tuple[str, ...] = (
    "QbNUTaMecPWVSKdCgXIJRrsfYXwyqpvnDHWzQuPmAGtAxRTphBcwBnNkjbFmvVMqaFkEutSrDCxsCKjBzEyDEUJTZfHZghMHYFdeASGNaUgFtdbYRksjJHkFNXMcKdfw",
    "NXMcKdfwRkshJHkFaUgFtdbYYFdeASGNZfHZghMHzEyDEUJTDCxsCKjBaFkEutSrjbFmvVMqhBcwBnNkAGtAxRTpDHWzQuPmYXwyqpvngXIJRrsfcPWVSKdCQbNUTaMe",
    "eMaTUNbQCdKSVWPcfsrRJIXgnvpqywXYmPuQzWHDpTRxAtGAkNnBwcBhqMVvmFbjrStuEkFaBjKCsxCDTJUEDyEzHMhgZHfZNGSAedFYYbdtFgUaFkHJhskRwfdKcMXN",
    "CbntTaMGFPWTSkdCtXIYRrsfaXyyqpvRbHWAJuPSAGtacRTpVKcmBnNevbFMvSMPDFkEuRSDXCssCKjszEyDEUJCZfckghBHYFseASaNaUgFPfbYRLSubTkFKXMcKdfH",
    "gXIJRrsfNXMcKdfwYXwZqpvnQuPmDHWzAGtQxRTpjbFmvVMqDCxsjBCKzEyDEUJTHbCwBnIkZfHZghMHYASGFdeNcPWVSKdCaUgFtdbYRkshJHkFQbNUTaMeaFkLutSr",
)

_SENTINEL_EXPR = 'echo __ONT_""_END__'
_SENTINEL_MARK = "__ONT__END__"


def http_get(url: str, timeout: int = 8) -> str:
    """优先使用 curl 请求（部分固件对 urllib 默认行为偶发异常），不可用时自动回退 urllib。"""
    try:
        out = subprocess.run(
            ["curl", "-s", "-m", str(timeout), "-A", DEFAULT_UA, url],
            capture_output=True,
            timeout=timeout + 5,
        )
        if out.returncode == 0:
            return out.stdout.decode("utf-8", "ignore")
    except Exception:
        pass

    try:
        req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "ignore")
    except Exception:
        return ""


def normalize_mac(mac_hex: str) -> str:
    return "".join(c for c in mac_hex.upper() if c in "0123456789ABCDEF")


def gen_su(mac_hex: str) -> List[str]:
    """根据光猫 BaseMac 计算 5 组 SU 密码候选。"""
    h = normalize_mac(mac_hex)
    if len(h) < 12:
        raise ValueError(f"无效的 MAC 地址（至少需要 12 位十六进制字符）: {mac_hex!r}")

    v19 = [ord(c) for c in reversed(h[-8:])]
    v10 = next(((c - 48) | j for j, c in enumerate(v19) if 49 <= c <= 57), 5)
    res: List[List[str]] = [[] for _ in SU_TABLES]

    for k in range(len(v19)):
        v15 = (v19[k] & v19[7 - k]) if k < 4 else (v19[k] | v19[k - 4])
        v16 = v15 + v10
        if v16 > 127:
            v16, v10 = k, k
        for i, table in enumerate(SU_TABLES):
            res[i].append(table[v16])
        v10 += max(k, 1)

    return ["".join(chars) for chars in res]


class TelnetSession:
    """轻量级纯标准库 Telnet 客户端（自动处理 RFC 854 IAC 协商）。"""

    def __init__(self, host: str, port: int = DEFAULT_TELNET_PORT, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    def __enter__(self) -> "TelnetSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def read_raw(self, timeout: float = 1.0) -> bytes:
        buf = b""
        end = time.monotonic() + timeout
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            r, _, _ = select.select([self.sock], [], [], min(0.2, remaining))
            if not r:
                continue
            try:
                chunk = self.sock.recv(8192)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        return buf

    def _clean_iac(self, buf: bytes) -> str:
        out = bytearray()
        i = 0
        n = len(buf)
        while i < n:
            if buf[i] == 255 and i + 1 < n:
                cmd = buf[i + 1]
                if cmd in (251, 252, 253, 254) and i + 2 < n:
                    reply = 254 if cmd in (251, 253) else 252
                    try:
                        self.sock.sendall(bytes([255, reply, buf[i + 2]]))
                    except OSError:
                        pass
                    i += 3
                    continue
                if cmd == 250:
                    j = buf.find(b"\xff\xf0", i)
                    i = (j + 2) if j >= 0 else n
                    continue
                i += 2
                continue
            out.append(buf[i])
            i += 1
        return out.decode("utf-8", "ignore")

    def read(self, timeout: float = 1.0) -> str:
        return self._clean_iac(self.read_raw(timeout))

    def send(self, line: str, timeout: float = 1.0) -> str:
        self.sock.sendall(line.encode("utf-8") + b"\r\n")
        return self.read(timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class ONTClient:
    """光猫接口与 Telnet root 会话封装。"""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        web_port: str = DEFAULT_WEB_PORT,
        telnet_port: int = DEFAULT_TELNET_PORT,
        telnet_user: str = DEFAULT_TELNET_USER,
        telnet_pass: str = DEFAULT_TELNET_PASS,
        no_su: bool = False,
        allow_no_su: bool = False,
        su_override: Optional[str] = None,
        cmd_timeout: float = 15.0,
    ):
        self.host = host
        self.web_port = str(web_port)
        self.telnet_port = int(telnet_port)
        self.telnet_user = telnet_user
        self.telnet_pass = telnet_pass
        self.no_su = no_su
        self.allow_no_su = allow_no_su
        self.su_override = su_override
        self.cmd_timeout = cmd_timeout
        self._telnet: Optional[TelnetSession] = None
        self._su: Optional[str] = None
        self._su_table_idx: Optional[int] = None

    def __enter__(self) -> "ONTClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        if self._telnet is not None:
            self._telnet.close()
            self._telnet = None

    def get_base_mac(self) -> str:
        url = f"http://{self.host}:{self.web_port}/entelnet.cgi"
        body = http_get(url)
        m = re.search(r"BaseMac=\(([0-9A-Fa-f]+)\)", body or "")
        if not m:
            raise RuntimeError(f"未从 {url} 获取到 BaseMac；返回片段: {body[:120]!r}")
        return m.group(1).upper()

    def is_telnet_open(self, timeout: float = 3.0) -> bool:
        try:
            with socket.create_connection((self.host, self.telnet_port), timeout=timeout):
                return True
        except OSError:
            return False

    def enable_telnet(
        self, su_candidates: Optional[Sequence[str]] = None
    ) -> Tuple[Optional[str], Optional[int]]:
        """使用 Verification_code 开启 telnet，返回 (命中的 SU, 表编号 1..5)。"""
        if su_candidates is None:
            mac = self.get_base_mac()
            su_candidates = gen_su(mac)

        for idx, su in enumerate(su_candidates, start=1):
            url = f"http://{self.host}:{self.web_port}/entelnet.cgi?Verification_code={su}"
            body = http_get(url)
            if "SUCCESS" in body.upper():
                return su, idx
        return None, None

    def connect(self) -> Tuple[TelnetSession, Optional[str]]:
        if self._telnet is not None:
            return self._telnet, self._su

        su = self.su_override
        table_idx: Optional[int] = None

        if su:
            if not self.is_telnet_open():
                matched, _ = self.enable_telnet([su])
                if not matched:
                    raise RuntimeError("指定的 --su 无法开启 telnet（Verification_code 未通过）")
        else:
            if not self.no_su or not self.is_telnet_open():
                mac = self.get_base_mac()
                su, table_idx = self.enable_telnet(gen_su(mac))
                if not su and not self.allow_no_su and not self.no_su:
                    raise RuntimeError("5 组 SU 候选均未命中，无法开启或提权 telnet")

        t = TelnetSession(self.host, self.telnet_port)
        out = t.read(1.0)
        if "login" in out.lower():
            out = t.send(self.telnet_user, 1.0)
        if "password" in out.lower():
            out = t.send(self.telnet_pass, 1.2)

        if su and not self.no_su:
            out = t.send("su", 1.0)
            if "password" in out.lower():
                t.send(su, 1.2)

        self._telnet = t
        self._su = su if not self.no_su else None
        self._su_table_idx = table_idx
        return t, self._su

    def exec(self, cmd: str, timeout: Optional[float] = None) -> str:
        t, _ = self.connect()
        wait_limit = self.cmd_timeout if timeout is None else timeout

        t.sock.sendall(cmd.encode("utf-8") + b"\r\n")
        buf = t.read(0.3)
        t.sock.sendall(_SENTINEL_EXPR.encode("utf-8") + b"\r\n")

        end = time.monotonic() + wait_limit
        while time.monotonic() < end and _SENTINEL_MARK not in buf:
            buf += t.read(0.4)

        idx = buf.find(_SENTINEL_MARK)
        raw = buf[:idx] if idx >= 0 else buf

        lines = raw.replace("\r", "").split("\n")
        cleaned: List[str] = []
        skipped_cmd_echo = False
        for ln in lines:
            stripped = ln.strip()
            if not skipped_cmd_echo and stripped == cmd.strip():
                skipped_cmd_echo = True
                continue
            if _SENTINEL_EXPR in ln:
                continue
            if stripped in ("#", "$"):
                continue
            cleaned.append(ln)

        # 去掉首尾纯空白行，保留命令输出内部的空行
        while cleaned and not cleaned[0].strip():
            cleaned.pop(0)
        while cleaned and not cleaned[-1].strip():
            cleaned.pop()
        return "\n".join(cleaned)

    def disable_telnet(self) -> str:
        return self.exec("kill $(pidof telnetd) 2>/dev/null; echo telnetd_stopped")

    def open_ipv6_ports(
        self, ports: Sequence[int], protos: Sequence[str] = ("tcp", "udp")
    ) -> List[Tuple[str, int, str]]:
        results: List[Tuple[str, int, str]] = []
        for proto in protos:
            for port in ports:
                cmd = (
                    f"ip6tables -C forward_firewall -p {proto} --dport {port} -j ACCEPT 2>/dev/null || "
                    f"ip6tables -I forward_firewall 1 -p {proto} --dport {port} -j ACCEPT; "
                    f"echo ok-{proto}-{port}"
                )
                out = self.exec(cmd).strip()
                results.append((proto, port, out))
        return results


def print_status(client: ONTClient, check_ports: Sequence[int]) -> None:
    print(f"ONT: {client.host}  web:{client.web_port}  telnet:{client.telnet_port}")
    cands: List[str] = []
    try:
        mac = client.get_base_mac()
        cands = gen_su(mac)
        print(f"BaseMac: {mac}")
        print("SU 候选:")
        for i, su in enumerate(cands, start=1):
            print(f"  CT{i}: {su}")
    except Exception as exc:
        print(f"获取 BaseMac 失败: {exc}")

    if not client.is_telnet_open():
        print("telnet: OFF（可使用 --enable-telnet 开启）")
        return

    print("telnet: ON")
    if not cands and not client.su_override and not client.no_su:
        return

    try:
        _, used_su = client.connect()
        if used_su:
            tag = f" (CT{client._su_table_idx})" if client._su_table_idx else ""
            print(f"SU 命中: {used_su}{tag}")
        print("uname:", client.exec("uname -a"))
        print("uid:", client.exec("cat /proc/self/status | grep -E '^Uid:'"))
        v6 = client.exec("ip -6 addr show br0 | grep inet6")
        print("br0 IPv6:\n" + (v6 or "  (无)"))
        for port in check_ports:
            rules = client.exec(f"ip6tables -L forward_firewall -n | grep {port}")
            print(f"ip6tables forward_firewall (port {port}):")
            print(rules or "  (未放行)")
    except Exception as exc:
        print(f"root 状态检查失败: {exc}")


def run_interactive(client: ONTClient) -> None:
    _, used_su = client.connect()
    prompt_tag = "# " if used_su else "$ "
    print(f"ONT shell ({client.host})  SU={used_su or '未使用'}  ; 输入 exit 退出")
    while True:
        try:
            line = input(prompt_tag).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line in ("exit", "quit"):
            break
        if line:
            print(client.exec(line))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ont_root.py",
        description="天邑 COMHEART TY-FB02G / TY-F802G（及同族 TEWA 系列）光猫 root 获取与管理工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  python3 ont_root.py --calc-su AA:BB:CC:11:22:33     # 离线根据 MAC 计算 5 组 SU\n"
            "  python3 ont_root.py --status                        # 检查 BaseMac / telnet / root / IPv6\n"
            "  python3 ont_root.py --enable-telnet                 # 仅开启 telnet\n"
            "  python3 ont_root.py --disable-telnet                # 关闭 telnetd\n"
            "  python3 ont_root.py --open-ipv6-port 51413          # 幂等放行 IPv6 tcp/udp 51413 入站\n"
            "  python3 ont_root.py 'uname -a' 'ls /tmp'            # 非交互执行命令\n"
            "  python3 ont_root.py                                 # 进入交互式 root shell\n"
        ),
    )

    conn = parser.add_argument_group("连接参数（亦可通过环境变量覆盖）")
    conn.add_argument(
        "--host",
        default=os.environ.get("ONT_HOST", DEFAULT_HOST),
        help=f"光猫管理 IP（环境变量 ONT_HOST，默认 {DEFAULT_HOST}）",
    )
    conn.add_argument(
        "--web-port",
        default=os.environ.get("ONT_WEB_PORT", DEFAULT_WEB_PORT),
        help=f"光猫 Web 端口（环境变量 ONT_WEB_PORT，默认 {DEFAULT_WEB_PORT}）",
    )
    conn.add_argument(
        "--telnet-port",
        type=int,
        default=int(os.environ.get("ONT_TELNET_PORT", str(DEFAULT_TELNET_PORT))),
        help=f"光猫 Telnet 端口（环境变量 ONT_TELNET_PORT，默认 {DEFAULT_TELNET_PORT}）",
    )
    conn.add_argument(
        "--user",
        default=os.environ.get("ONT_TELNET_USER", DEFAULT_TELNET_USER),
        help=f"Telnet 用户名（环境变量 ONT_TELNET_USER，默认 {DEFAULT_TELNET_USER}）",
    )
    conn.add_argument(
        "--password",
        default=os.environ.get("ONT_TELNET_PASS", DEFAULT_TELNET_PASS),
        help=f"Telnet 密码（环境变量 ONT_TELNET_PASS，默认 {DEFAULT_TELNET_PASS}）",
    )
    conn.add_argument(
        "--su",
        default=os.environ.get("ONT_SU"),
        help="手动指定 SU 密码（环境变量 ONT_SU），跳过自动遍历",
    )
    conn.add_argument(
        "--no-su",
        action="store_true",
        help="跳过 su 提权，以普通 telnet 用户执行",
    )
    conn.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="单条命令等待超时时间（秒，默认 15）",
    )

    actions = parser.add_argument_group("常用操作")
    actions.add_argument(
        "--calc-su",
        metavar="MAC",
        help="离线模式：直接根据给定 MAC 计算 5 组 SU 候选（不访问光猫）",
    )
    actions.add_argument(
        "--status",
        action="store_true",
        help="只读状态检查（BaseMac / SU 候选 / telnet / root / IPv6）",
    )
    actions.add_argument(
        "--enable-telnet",
        action="store_true",
        help="通过 /entelnet.cgi 开启光猫 telnetd",
    )
    actions.add_argument(
        "--disable-telnet",
        action="store_true",
        help="终止光猫上的 telnetd 以降低暴露面",
    )
    actions.add_argument(
        "--open-ipv6-port",
        type=int,
        nargs="+",
        metavar="PORT",
        help="在光猫 ip6tables forward_firewall 中幂等放行指定 IPv6 入站端口",
    )
    actions.add_argument(
        "--proto",
        choices=("both", "tcp", "udp"),
        default="both",
        help="配合 --open-ipv6-port 使用，指定放行协议（默认 both）",
    )
    actions.add_argument(
        "--ipv6-bt",
        action="store_true",
        help="快捷方式：等同于 --open-ipv6-port 51413 --proto both",
    )

    parser.add_argument(
        "commands",
        nargs="*",
        help="非交互模式下依次执行的 Shell 命令；留空则进入交互式 shell",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.calc_su:
        try:
            mac = normalize_mac(args.calc_su)
            cands = gen_su(mac)
        except ValueError as exc:
            print(f"错误: {exc}", file=sys.stderr)
            return 2
        print(f"BaseMac: {mac}")
        for idx, su in enumerate(cands, start=1):
            print(f"  CT{idx}: {su}")
        return 0

    allow_no_su = bool(os.environ.get("ONT_ALLOW_NO_SU"))
    with ONTClient(
        host=args.host,
        web_port=args.web_port,
        telnet_port=args.telnet_port,
        telnet_user=args.user,
        telnet_pass=args.password,
        no_su=args.no_su,
        allow_no_su=allow_no_su,
        su_override=args.su,
        cmd_timeout=args.timeout,
    ) as client:
        try:
            if args.status:
                check_ports = args.open_ipv6_port or ([51413] if args.ipv6_bt else [])
                print_status(client, check_ports)
                return 0

            if args.enable_telnet:
                if args.su:
                    su, idx = client.enable_telnet([args.su])
                else:
                    su, idx = client.enable_telnet()
                if su:
                    tag = f" (CT{idx})" if idx and not args.su else ""
                    print(f"telnet 已开启，SU 命中: {su}{tag}")
                    return 0
                print("错误: SU 候选均未命中，未能开启 telnet", file=sys.stderr)
                return 1

            if args.disable_telnet:
                print(client.disable_telnet())
                return 0

            ports: List[int] = list(args.open_ipv6_port or [])
            if args.ipv6_bt and 51413 not in ports:
                ports.append(51413)
            if ports:
                protos = ("tcp", "udp") if args.proto == "both" else (args.proto,)
                for proto, port, out in client.open_ipv6_ports(ports, protos):
                    print(f"[{proto}:{port}] {out}")
                return 0

            if args.commands:
                for cmd in args.commands:
                    print(client.exec(cmd))
                return 0

            run_interactive(client)
            return 0
        except Exception as exc:
            print(f"错误: {exc}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    sys.exit(main())
