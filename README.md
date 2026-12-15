# 天邑 COMHEART TY-FB02G / TY-F802G 光猫 Root 获取与管理工具

[![Python 3](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

面向 **天邑康和 COMHEART `TY-FB02G` / `TY-F802G`**（10G PON FTTR 主网关）的纯 Python 标准库 CLI 工具与完整技术指南。无需第三方依赖、无需后台超级密码，支持一键算密、开启/关闭 Telnet、获取 Root Shell、非交互执行命令以及幂等放行 IPv6 防火墙入站端口。

---

## 适用型号与已测环境

- **实测通过**：天邑康和 `COMHEART TY-FB02G`（固件内部型号字符串 `COMHEART TY-F802G`，10G PON FTTR 主网关，固件 `V4.0.0`）
- **理论兼容**：同族暴露 `/entelnet.cgi` 接口并使用 5 组 SU 字符表的天邑 `TY-*` / `TEWA-*` 系列光猫
- **运行环境**：Python 3.8+（仅使用标准库，支持 Linux / macOS / Windows；本机需与光猫处于同一局域网）

> 提示：该型号 Web 后台通常为 `:80`（LuCI）与 `:8080`（厂商管理页），Telnet 端口为 `:23`。部分固件不提供 `telecomadmin` 命令，本工具直接通过 `entelnet.cgi` + `telnetadmin` + `su` 提权，不依赖 `telecomadmin`。

---

## 功能特性

- **离线算密（`--calc-su`）**：输入光猫 MAC，直接输出全部 5 组字符表（`CT1`–`CT5`）的 SU 密码候选，无需连接光猫。
- **自动开启 Telnet & 提权**：自动抓取 `BaseMac`，遍历 5 组 SU 候选调用 `/entelnet.cgi?Verification_code=...` 开启 `telnetd`，并登录提权至 `root`。
- **交互 / 非交互双模式**：支持进入交互式 BusyBox Root Shell，也支持在脚本或定时任务中传入单条/多条命令非交互执行。
- **状态检查（`--status`）**：一键检查 `BaseMac`、SU 候选、Telnet 开关状态、Root UID、内核版本及 `br0` IPv6 状态（若 Telnet 原本关闭，不会擅自开启）。
- **IPv6 防火墙入站放行（`--open-ipv6-port` / `--ipv6-bt`）**：在光猫 `ip6tables` 的 `forward_firewall` 链中幂等插入 `ACCEPT` 规则（先 `-C` 检查，不存在才 `-I`），适合 CGNAT 环境下放行 PT/BT 或内网服务的 IPv6 入站连接。
- **收尾减面（`--disable-telnet`）**：调试完成后一键终止 `telnetd`，降低局域网暴露面。

---

## 快速开始

下载 [ont_root.py](ont_root.py) 后直接运行（无需 `pip install`）：

```bash
# 1. 离线根据 MAC 计算 5 组 SU 密码（不访问光猫）
python3 ont_root.py --calc-su AA:BB:CC:11:22:33

# 2. 检查光猫状态（BaseMac / SU 候选 / telnet / root / IPv6）
python3 ont_root.py --status

# 3. 仅开启 telnet（会打印命中的 SU 与字符表编号）
python3 ont_root.py --enable-telnet

# 4. 进入交互式 root shell（输入 exit 退出）
python3 ont_root.py

# 5. 非交互执行单条或多条命令
python3 ont_root.py 'uname -a' 'cat /proc/version'

# 6. 幂等放行 IPv6 指定入站端口（默认同时放行 tcp 和 udp）
python3 ont_root.py --open-ipv6-port 51413
python3 ont_root.py --open-ipv6-port 8080 443 --proto tcp
# 或使用快捷参数放行 51413（BT/PT 常见端口）
python3 ont_root.py --ipv6-bt

# 7. 调试完毕后关闭 telnetd（推荐）
python3 ont_root.py --disable-telnet
```

### 连接参数与环境变量

所有连接参数既可通过命令行指定，也可通过环境变量覆盖：

| 命令行参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--host` | `ONT_HOST` | `192.168.1.1` | 光猫管理 IP |
| `--web-port` | `ONT_WEB_PORT` | `8080` | 光猫厂商 Web 端口 |
| `--telnet-port` | `ONT_TELNET_PORT` | `23` | Telnet 端口 |
| `--user` | `ONT_TELNET_USER` | `telnetadmin` | Telnet 登录用户名 |
| `--password` | `ONT_TELNET_PASS` | `telnetadmin` | Telnet 登录密码 |
| `--su` | `ONT_SU` | *(自动探测)* | 手动指定 SU 密码，跳过遍历 |
| `--no-su` | — | `False` | 跳过 `su` 提权，以普通用户执行 |
| `--timeout` | — | `15.0` | 单条命令超时时间（秒） |

完整参数说明可执行 `python3 ont_root.py --help` 查看。

---

## 技术原理与手工步骤

脚本内部自动化执行的就是以下 4 个步骤；如果环境没有 Python，也可以按此手工操作。

### 1. 获取 BaseMac

访问光猫 `:8080` 端口的 `/entelnet.cgi`（无需登录）：

```bash
curl -s http://192.168.1.1:8080/entelnet.cgi
# 示例返回：
# <html><head><title>enable_telnet</title></head><body>BaseMac=(AABBCC112233)</body></html>
```

### 2. 由 BaseMac 计算 SU 密码

取 12 位大写十六进制 `BaseMac` 的**后 8 位**并反转，逐字符取 ASCII 码记为 `v19[0..7]`：

```text
v10 = 找第一个 ASCII 落在 '1'..'9' (49..57) 的字符，取 (v19[j] - 48) | j；若无则取 5
for k in 0..7:
    v15 = (v19[k] & v19[7 - k])  if k < 4  else  (v19[k] | v19[k - 4])
    v16 = v15 + v10
    if v16 > 127:
        v16 = k
        v10 = k
    char = TABLE[v16]
    v10 += max(k, 1)
```

固件按不同批次/版本使用社区逆向出的 5 组 128 字符表（`CT1`–`CT5`，见 `ont_root.py` 中的 `SU_TABLES`；`TY-FB02G` V4.0.0 实测命中 `CT1`）。

以示例 MAC `AA:BB:CC:11:22:33`（`AABBCC112233`）为例，运行 `python3 ont_root.py --calc-su AA:BB:CC:11:22:33` 得到 5 组候选：

```text
BaseMac: AABBCC112233
  CT1: MenkVFMw
  CT2: fwKBtbfe
  CT3: bQchFSbN
  CT4: MGneSFMH
  CT5: sfBKUbsr
```

### 3. 调用 Verification_code 开启 Telnet

依次尝试候选密码，直到返回 `SUCCESS`：

```bash
curl -s "http://192.168.1.1:8080/entelnet.cgi?Verification_code=MenkVFMw"
# 命中返回：status=SUCCESS
# 错误返回：Verification code Error !
```

成功后光猫会在 `:23` 端口拉起 `telnetd`。

### 4. Telnet 登录并 `su` 提权

```text
telnet 192.168.1.1
Login: telnetadmin
Password: telnetadmin
$ su
Password: <命中的 SU 密码>
# cat /proc/self/status | grep '^Uid:'
```

### BusyBox 环境注意事项

- 光猫内置为裁剪版 BusyBox（如 1.31），部分 GNU 语法不可用：
  - `head` 不支持 `head -40`，需写 `head -n 40`；
  - `id` 命令可能不存在，可用 `cat /proc/self/status | grep '^Uid:'` 确认 `Uid: 0`；
  - `/etc/passwd` 中 `root` 默认 shell 通常为 `nologin`，无法直接以 `root` 登录 telnet，必须先用 `telnetadmin` 登录再执行 `su`。

---

## 重启后恢复与 IPv6 放行说明

由于对 `telnetd` 和 `ip6tables` 的修改属于运行时生效，光猫重启后会自动还原为默认状态：

| 重启对象 | 丢失项 | 恢复方式 |
|---|---|---|
| 光猫 | `telnetd` 关闭 | 再次运行 `ont_root.py` 时会自动通过 `/entelnet.cgi` 重新开启 |
| 光猫 | 运行时添加的 `ip6tables` 放行规则 | 重新执行 `python3 ont_root.py --open-ipv6-port <PORT>`（幂等，可重复执行） |
| 局域网 Linux 主机 | IPv6 地址依赖 RA 广播（光猫 `radvd` 间隔通常 200–600s） | 等待数分钟，或向光猫 `radvd` 发送 HUP 立即触发广播：`python3 ont_root.py 'kill -HUP $(pidof radvd)'` |

手动放行 IPv6 入站端口对应的原始 `ip6tables` 命令如下（以端口 `51413` 为例）：

```bash
ip6tables -C forward_firewall -p tcp --dport 51413 -j ACCEPT 2>/dev/null || \
  ip6tables -I forward_firewall 1 -p tcp --dport 51413 -j ACCEPT

ip6tables -C forward_firewall -p udp --dport 51413 -j ACCEPT 2>/dev/null || \
  ip6tables -I forward_firewall 1 -p udp --dport 51413 -j ACCEPT
```

> 若局域网内的 Linux 主机需要稳定通过 SLAAC / RA 获取全局 IPv6 地址，请确保系统内核未禁用 IPv6（如在 `/etc/sysctl.d/99-ipv6-ra.conf` 中保持 `net.ipv6.conf.all.disable_ipv6 = 0` 与 `accept_ra = 1`）。

---

## 安全边界与免责声明

- **局域网暴露风险**：`/entelnet.cgi` 接口在局域网内无需认证即可读取 `BaseMac` 并开启 Telnet，且 SU 密码由公开的 MAC 确定性推导，**不属于强密码**。请勿将不可信设备接入同一信任 LAN。
- **最小暴露原则**：完成配置或排障后，建议立即执行 `python3 ont_root.py --disable-telnet` 关闭 `telnetd`。
- **免责声明**：本工具仅供用户对**本人合法拥有或经明确授权的家庭网关设备**进行学习、排障与本地网络管理使用。修改光猫底层配置或防火墙规则存在导致断网、配置丢失甚至设备异常的风险，请谨慎操作并自行承担相关责任。

---

## 致谢与参考

本项目的接口调用方式与 5 组 SU 字符表基于以下社区开源项目整理并在 `TY-FB02G` 上实测验证，谨致谢意：

- [mqx2333/tewa-ont-manager](https://github.com/mqx2333/tewa-ont-manager) — 天邑光猫管理工具（SU 字符表、Telnet 开关、IPv6 防火墙放行参考）
- [1138523867/china-telecom-ont-super-admin-password](https://github.com/1138523867/china-telecom-ont-super-admin-password) — 天邑 TEWA 系列 Telnet 与 SU 提权研究
- [scpao5/telecom-su](https://github.com/scpao5/telecom-su) — `/entelnet.cgi` 与 BaseMac 推导 SU 实现参考
- [invinciberry/tewa-modem-extractor](https://github.com/invinciberry/tewa-modem-extractor) — 通用 TEWA 系列 5 组 SU 字符表参考

---

## License

[MIT](LICENSE)
