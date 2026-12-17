#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
优选 IP/域名端到端复测（穿过自己的节点测全程）

原理：从 FlClash 生效配置里克隆模板节点（只换 server/port，其余参数原样），
用独立 mihomo 内核逐个候选实测：全程延迟（generate_204）、经节点下载均速、
落点机房（colo）。节点凭据只在本机配置文件内流转，不打印、不外发。

绕 TUN：测试内核进程名须命中 FlClash 的 PROCESS-NAME,...,DIRECT 规则，
否则流量被 TUN 二次代理、数据全假。默认把内核复制为
cfdata-windows-amd64.exe（已有直连规则），开测前用出口 IP 闸门验证。
"""
import argparse, csv, json, os, random, re, shutil, socket, ssl
import statistics, subprocess, sys, time, urllib.parse, urllib.request

# ---------- 配置块解析（文本级克隆，不解析 YAML 语义） ----------

def parse_proxy_blocks(text):
    """返回 [(name, block_text)]，block 为 proxies 列表项的原始文本。"""
    lines = text.splitlines()
    blocks, cur, cur_name = [], None, None
    in_proxies = False
    for ln in lines:
        if re.match(r"^proxies:\s*$", ln):
            in_proxies = True
            continue
        if in_proxies and re.match(r"^[A-Za-z][\w-]*:", ln):
            break
        if not in_proxies:
            continue
        m = re.match(r"^  - name:\s*'?([^'\n]+?)'?\s*$", ln)
        if m:
            if cur is not None:
                blocks.append((cur_name, "\n".join(cur)))
            cur_name, cur = m.group(1).strip().strip('"'), [ln]
        elif cur is not None:
            cur.append(ln)
    if cur is not None:
        blocks.append((cur_name, "\n".join(cur)))
    return blocks

def block_field(block, field):
    m = re.search(r"(?m)^    %s:\s*(\S+)\s*$" % re.escape(field), block)
    return m.group(1).strip("'\"") if m else None

def clone_block(block, new_name, server, port):
    out = []
    for ln in block.splitlines():
        if re.match(r"^  - name:", ln):
            ln = "  - name: '%s'" % new_name
        elif re.match(r"^    server:", ln):
            srv = server.strip("[]")
            ln = "    server: '%s'" % srv if ":" in srv else \
                "    server: %s" % srv
        elif re.match(r"^    port:", ln):
            ln = "    port: %s" % port
        out.append(ln)
    return "\n".join(out)


def parse_node_link(link):
    """单节点链接 -> (name, mihomo proxy block 文本)。支持 vless/trojan。"""
    u = urllib.parse.urlparse(link.strip())
    q = dict(urllib.parse.parse_qsl(u.query))
    name = urllib.parse.unquote(u.fragment) or "node"
    server, port = u.hostname, u.port or 443
    lines = ["  - name: '%s'" % name]
    if u.scheme == "vless":
        lines += ["    type: vless", "    server: %s" % server,
                  "    port: %d" % port, "    udp: true",
                  "    uuid: %s" % urllib.parse.unquote(u.username or ""),
                  "    packet-encoding: xudp"]
        if q.get("flow"):
            lines.append("    flow: %s" % q["flow"])
    elif u.scheme == "trojan":
        lines += ["    type: trojan", "    server: %s" % server,
                  "    port: %d" % port, "    udp: true",
                  "    password: %s" % urllib.parse.unquote(u.username or "")]
    else:
        raise ValueError("暂不支持的链接类型: %s（先支持 vless/trojan）" % u.scheme)
    sec = q.get("security", "tls" if u.scheme == "trojan" else "none")
    if sec in ("tls", "reality"):
        lines.append("    tls: true")
        sni = q.get("sni") or q.get("peer") or server
        lines.append("    servername: %s" % sni)
        if q.get("alpn"):
            lines.append("    alpn: [%s]" % ", ".join(
                urllib.parse.unquote(q["alpn"]).split(",")))
        lines.append("    client-fingerprint: %s" % q.get("fp", "chrome"))
        if sec == "reality":
            lines += ["    reality-opts:",
                      "      public-key: %s" % q.get("pbk", ""),
                      "      short-id: '%s'" % q.get("sid", "")]
    net = q.get("type", "tcp")
    if net in ("ws", "xhttp", "grpc"):
        lines.append("    network: %s" % net)
    host = q.get("host") or q.get("sni") or server
    path = urllib.parse.unquote(q.get("path", "/"))
    if net == "ws":
        lines += ["    ws-opts:", "      path: %s" % path,
                  "      headers:", "        Host: %s" % host]
    elif net == "xhttp":
        lines += ["    xhttp-opts:", "      path: %s" % path,
                  "      host: %s" % host,
                  "      mode: %s" % q.get("mode", "auto"),
                  "      sc-min-posts-interval-ms: 5-10",
                  "      reuse-settings:",
                  "        max-concurrency: 4-8",
                  "        max-connections: '0'",
                  "        c-max-reuse-times: '0'",
                  "        h-max-request-times: '0'",
                  "        h-max-reusable-secs: 1800-3000",
                  "        h-keep-alive-period: 0"]
    elif net == "grpc":
        lines += ["    grpc-opts:",
                  "      grpc-service-name: %s" % q.get("serviceName", "")]
    return name, "\n".join(lines)

# ---------- SOCKS5 + TLS 下载/探针（标准库） ----------

def socks5_connect(proxy_host, proxy_port, dst_host, dst_port, timeout=15):
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise IOError("socks5 handshake failed")
    try:
        ip = socket.inet_aton(dst_host)
        req = b"\x05\x01\x00\x01" + ip
    except OSError:
        h = dst_host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(h)]) + h
    req += dst_port.to_bytes(2, "big")
    s.sendall(req)
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise IOError("socks5 connect rejected: %r" % head)
    atyp = head[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    elif atyp == 4:
        s.recv(16 + 2)
    return s

def tls_wrap(sock, server_hostname):
    ctx = ssl.create_default_context()
    return ctx.wrap_socket(sock, server_hostname=server_hostname)

def http_get_via_socks(mixed_port, dst_host, dst_port, sni, path,
                       max_bytes, max_seconds, skip_head_seconds=0.0):
    """经 SOCKS5 发 HTTPS GET，返回 dict(ttfb, bytes, seconds, speed_mbps, status)。
    speed 只算 skip_head_seconds 之后收到的字节（掐慢启动头）。"""
    t0 = time.time()
    raw = socks5_connect("127.0.0.1", mixed_port, dst_host, dst_port)
    conn = tls_wrap(raw, sni)
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: e2e-retest\r\n"
           "Accept-Encoding: identity\r\nConnection: close\r\n\r\n" % (path, sni))
    conn.sendall(req.encode())
    buf, header_done, status = b"", False, None
    total, counted, ttfb, count_start = 0, 0, None, None
    deadline = t0 + max_seconds + 15
    while time.time() < deadline:
        try:
            chunk = conn.recv(65536)
        except (socket.timeout, ssl.SSLError, ConnectionResetError):
            break
        if not chunk:
            break
        now = time.time()
        if ttfb is None:
            ttfb = now - t0
        if not header_done:
            buf += chunk
            idx = buf.find(b"\r\n\r\n")
            if idx < 0:
                continue
            m = re.search(rb"HTTP/1\.\d (\d+)", buf[:idx])
            status = int(m.group(1)) if m else None
            chunk = buf[idx + 4:]
            header_done = True
            if not chunk:
                continue
        total += len(chunk)
        if count_start is None and now - t0 >= skip_head_seconds:
            count_start = now
        if count_start is not None:
            counted += len(chunk)
        if total >= max_bytes or now - t0 >= max_seconds:
            break
    elapsed = time.time() - t0
    try:
        conn.close()
    except Exception:
        pass
    if count_start is not None and counted > 0:
        speed = counted / max(time.time() - count_start, 0.001) / 1e6
    elif total > 0:
        speed = total / max(elapsed, 0.001) / 1e6
    else:
        speed = 0.0
    return {"ttfb": ttfb, "bytes": total, "seconds": elapsed,
            "speed_mbps": speed, "status": status}

def trace_via_socks(mixed_port, dst_host, dst_port=443, sni="speed.cloudflare.com"):
    """连 dst_host（候选 IP）但 SNI/Host 用 speed.cloudflare.com，读 trace。"""
    raw = socks5_connect("127.0.0.1", mixed_port, dst_host, dst_port, timeout=10)
    conn = tls_wrap(raw, sni)
    conn.sendall(("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\n"
                  "Connection: close\r\n\r\n" % sni).encode())
    data = b""
    conn.settimeout(10)
    try:
        while len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception:
        pass
    conn.close()
    body = data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")
    return dict(re.findall(r"(?m)^(\w+)=(.+)$", body))

def _get_json_via_socks(mixed_port, host, path):
    raw = socks5_connect("127.0.0.1", mixed_port, host, 443)
    conn = tls_wrap(raw, host)
    conn.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                  % (path, host)).encode())
    data = b""
    conn.settimeout(15)
    try:
        while True:
            c = conn.recv(65536)
            if not c:
                break
            data += c
    except Exception:
        pass
    conn.close()
    body = data.split(b"\r\n\r\n", 1)[-1]
    if b"transfer-encoding: chunked" in data.lower():
        out, rest = b"", body
        while rest:
            idx = rest.find(b"\r\n")
            if idx < 0:
                break
            try:
                n = int(rest[:idx].strip(), 16)
            except ValueError:
                break
            if n == 0:
                break
            out += rest[idx + 2:idx + 2 + n]
            rest = rest[idx + 2 + n + 2:]
        body = out
    return json.loads(body.decode())

def download_fast(mixed_port, threads, max_seconds, max_mb):
    """fast.com 同款：经当前节点向 Netflix 要测速服务器，多连接并行下载。
    单连接会被高延迟/丢包压住，不代表真实吞吐（2026-12-13 实证：
    单连接 0.56MB/s 的节点，fast.com 多连接可跑 80Mbps）。"""
    import threading
    info = _get_json_via_socks(
        mixed_port, "api.fast.com",
        "/netflix/speedtest/v2?https=true"
        "&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5")
    targets = [t["url"] for t in info["targets"]]
    results = []
    def work(i):
        u = urllib.parse.urlparse(targets[i % len(targets)])
        path = u.path + ("?" + u.query if u.query else "")
        try:
            results.append(http_get_via_socks(
                mixed_port, u.hostname, 443, u.hostname, path,
                max_bytes=int(max_mb * 1e6 / threads),
                max_seconds=max_seconds, skip_head_seconds=2.0))
        except Exception:
            results.append({"bytes": 0, "speed_mbps": 0.0,
                            "ttfb": None, "status": None})
    t0 = time.time()
    ts = [threading.Thread(target=work, args=(i,)) for i in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    wall = time.time() - t0
    total = sum(r["bytes"] for r in results)
    ok = [r for r in results if r["status"] == 200]
    return {"ttfb": min([r["ttfb"] for r in ok if r["ttfb"]], default=None),
            "bytes": total, "seconds": wall,
            "speed_mbps": total / max(wall, 0.001) / 1e6,
            "status": 200 if ok else None}

# ---------- mihomo controller ----------

def api(ctrl_port, method, path, payload=None, timeout=20):
    url = "http://127.0.0.1:%d%s" % (ctrl_port, path)
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read().decode("utf-8", "replace")
        return json.loads(body) if body.strip() else {}

def select_node(ctrl_port, group, name):
    api(ctrl_port, "PUT", "/proxies/" + urllib.parse.quote(group),
        {"name": name}, timeout=10)

def node_delay(ctrl_port, name, url="https://www.gstatic.com/generate_204",
               timeout_ms=8000):
    q = urllib.parse.urlencode({"url": url, "timeout": timeout_ms})
    try:
        r = api(ctrl_port, "GET",
                "/proxies/%s/delay?%s" % (urllib.parse.quote(name), q),
                timeout=timeout_ms / 1000 + 5)
        return r.get("delay")
    except Exception:
        return None

# ---------- 主流程 ----------

def main():
    ap = argparse.ArgumentParser(description="优选端到端复测")
    ap.add_argument("--config", default=os.path.expandvars(
        r"%APPDATA%\com.follow\clash\config.yaml"),
        help="FlClash 生效 config.yaml（默认自动找）")
    ap.add_argument("--template", default="",
                    help="模板节点名（精确匹配，留空按 --template-server 找）")
    ap.add_argument("--node-link", default="",
                    help="单节点链接 vless:// 或 trojan://，给了就不用 FlClash 配置")
    ap.add_argument("--template-server", default="",
                    help="按 server 找模板节点（显式给了才用 FlClash 配置）")
    ap.add_argument("--variant-prefix", default="",
                    help="从配置里取此前缀的变体 server 作候选，如 '美国31 |'")
    ap.add_argument("--candidates", default="",
                    help="候选文件或链接（http/https），每行 ip[:port] 或域名，"
                         "# 后注释自动忽略")
    ap.add_argument("--core", default=r"D:\warp-test\mihomo-win\mihomo-windows-amd64.exe",
                    help="mihomo 内核 exe 路径（原版）")
    import tempfile
    ap.add_argument("--workdir", default=os.path.join(
        tempfile.gettempdir(), "e2e-retest-work"),
        help="工作目录（内核副本/配置/日志/CSV），默认系统临时文件夹")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--dl-seconds", type=float, default=8)
    ap.add_argument("--dl-max-mb", type=float, default=30)
    ap.add_argument("--dl-threads", type=int, default=1,
                    help="下载连接数，默认 1（一条一条依次测，不抢带宽）")
    ap.add_argument("--budget-mb", type=float, default=3000,
                    help="全程下载总预算 MB，超了停")
    ap.add_argument("--mixed-port", type=int, default=17890)
    ap.add_argument("--ctrl-port", type=int, default=19090)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--base-server", default="",
                    help="基准本体 server[:port]，模板用变体块时必填")
    ap.add_argument("--android", action="store_true",
                    help="安卓/Termux 模式：不绑 WLAN 网卡，内核直接用 --core 路径")
    ap.add_argument("--probe-concurrency", type=int, default=1,
                    help="完整探针并发数，1=单行最准，越大越快")
    ap.add_argument("--probe-count", type=int, default=10,
                    help="每个候选延迟探针次数，默认 10")
    ap.add_argument("--probe-timeout-ms", type=int, default=8000,
                    help="单次延迟探针超时毫秒，默认 8000")
    ap.add_argument("--dl-top", type=int, default=0,
                    help="只给探针排名前 N 个候选做下载测速，0=全部下载")
    ap.add_argument("--skip-colo", action="store_true",
                    help="跳过全量 colo 探针，只给下载入围者测 colo")
    ap.add_argument("--screen-keep", type=int, default=0,
                    help="大名单先单探针粗筛，只保留前 N 个做完整探针，0=不粗筛")
    args = ap.parse_args()

    os.makedirs(args.workdir, exist_ok=True)
    if not args.node_link and not args.template and not args.template_server:
        node_file = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "node.txt")
        if os.path.exists(node_file):
            args.node_link = open(node_file, encoding="utf-8").read().strip()
    if not args.node_link and not args.template and not args.template_server:
        print("报错：没给节点链接。用 --node-link \"vless://...\"，"
              "或把链接存进同目录 node.txt")
        return 2
    if args.node_link:
        nname, nblock = parse_node_link(args.node_link)
        blocks = [(nname, nblock)]
        args.template = nname
        if not args.base_server:
            args.base_server = "%s:%s" % (block_field(nblock, "server"),
                                          block_field(nblock, "port"))
    else:
        text = open(args.config, encoding="utf-8").read()
        blocks = parse_proxy_blocks(text)
    by_name = {n: b for n, b in blocks}
    if args.template not in by_name and args.template_server:
        for n, b in blocks:
            if block_field(b, "server") == args.template_server:
                args.template = n
                break
    if args.template not in by_name:
        # 模板名对不上时，用第一个变体块当模板（参数最全，如 xhttp host）
        fallback = [n for n in by_name
                    if args.variant_prefix and n.startswith(args.variant_prefix)]
        if not fallback:
            print("模板节点不存在: %s（现有含 31 的: %s）" % (
                args.template, [n for n in by_name if "31" in n][:10]))
            return 2
        print("模板 %s 不存在，改用变体块作模板: %s" % (args.template, fallback[0]))
        args.template = fallback[0]
    tpl = by_name[args.template]
    tpl_server, tpl_port = block_field(tpl, "server"), int(block_field(tpl, "port"))
    print("模板: %s server=%s port=%d network=%s" % (
        args.template, tpl_server, tpl_port, block_field(tpl, "network")))

    candidates = []  # (label, server, port)
    if args.candidates:
        if args.candidates.startswith(("http://", "https://")):
            req = urllib.request.Request(
                args.candidates, headers={"User-Agent": "Mozilla/5.0"})
            raw = urllib.request.urlopen(req, timeout=30).read()
            cand_lines = raw.decode("utf-8", "replace").splitlines()
            print("已从链接拉取候选名单: %s" % args.candidates)
        else:
            cand_lines = open(args.candidates, encoding="utf-8")
        queue = list(cand_lines)
        while queue:
            ln = queue.pop(0).strip().lstrip("\ufeff")
            if ln.startswith(("http://", "https://")):
                # 名单里直接写链接也行，拉下来展开
                req = urllib.request.Request(
                    ln, headers={"User-Agent": "Mozilla/5.0"})
                raw = urllib.request.urlopen(req, timeout=30).read()
                queue = raw.decode("utf-8", "replace").splitlines() + queue
                print("已从链接拉取候选名单: %s" % ln)
                continue
            ln = ln.split("#")[0].split(",")[0].strip()
            if not ln:
                continue
            if ":" in ln and not ln.startswith("["):
                host, _, p = ln.rpartition(":")
                if not p.isdigit():
                    print("跳过无法解析的行: %s" % ln)
                    continue
                candidates.append((ln, host, int(p)))
            else:
                candidates.append((ln, ln, tpl_port))
    elif args.variant_prefix:
        seen = set()
        for name, blk in blocks:
            if name.startswith(args.variant_prefix):
                srv, port = block_field(blk, "server"), int(block_field(blk, "port"))
                if (srv, port) not in seen:
                    seen.add((srv, port))
                    candidates.append((name, srv, port))
    if not candidates:
        print("没有候选（检查 --candidates / --variant-prefix）")
        return 2
    print("__E2E_TOTAL__=%d" % len(candidates), flush=True)
    print("候选 %d 个（基准本体只做闸门，不参与测速）" % len(candidates))

    base_server, base_port = tpl_server, tpl_port
    if args.base_server:
        if ":" in args.base_server:
            base_server, _, bp = args.base_server.rpartition(":")
            base_port = int(bp)
        else:
            base_server = args.base_server
    entries = []
    for i, (label, srv, port) in enumerate(candidates, 1):
        entries.append(("cand-%03d" % i, srv, port, label))
    config_entries = [("cand-000-base", base_server, base_port, "基准本体")] + entries

    # 生成测试配置（克隆块文本，只换 name/server/port）
    # 全局参数对齐 FlClash 生效配置（tcp-concurrent + DoH），
    # 否则拨号路径与真实使用不一致，测速失真（2026-12-13 实证）
    cfg = ["mixed-port: %d" % args.mixed_port,
           "external-controller: 127.0.0.1:%d" % args.ctrl_port,
           "mode: rule", "log-level: info", "ipv6: true",
           "tcp-concurrent: true", "unified-delay: true"]
    if not args.android:
        # Windows 笔记本靠网卡绑定走家宽原生 IPv6；安卓靠 FlClash
        # 访问控制排除测试应用，测试流量直出移动网络，不绑网卡名。
        cfg.append("interface-name: WLAN")
    cfg += ["dns:", "  enable: true", "  ipv6: true",
           "  ipv6-timeout: 100",
           "  enhanced-mode: redir-host",
           "  nameserver: ['https://dns.alidns.com/dns-query',"
           " 'https://doh.pub/dns-query']",
           "  default-nameserver: [223.5.5.5, 119.29.29.29]",
           "proxies:"]
    for name, srv, port, _ in config_entries:
        cfg.append(clone_block(tpl, name, srv, port))
    cfg += ["proxy-groups:",
            "  - name: TEST", "    type: select",
            "    proxies: [%s]" % ", ".join(
                ["DIRECT"] + [e[0] for e in config_entries]),
            "rules:", "  - MATCH,TEST", ""]
    cfg_path = os.path.join(args.workdir, "e2e-config.yaml")
    open(cfg_path, "w", encoding="utf-8").write("\n".join(cfg))

    if args.android:
        core_copy = os.path.abspath(args.core)
        try:
            os.chmod(core_copy, 0o755)
        except Exception:
            pass
    else:
        # 内核改名吃进程直连规则
        core_copy = os.path.join(args.workdir, "cfdata-windows-amd64.exe")
        # 强制复制：旧副本可能是别的内核（2026-12-13 实证 FlClashCore 副本
        # 被 mtime 判断留下，单独启动即 panic）
        shutil.copy2(args.core, core_copy)
    core_log = open(os.path.join(args.workdir, "core.log"), "wb")
    proc = subprocess.Popen([core_copy, "-f", cfg_path, "-d", args.workdir],
                            stdout=core_log, stderr=core_log)
    try:
        for _ in range(50):
            try:
                api(args.ctrl_port, "GET", "/version", timeout=2)
                break
            except Exception:
                time.sleep(0.3)
        else:
            print("内核起不来，检查端口占用/配置")
            return 3

        # 闸门1：DIRECT 出口应为中国接入网（loc=CN），否则被 TUN 二次代理
        select_node(args.ctrl_port, "TEST", "DIRECT")
        gate = {}
        for attempt in range(3):
            try:
                gate = trace_via_socks(args.mixed_port, "speed.cloudflare.com")
                break
            except Exception as e:
                print("闸门 DIRECT 探针第%d次失败: %r" % (attempt + 1, e))
                time.sleep(1)
        print("闸门 DIRECT trace: ip=%s loc=%s colo=%s" % (
            gate.get("ip"), gate.get("loc"), gate.get("colo")))
        if gate.get("loc") != "CN":
            print("闸门不过：DIRECT 出口不是中国接入网，测试流量被 TUN 劫持，停测。")
            return 4
        # 闸门2：经基准节点出口应为源站（loc 非 CN）
        select_node(args.ctrl_port, "TEST", "cand-000-base")
        gate2 = {}
        for attempt in range(3):
            try:
                gate2 = trace_via_socks(args.mixed_port, "speed.cloudflare.com")
                break
            except Exception as e:
                print("闸门 基准节点探针第%d次失败: %r" % (attempt + 1, e))
                time.sleep(1)
        print("闸门 基准节点 trace: ip=%s loc=%s colo=%s" % (
            gate2.get("ip"), gate2.get("loc"), gate2.get("colo")))
        if gate2.get("loc") == "CN" or not gate2.get("ip"):
            print("闸门不过：经节点出口异常，停测。")
            return 5

        # 落点机房（DIRECT 连候选 IP，SNI 用测速域名）
        colo = {}

        def probe_colo(name, srv):
            select_node(args.ctrl_port, "TEST", "DIRECT")
            try:
                t = trace_via_socks(args.mixed_port, srv, 443)
                colo[name] = t.get("colo", "?")
            except Exception:
                colo[name] = "ERR"
            print("colo %s %s -> %s" % (name, srv, colo[name]), flush=True)

        if not args.skip_colo:
            for name, srv, port, label in entries:
                probe_colo(name, srv)

        rows, spent_mb = [], 0.0
        rng = random.Random(args.seed)
        probe_count = max(1, args.probe_count)
        for rnd in range(1, args.rounds + 1):
            # 第一阶段：逐个探针筛选。手机流量下先筛掉死候选，
            # 只给入围者做下载，避免每个候选都耗流量。
            probes = {}
            probe_totals = {}
            probe_entries = entries
            if args.screen_keep > 0 and len(entries) > args.screen_keep:
                first = {}
                from concurrent.futures import ThreadPoolExecutor, as_completed
                def screen_one(entry):
                    name, srv, port, label = entry
                    d = node_delay(args.ctrl_port, name,
                                   timeout_ms=args.probe_timeout_ms)
                    return name, label, d
                done = 0
                with ThreadPoolExecutor(max_workers=10) as pool:
                    futures = [pool.submit(screen_one, e) for e in entries]
                    for fut in as_completed(futures):
                        name, label, d = fut.result()
                        first[name] = [d] if d else []
                        done += 1
                        print("粗筛 %d/%d %s delay=%s" % (
                            done, len(entries), label, d if d else "超时"),
                            flush=True)
                ranked_first = sorted(
                    entries,
                    key=lambda e: first[e[0]][0] if first[e[0]] else 99999)
                keep = {
                    e[0] for e in ranked_first[:args.screen_keep]
                    if first[e[0]]}
                probe_entries = [e for e in entries if e[0] in keep]
                for e in entries:
                    if e[0] not in keep:
                        probes[e[0]] = first[e[0]]
                        probe_totals[e[0]] = 1
                print("粗筛保留 %d 个做完整探针" % len(probe_entries),
                      flush=True)
            def probe_one(entry):
                name, srv, port, label = entry
                delays = [node_delay(args.ctrl_port, name,
                                     timeout_ms=args.probe_timeout_ms)
                          for _ in range(probe_count)]
                return entry, [d for d in delays if d]
            from concurrent.futures import ThreadPoolExecutor as _TPE, as_completed as _ac
            with _TPE(max_workers=max(1, args.probe_concurrency)) as _pool:
                for _fut in _ac([_pool.submit(probe_one, e) for e in probe_entries]):
                    (name, srv, port, label), delays = _fut.result()
                    probes[name] = delays
                    probe_totals[name] = probe_count
                    print("probe r%d %s %s delay=%s loss=%s%%" % (
                        rnd, name, label,
                        statistics.median(delays) if delays else "-",
                        round((probe_count - len(delays)) * 100 / probe_count)),
                        flush=True)
            if args.dl_top > 0:
                ranked = sorted(
                    entries,
                    key=lambda e: (
                        -(len(probes[e[0]]) / probe_totals[e[0]]),
                        statistics.median(probes[e[0]])
                        if probes[e[0]] else 99999))
                download_names = {
                    e[0] for e in ranked[:args.dl_top] if probes[e[0]]}
                print("下载入围 %d 个（探针前 %d）" % (
                    len(download_names), args.dl_top), flush=True)
            else:
                download_names = {e[0] for e in entries}
            if args.skip_colo:
                for name, srv, port, label in entries:
                    if name in download_names:
                        probe_colo(name, srv)
            order = entries[:]
            rng.shuffle(order)
            for name, srv, port, label in order:
                delays = probes[name]
                if name in download_names and spent_mb < args.budget_mb:
                    select_node(args.ctrl_port, "TEST", name)
                    time.sleep(0.3)
                    try:
                        dl = download_fast(args.mixed_port, args.dl_threads,
                                           args.dl_seconds, args.dl_max_mb)
                    except Exception:
                        dl = {"ttfb": None, "bytes": 0, "speed_mbps": 0.0,
                              "status": None}
                    spent_mb += dl["bytes"] / 1e6
                    status = dl["status"] or ""
                else:
                    dl = {"ttfb": None, "bytes": 0, "speed_mbps": 0.0,
                          "status": None}
                    status = "screened-out" if name not in download_names \
                        else "budget-stop"
                row = {"round": rnd, "name": name, "label": label,
                       "server": srv, "port": port, "colo": colo.get(name),
                       "delay_ms": statistics.median(delays) if delays else "",
                       "delay_ok": len(delays),
                       "loss_pct": round(
                           (probe_totals[name] - len(delays)) * 100
                           / probe_totals[name]),
                       "ttfb_s": round(dl["ttfb"], 3) if dl["ttfb"] else "",
                       "dl_mbps": round(dl["speed_mbps"], 2),
                       "dl_mb": round(dl["bytes"] / 1e6, 2),
                       "status": status}
                rows.append(row)
                print("r%d %s %s colo=%s delay=%s loss=%s%% dl=%.2fMB/s (%.1fMB) 累计%.0fMB"
                      % (rnd, name, label, row["colo"], row["delay_ms"],
                         row["loss_pct"], row["dl_mbps"], row["dl_mb"],
                         spent_mb), flush=True)

        stamp = time.strftime("%Y%m%d-%H%M%S")
        out_dir = os.path.dirname(os.path.abspath(__file__))
        csv_path = os.path.join(out_dir, "e2e-%s.csv" % stamp)
        with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

        # 汇总排名：成功率优先，其次下载中位、延迟中位
        summary = []
        for name, srv, port, label in entries:
            rs = [r for r in rows if r["name"] == name]
            ok = [r for r in rs if r["dl_mbps"] > 0]
            summary.append({
                "name": name, "label": label, "server": srv, "port": port,
                "colo": colo.get(name), "rounds": len(rs), "ok": len(ok),
                "dl_med": round(statistics.median(
                    [r["dl_mbps"] for r in ok]), 2) if ok else 0,
                "delay_med": statistics.median(
                    [r["delay_ms"] for r in rs if r["delay_ms"] != ""])
                    if any(r["delay_ms"] != "" for r in rs) else None})
        summary.sort(key=lambda s: (-(s["ok"] / max(s["rounds"], 1)),
                                    -s["dl_med"],
                                    s["delay_med"] or 9999))
        print("\n=== 排名（成功率 > 下载中位 > 延迟中位）===")
        for i, s in enumerate(summary, 1):
            print("%2d. %s %s:%d colo=%s 下载中位 %.2f MB/s 延迟中位 %s ms 成功 %d/%d"
                  % (i, s["label"], s["server"], s["port"], s["colo"],
                     s["dl_med"], s["delay_med"], s["ok"], s["rounds"]))
        print("明细 CSV: %s（总下载 %.0f MB）" % (csv_path, spent_mb))
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

if __name__ == "__main__":
    sys.exit(main())
