#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""优选端到端复测本地 Web 版：启动后浏览器打开 http://127.0.0.1:18765"""
import base64, json, os, re, subprocess, sys, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 18765
ANDROID = ("TERMUX_VERSION" in os.environ
           or os.path.isdir("/data/data/com.termux"))
ROW_RE = re.compile(r"^r\d+ \S+ (\S+) colo=(\S+) delay=([\d.]+|) "
                    r"loss=(\d+)% dl=([\d.]+)MB/s")
state = {"rows": [], "status": "就绪", "total": 0, "running": False}
proc = None
NODES_FILE = os.path.join(HERE, "nodes.local.json")

def _dpapi(data, protect=True):
    if os.name != "nt":
        return data
    import ctypes
    from ctypes import wintypes
    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    src = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    dst = Blob()
    fn = (ctypes.windll.crypt32.CryptProtectData if protect
          else ctypes.windll.crypt32.CryptUnprotectData)
    if not fn(ctypes.byref(src), None, None, None, None, 0, ctypes.byref(dst)):
        raise OSError("DPAPI failed")
    try:
        return ctypes.string_at(dst.pbData, dst.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(dst.pbData)

def load_nodes():
    try:
        raw = json.load(open(NODES_FILE, encoding="utf-8"))
        plain = _dpapi(base64.b64decode(raw["vault"]), protect=False)
        return json.loads(plain.decode())
    except Exception:
        return []

def save_nodes(items):
    blob = _dpapi(json.dumps(items, ensure_ascii=False).encode(), protect=True)
    with open(NODES_FILE, "w", encoding="utf-8") as f:
        json.dump({"vault": base64.b64encode(blob).decode()}, f)
    try:
        os.chmod(NODES_FILE, 0o600)
    except Exception:
        pass

def node_summary(item):
    link = item["link"]
    scheme = link.split("://", 1)[0]
    net = "xhttp" if "type=xhttp" in link else "ws" if "type=ws" in link else "grpc" if "type=grpc" in link else "tcp"
    m = re.search(r"@[^/:]+:(\d+)", link)
    return {"id": item["id"], "remark": item["remark"],
            "summary": "%s · %s · %s · %s" % (
                item["remark"], scheme, net, m.group(1) if m else "443")}

PAGE = r"""<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<title>优选端到端复测</title><style>
body{font-family:system-ui,sans-serif;max-width:820px;margin:24px auto;padding:0 16px;color:#1a1a1a}
label{font-size:13px;font-weight:600}textarea,input{width:100%;box-sizing:border-box;margin:6px 0 12px;padding:10px;border:1px solid #ccc;border-radius:8px;font-size:13px}
button{padding:10px 18px;border:1px solid #ccc;border-radius:8px;background:#f5f5f5;cursor:pointer;font-size:14px}
.primary{background:#2563eb;color:#fff;border:none;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:14px;margin-top:12px}
th,td{padding:7px 6px;text-align:left;border-bottom:1px solid #eee}th{color:#666;font-size:13px}
.cond{display:flex;gap:10px;align-items:center;padding:8px 12px;margin-bottom:6px;border:1px solid #e5e5e5;border-radius:8px}
#bar{height:10px;background:#eee;border-radius:3px;overflow:hidden;margin:8px 0}
#fill{height:100%;width:0;background:#2563eb;transition:width .3s}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.4);display:none;align-items:center;justify-content:center}
.modal .box{background:#fff;border-radius:12px;padding:20px;width:440px;max-height:90vh;overflow:auto}
pre{background:#f5f5f5;padding:10px;border-radius:8px;font-size:13px;white-space:pre-wrap;word-break:break-all}
.row{display:flex;gap:10px}.row>div{flex:1}
</style></head><body>
<h2>优选端到端复测</h2>
<label>节点（本地加密存储）</label>
<div id="nodeSummary" style="color:#555;font-size:13px;margin:6px 0">未选择节点</div>
<input id="remark" placeholder="备注名，如 美国31 xHTTP">
<input id="node" type="password" placeholder="粘贴节点链接 vless:// 或 trojan://" autocomplete="off">
<button id="saveNode">保存节点</button>
<button id="library">节点库</button>
<button id="eye">显示</button>
<select id="nodeList" style="display:none;width:100%;margin:8px 0;padding:10px"></select>
<label>优选名单（链接或 candidates.txt）</label>
<input id="cands" value="__DEFAULT_CANDS__">
<label>探针并发（1=最准，越大越快）</label><select id="probeConc"><option>1</option><option>3</option><option>5</option><option>10</option></select>
<button class="primary" id="start">开始测速</button>
<button id="stop">停止</button>
<button id="copyBtn" style="float:right">一键复制</button>
<div id="status" style="margin-top:12px;color:#555;font-size:13px">就绪</div>
<div id="bar"><div id="fill"></div></div>
<label>排序条件（优先级从上到下）</label>
<div id="conds" style="margin-top:6px"></div>
<table><thead><tr><th>#</th><th>域名</th><th>丢包</th><th>下载 MB/s</th><th>延迟 ms</th><th>colo</th></tr></thead>
<tbody id="rows"></tbody></table>

<div class="modal" id="modal"><div class="box">
<h3 style="margin-top:0">一键复制</h3>
<div class="row"><div><label>开始行</label><input type="number" id="cs" value="1" min="1"></div>
<div><label>结束行</label><input type="number" id="ce" value="8" min="1"></div>
<div style="align-self:flex-end"><button id="call">复制全部</button></div></div>
<label style="font-weight:400"><input type="checkbox" id="cqual" checked style="width:auto"> 仅复制合格</label>
<div class="row" style="margin-top:8px"><div><label>下载 ≥ MB/s</label><input type="number" id="cdl" value="1" step="0.1"></div>
<div><label>延迟 ≤ ms（0=不限）</label><input type="number" id="cdelay" value="0"></div></div>
<label>输出预览</label><pre id="preview"></pre>
<div id="cinfo" style="color:#555;font-size:13px;margin-bottom:10px"></div>
<button class="primary" id="docopy" style="width:100%">复制结果</button>
<button id="cclose" style="width:100%;margin-top:8px">关闭</button>
</div></div>
<script>
let rows=[], selectedNodeId="", conds=[["丢包率","loss",1],["下载速度","dl",-1],["延迟","delay",1]];
const $=id=>document.getElementById(id);
function sorted(){return rows.slice().sort((a,b)=>{for(const[,k,d]of conds){if(a[k]!==b[k])return(a[k]-b[k])*d}return 0})}
function renderConds(){$("conds").innerHTML=conds.map((c,i)=>
 `<div class="cond"><span style="color:#888">第${i+1}条件</span><b style="flex:1">${c[0]}</b>
 <span style="color:#888;font-size:12px">${c[2]>0?"小→大":"大→小"}</span>
 <button onclick="move(${i},-1)">↑</button><button onclick="move(${i},1)">↓</button></div>`).join("")}
function move(i,d){const j=i+d;if(j<0||j>=conds.length)return;[conds[i],conds[j]]=[conds[j],conds[i]];async function loadLibrary(selectId){
 const items=await(await fetch("/api/nodes")).json();
 const sel=$("nodeList");
 sel.innerHTML=items.map(x=>`<option value="${x.id}">${x.summary}</option>`).join("");
 if(selectId)sel.value=selectId;
 if(items.length){selectedNodeId=sel.value;
  $("nodeSummary").textContent="当前："+sel.options[sel.selectedIndex].text;
  $("remark").value=items.find(x=>x.id===selectedNodeId).remark}
}
$("saveNode").onclick=async()=>{
 const r=await(await fetch("/api/nodes/save",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({remark:$("remark").value.trim(),node:$("node").value.trim()})})).json();
 if(r.error)return alert(r.error);
 $("node").value="";await loadLibrary(r.id);alert("已保存到本地节点库")};
$("library").onclick=async()=>{await loadLibrary(selectedNodeId);
 $("nodeList").style.display=$("nodeList").style.display==="none"?"block":"none"};
$("nodeList").onchange=()=>{selectedNodeId=$("nodeList").value;$("node").value="";
 $("nodeSummary").textContent="当前："+$("nodeList").options[$("nodeList").selectedIndex].text};
$("eye").onclick=()=>{const n=$("node");
 n.type=n.type==="password"?"text":"password";
 $("eye").textContent=n.type==="password"?"显示":"隐藏"};
loadLibrary();
renderConds();renderRows()}
function renderRows(){$("rows").innerHTML=sorted().map((r,i)=>
 `<tr><td>${i+1}</td><td>${r.server}</td><td>${r.loss}%</td><td>${r.dl.toFixed(2)}</td>
 <td>${r.delay<99999?Math.round(r.delay):"-"}</td><td>${r.colo}</td></tr>`).join("")}
async function poll(){const s=await(await fetch("/api/status")).json();
 rows=s.rows;$("status").textContent=s.status;renderRows();
 const pct=s.total?Math.min(100,Math.round(rows.length/s.total*100)):0;
 $("fill").style.width=pct+"%";
 if(s.running)$("status").textContent=`测速中 ${rows.length}/${s.total||"?"}（${pct}%）· ${s.status}`;
 if(s.running)setTimeout(poll,1000)}
$("start").onclick=async()=>{rows=[];renderRows();
 await fetch("/api/start",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({node:$("node").value.trim(),node_id:selectedNodeId,cands:$("cands").value.trim(),probe_conc:+$("probeConc").value})});poll()};
$("stop").onclick=()=>fetch("/api/stop",{method:"POST"});
function picked(){let r=sorted();
 if($("cqual").checked)r=r.filter(x=>x.dl>=$("cdl").value&&(+$("cdelay").value===0||x.delay<=$("cdelay").value));
 const s=Math.max(1,+$("cs").value),e=Math.max(s,+$("ce").value);
 return{sel:r.slice(s-1,e),qual:r.length}}
function refresh(){const{sel,qual}=picked();
 $("preview").textContent=sel.map(r=>r.server).join("\n");
 $("cinfo").textContent=`合格 ${qual} 条，复制 ${sel.length} 条`}
$("copyBtn").onclick=()=>{if(!rows.length)return alert("暂无可复制结果");
 $("modal").style.display="flex";refresh()};
$("cclose").onclick=()=>$("modal").style.display="none";
$("call").onclick=()=>{$("cs").value=1;$("ce").value=sorted().length;refresh()};
["cs","ce","cdl","cdelay","cqual"].forEach(id=>$(id).oninput=refresh);
$("docopy").onclick=async()=>{const{sel}=picked();
 await navigator.clipboard.writeText(sel.map(r=>r.server).join("\n"));
 alert("已复制 "+sel.length+" 条")};
async function loadLibrary(selectId){
 const items=await(await fetch("/api/nodes")).json();
 const sel=$("nodeList");
 sel.innerHTML=items.map(x=>`<option value="${x.id}">${x.summary}</option>`).join("");
 if(selectId)sel.value=selectId;
 if(items.length){selectedNodeId=sel.value;
  $("nodeSummary").textContent="当前："+sel.options[sel.selectedIndex].text;
  $("remark").value=items.find(x=>x.id===selectedNodeId).remark}
}
$("saveNode").onclick=async()=>{
 const r=await(await fetch("/api/nodes/save",{method:"POST",headers:{"Content-Type":"application/json"},
 body:JSON.stringify({remark:$("remark").value.trim(),node:$("node").value.trim()})})).json();
 if(r.error)return alert(r.error);
 $("node").value="";await loadLibrary(r.id);alert("已保存到本地节点库")};
$("library").onclick=async()=>{await loadLibrary(selectedNodeId);
 $("nodeList").style.display=$("nodeList").style.display==="none"?"block":"none"};
$("nodeList").onchange=()=>{selectedNodeId=$("nodeList").value;$("node").value="";
 $("nodeSummary").textContent="当前："+$("nodeList").options[$("nodeList").selectedIndex].text};
$("eye").onclick=()=>{const n=$("node");
 n.type=n.type==="password"?"text":"password";
 $("eye").textContent=n.type==="password"?"显示":"隐藏"};
loadLibrary();
renderConds();
</script></body></html>"""

def run_test(node, cands, node_id="", probe_conc=1):
    global proc
    state.update(rows=[], total=0, running=True, status="启动中…")
    if node.startswith(("http://", "https://")):
        cands, node = node, ""
    if not node and node_id:
        for item in load_nodes():
            if item["id"] == node_id:
                node = item["link"]
                break
    cmd = [sys.executable, "-X", "utf8", "-u",
           os.path.join(HERE, "e2e-retest.py"),
           "--candidates", cands or "candidates.txt"]
    if not node:
        state.update(running=False, status="报错：节点链接不能为空，请粘贴 vless:// 或 trojan:// 单节点链接")
        return
    if not node.startswith(("vless://", "trojan://")):
        state.update(running=False, status="报错：节点链接格式不对，只认 vless:// 或 trojan:// 开头")
        return
    cmd += ["--node-link", node]
    if ANDROID:
        # 红米单设备：FlClash 保持开启，Termux 在其访问控制黑名单中排除；
        # 先粗筛大名单，只给前 8 名下载，封顶手机流量消耗。
        cmd += ["--android", "--core", os.path.join(HERE, "mihomo"),
                "--workdir", os.path.join(HERE, "work"),
                "--screen-keep", "40", "--probe-count", "3",
                "--probe-timeout-ms", "3000", "--dl-top", "8",
                "--skip-colo", "--dl-threads", "1", "--dl-seconds", "8",
                "--dl-max-mb", "30", "--budget-mb", "300"]
    else:
        cmd += ["--screen-keep", "40", "--probe-count", "3",
                "--probe-concurrency", str(max(1, int(probe_conc or 1))),
                "--probe-timeout-ms", "3000", "--dl-top", "8"]
    try:
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace", cwd=HERE,
                                env=env)
        for ln in proc.stdout:
            ln = ln.strip()
            m = re.fullmatch(r"__E2E_TOTAL__=(\d+)", ln)
            if m:
                state["total"] = int(m.group(1))
                continue
            m = re.search(r"候选 (\d+) 个", ln)
            if m:
                state["total"] = int(m.group(1)) + 1
            m = ROW_RE.match(ln)
            if m:
                srv, colo, delay, loss, dl = m.groups()
                state["rows"].append({
                    "server": srv, "colo": colo,
                    "delay": float(delay) if delay else 99999,
                    "loss": int(loss), "dl": float(dl)})
            if ln:
                state["status"] = ln
        proc.wait()
        if proc.returncode not in (0, None) and not state["rows"]:
            state["status"] = "测速失败（退出码 %s），看上面最后一行报错" % proc.returncode
        else:
            state["status"] = "完成，共 %d 条，结果 CSV 在本文件夹" % len(state["rows"])
    except Exception as e:
        state["status"] = "出错: %r" % e
    state["running"] = False

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            self.send_json(state)
        elif self.path == "/api/nodes":
            self.send_json([node_summary(x) for x in load_nodes()])
        else:
            default_cands = ("candidates-mobile-pool.txt" if ANDROID
                             else "https://bestcf.pages.dev/domain/all.txt")
            body = PAGE.replace("__DEFAULT_CANDS__", default_cands).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        global proc
        if self.path == "/api/start":
            data = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length", 0))) or b"{}")
            if not state["running"]:
                threading.Thread(target=run_test, args=(
                    data.get("node", ""), data.get("cands", ""),
                    data.get("node_id", ""), data.get("probe_conc", 1)), daemon=True).start()
            self.send_json({"ok": True})
        elif self.path == "/api/nodes/save":
            data = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length", 0))) or b"{}")
            node = data.get("node", "").strip()
            if not node.startswith(("vless://", "trojan://")):
                self.send_json({"error": "节点链接只认 vless:// 或 trojan://"})
                return
            items = load_nodes()
            found = next((x for x in items if x["link"] == node), None)
            if not found:
                found = {"id": str(int(time.time() * 1000)), "link": node}
                items.append(found)
            found["remark"] = data.get("remark") or "未命名节点"
            save_nodes(items)
            self.send_json({"ok": True, "id": found["id"]})
        elif self.path == "/api/stop":
            if proc and proc.poll() is None:
                proc.terminate()
            self.send_json({"ok": True})
        else:
            self.send_json({"ok": False})

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print("优选端到端复测: http://127.0.0.1:%d" % PORT)
    threading.Timer(0.5, webbrowser.open,
                    args=("http://127.0.0.1:%d" % PORT,)).start()
    srv.serve_forever()
