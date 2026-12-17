package org.e2eretest.app;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.*;

public class Engine {
    public interface Listener {
        void onStatus(String s);
        void onResults(List<Row> rows);
        void onDone(String s);
    }
    public static class Row {
        public String name, label, server, colo = "", status = "";
        public int port, delayOk, probeTotal, lossPct;
        public double delayMs = -1, dlMbps = 0, dlMb = 0;
        public boolean baseline;
        public String display() {
            return String.format(Locale.US, "%s:%d  丢包%d%%  下载%.2f MB/s  延迟%s ms  %s%s",
                server, port, lossPct, dlMbps,
                delayMs < 0 ? "-" : String.valueOf(Math.round(delayMs)),
                colo, baseline ? "  [基准本体]" : "");
        }
    }
    static class Entry {
        String name, label, server; int port; boolean baseline;
        Entry(String n, String l, String s, int p, boolean b) {
            name=n; label=l; server=s; port=p; baseline=b;
        }
    }
    static class Node {
        String block, server; int port;
    }

    private final Context ctx;
    private final Listener listener;
    private volatile boolean stopped = false;
    private Process core;
    private int MIXED = 17890, CTRL = 19090;

    public Engine(Context c, Listener l) { ctx = c; listener = l; }
    public void stop() {
        stopped = true;
        if (core != null) core.destroy();
    }
    private void status(String s) { listener.onStatus(s); }

    public void run(String nodeLink, String candidatesText, int probeConcurrency) {
        try {
            Node node = parseNodeLink(nodeLink.trim());
            List<Entry> entries = new ArrayList<>();
            int i = 1;
            for (String[] c : parseCandidates(candidatesText)) {
                entries.add(new Entry(String.format("cand-%03d", i++), c[0] + ":" + c[1],
                    c[0], Integer.parseInt(c[1]), false));
            }
            if (entries.isEmpty()) throw new Exception("没有候选");
            status("候选 " + entries.size() + " 个（基准本体只做闸门，不参与测速）");
            File dir = new File(ctx.getFilesDir(), "e2e");
            dir.mkdirs();
            File cfg = new File(dir, "config.yaml");
            MIXED = freePort();
            CTRL = freePort();
            List<Entry> configEntries = new ArrayList<>();
            configEntries.add(new Entry("cand-000-base", "基准本体", node.server, node.port, true));
            configEntries.addAll(entries);
            writeFile(cfg, buildConfig(node, configEntries));
            startCore(dir, cfg);
            waitCore(dir);
            // 闸门1 DIRECT 应为中国接入网，证明本 App 已被 FlClash 排除直出
            select("DIRECT");
            Map<String,String> gate = trace("speed.cloudflare.com", 443);
            status("闸门 DIRECT: loc=" + gate.get("loc") + " colo=" + gate.get("colo"));
            if (!"CN".equals(gate.get("loc")))
                throw new Exception("闸门不过：DIRECT 出口不是中国接入网。请把本 App 加入 FlClash 访问控制黑名单排除，并重启一次 FlClash。");
            select("cand-000-base");
            Map<String,String> gate2 = trace("speed.cloudflare.com", 443);
            status("闸门 基准节点: loc=" + gate2.get("loc") + " colo=" + gate2.get("colo"));
            if (gate2.get("loc") == null || "CN".equals(gate2.get("loc")))
                throw new Exception("闸门不过：经基准节点出口异常，检查节点链接。");

            Map<String, List<Integer>> probes = new HashMap<>();
            Map<String, Integer> totals = new HashMap<>();
            // 粗筛：单探针 10 并发（不加串行兜底）
            Map<String,Integer> first = new ConcurrentHashMap<>();
            AtomicInteger screenDone = new AtomicInteger();
            ExecutorService pool = Executors.newFixedThreadPool(10);
            List<Future<?>> futures = new ArrayList<>();
            for (Entry e : entries) {
                futures.add(pool.submit(() -> {
                    if (stopped) return;
                    Integer d = delay(e.name, 3000);
                    first.put(e.name, d == null ? 99999 : d);
                    int done = screenDone.incrementAndGet();
                    status("粗筛 " + done + "/" + entries.size() + "  " + e.server + ":" + e.port +
                        "  " + (d == null ? "超时" : d + "ms"));
                }));
            }
            pool.shutdown();
            for (Future<?> f : futures) f.get();
            if (stopped) throw new Exception("已停止");
            List<Entry> rankedFirst = new ArrayList<>(entries);
            rankedFirst.sort(Comparator.comparingInt(e -> first.get(e.name)));
            Set<String> keep = new HashSet<>();
            for (Entry e : rankedFirst) {
                if (keep.size() >= 40) break;
                if (first.get(e.name) < 99999) keep.add(e.name);
            }
            for (Entry e : entries) {
                if (!keep.contains(e.name)) {
                    List<Integer> l = new ArrayList<>();
                    if (first.get(e.name) < 99999) l.add(first.get(e.name));
                    probes.put(e.name, l); totals.put(e.name, 1);
                }
            }
            // 完整探针 3 次（并发可调，默认 1 单行保精度）
            Map<String,List<Integer>> probeMap = new ConcurrentHashMap<>();
            AtomicInteger probeDone = new AtomicInteger();
            ExecutorService probePool = Executors.newFixedThreadPool(Math.max(1, probeConcurrency));
            List<Future<?>> probeFutures = new ArrayList<>();
            for (Entry e : entries) {
                if (!keep.contains(e.name)) continue;
                probeFutures.add(probePool.submit(() -> {
                    if (stopped) return;
                    List<Integer> ds = new ArrayList<>();
                    for (int k = 0; k < 3; k++) {
                        Integer d = delay(e.name, 3000);
                        if (d != null) ds.add(d);
                    }
                    probeMap.put(e.name, ds);
                    int done = probeDone.incrementAndGet();
                    status("探针 " + done + "/" + keep.size() + "  " + e.server + ":" + e.port +
                        "  成功" + ds.size() + "/3");
                }));
            }
            probePool.shutdown();
            for (Future<?> f : probeFutures) f.get();
            if (stopped) throw new Exception("已停止");
            for (Entry e : entries) if (keep.contains(e.name)) {
                probes.put(e.name, probeMap.getOrDefault(e.name, new ArrayList<>()));
                totals.put(e.name, 3);
            }
            List<Entry> ranked = new ArrayList<>(entries);
            ranked.sort((a, b) -> {
                double ra = (double) probes.get(a.name).size() / totals.get(a.name);
                double rb = (double) probes.get(b.name).size() / totals.get(b.name);
                if (ra != rb) return Double.compare(rb, ra);
                return Double.compare(median(probes.get(a.name)), median(probes.get(b.name)));
            });
            Set<String> download = new HashSet<>();
            for (Entry e : ranked) {
                if (download.size() >= 8) break;
                if (!probes.get(e.name).isEmpty()) download.add(e.name);
            }
            status("下载入围 " + download.size() + " 个（探针前8）");
            Map<String,String> colo = new HashMap<>();
            select("DIRECT");
            for (Entry e : entries) if (download.contains(e.name)) {
                try { colo.put(e.name, trace(e.server, 443).getOrDefault("colo", "?")); }
                catch (Exception ex) { colo.put(e.name, "ERR"); }
            }
            List<Row> rows = new ArrayList<>();
            double spent = 0;
            for (Entry e : entries) {
                if (stopped) throw new Exception("已停止");
                Row r = new Row();
                r.name = e.name; r.label = e.label; r.server = e.server; r.port = e.port;
                r.baseline = e.baseline; r.colo = colo.getOrDefault(e.name, "");
                List<Integer> ds = probes.get(e.name);
                r.delayOk = ds.size(); r.probeTotal = totals.get(e.name);
                r.lossPct = (int) Math.round((r.probeTotal - r.delayOk) * 100.0 / r.probeTotal);
                r.delayMs = ds.isEmpty() ? -1 : median(ds);
                if (download.contains(e.name) && spent < 300) {
                    status("下载测速 " + e.server + ":" + e.port + " …");
                    select(e.name);
                    Thread.sleep(300);
                    try {
                        double[] dl = downloadFast(8, 30);
                        r.dlMbps = dl[0]; r.dlMb = dl[1]; spent += dl[1];
                        r.status = dl[0] > 0 ? "200" : "";
                    } catch (Exception ex) { r.status = "dl-fail"; }
                } else r.status = "screened-out";
                rows.add(r);
                listener.onResults(sorted(rows));
            }
            listener.onResults(sorted(rows));
            listener.onDone("完成。总下载约 " + Math.round(spent) + " MB。点「复制前10」拿优选名单。");
        } catch (Exception e) {
            listener.onDone("失败：" + e.getMessage() + coreLogReason());
        } finally {
            if (core != null) core.destroy();
        }
    }

    String coreLogReason() {
        try {
            File log = new File(new File(ctx.getFilesDir(), "e2e"), "core.log");
            String text = new String(java.nio.file.Files.readAllBytes(log.toPath()), "UTF-8");
            if (text.contains("dns resolve failed"))
                return "（节点域名解析失败：链接可能已过期，请更新节点链接）";
            if (text.contains("connect error"))
                return "（节点连接失败，检查节点链接与网络）";
        } catch (Exception ignored) {}
        return "";
    }

    static List<Row> sorted(List<Row> rows) {
        List<Row> out = new ArrayList<>(rows);
        out.sort((a, b) -> {
            if (a.lossPct != b.lossPct) return Integer.compare(a.lossPct, b.lossPct);
            if (a.dlMbps != b.dlMbps) return Double.compare(b.dlMbps, a.dlMbps);
            double da = a.delayMs < 0 ? 99999 : a.delayMs;
            double db = b.delayMs < 0 ? 99999 : b.delayMs;
            return Double.compare(da, db);
        });
        return out;
    }
    static double median(List<Integer> v) {
        if (v.isEmpty()) return 99999;
        List<Integer> s = new ArrayList<>(v); Collections.sort(s);
        int n = s.size();
        return n % 2 == 1 ? s.get(n / 2) : (s.get(n / 2 - 1) + s.get(n / 2)) / 2.0;
    }

    String buildConfig(Node node, List<Entry> entries) {
        StringBuilder sb = new StringBuilder();
        sb.append("mixed-port: ").append(MIXED).append("\n");
        sb.append("external-controller: 127.0.0.1:").append(CTRL).append("\n");
        sb.append("mode: rule\nlog-level: info\nipv6: true\ntcp-concurrent: true\nunified-delay: true\n");
        sb.append("dns:\n  enable: true\n  ipv6: true\n  ipv6-timeout: 100\n");
        sb.append("  enhanced-mode: redir-host\n");
        sb.append("  nameserver: ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query']\n");
        sb.append("  default-nameserver: [223.5.5.5, 119.29.29.29]\n");
        sb.append("proxies:\n");
        for (Entry e : entries) sb.append(cloneBlock(node.block, e)).append("\n");
        sb.append("proxy-groups:\n  - name: TEST\n    type: select\n    proxies: [DIRECT");
        for (Entry e : entries) sb.append(", ").append(e.name);
        sb.append("]\nrules:\n  - MATCH,TEST\n");
        return sb.toString();
    }
    static String cloneBlock(String block, Entry e) {
        StringBuilder sb = new StringBuilder();
        for (String ln : block.split("\n")) {
            String t = ln.trim();
            if (t.startsWith("- name:")) ln = "  - name: '" + e.name + "'";
            else if (t.startsWith("server:"))
                ln = "    server: " + (e.server.contains(":") ? "'" + e.server + "'" : e.server);
            else if (t.startsWith("port:")) ln = "    port: " + e.port;
            sb.append(ln).append("\n");
        }
        String out = sb.toString();
        while (out.endsWith("\n")) out = out.substring(0, out.length() - 1);
        return out;
    }

    static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return s.getLocalPort();
        }
    }
    void startCore(File dir, File cfg) throws Exception {
        File coreFile = new File(ctx.getApplicationInfo().nativeLibraryDir, "libmihomo.so");
        status("启动内核 mixed=" + MIXED + " ctrl=" + CTRL +
            " exists=" + coreFile.exists() + " exec=" + coreFile.canExecute() +
            " size=" + coreFile.length());
        if (!coreFile.exists()) throw new Exception("内核文件不存在：" + coreFile.getAbsolutePath());
        ProcessBuilder pb = new ProcessBuilder(coreFile.getAbsolutePath(),
            "-f", cfg.getAbsolutePath(), "-d", dir.getAbsolutePath());
        pb.environment().put("HOME", dir.getAbsolutePath());
        pb.environment().put("TMPDIR", dir.getAbsolutePath());
        pb.redirectErrorStream(true);
        pb.redirectOutput(new File(dir, "core.log"));
        core = pb.start();
    }
    void waitCore(File dir) throws Exception {
        Exception last = null;
        for (int i = 0; i < 100; i++) {
            if (!core.isAlive()) {
                throw new Exception("内核已退出 exit=" + core.exitValue() +
                    "\n" + tailLog(new File(dir, "core.log")));
            }
            try { api("GET", "/version", null, 2000); return; }
            catch (Exception e) { last = e; Thread.sleep(300); }
        }
        throw new Exception("内核控制器无响应 ctrl=" + CTRL +
            (last == null ? "" : " last=" + last.getMessage()) +
            "\n" + tailLog(new File(dir, "core.log")));
    }
    static String tailLog(File f) {
        try {
            if (!f.exists()) return "core.log 不存在";
            String text = new String(readAllBytes(new FileInputStream(f)), StandardCharsets.UTF_8);
            text = text.replaceAll("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<uuid>");
            if (text.length() > 2400) text = text.substring(text.length() - 2400);
            return "core.log 尾部：\n" + text;
        } catch (Exception e) {
            return "core.log 读取失败：" + e.getMessage();
        }
    }
    String api(String method, String path, String body, int timeout) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:" + CTRL + path).openConnection();
        c.setRequestMethod(method); c.setConnectTimeout(timeout); c.setReadTimeout(timeout);
        if (body != null) {
            c.setDoOutput(true); c.setRequestProperty("Content-Type", "application/json");
            try (OutputStream os = c.getOutputStream()) { os.write(body.getBytes(StandardCharsets.UTF_8)); }
        }
        int code = c.getResponseCode();
        InputStream is = code >= 400 ? c.getErrorStream() : c.getInputStream();
        String text = is == null ? "" : readAll(is);
        if (code >= 400) throw new Exception("api " + code + " " + text);
        return text;
    }
    void select(String name) throws Exception {
        api("PUT", "/proxies/TEST", "{\"name\":\"" + name + "\"}", 10000);
    }
    Integer delay(String name, int timeoutMs) {
        try {
            String q = URLEncoder.encode("https://www.gstatic.com/generate_204", "UTF-8");
            String text = api("GET", "/proxies/" + URLEncoder.encode(name, "UTF-8") +
                "/delay?url=" + q + "&timeout=" + timeoutMs, null, timeoutMs + 5000);
            JSONObject o = new JSONObject(text);
            return o.has("delay") ? o.getInt("delay") : null;
        } catch (Exception e) { return null; }
    }

    Socket socksConnect(String host, int port, int timeout) throws Exception {
        Socket s = new Socket();
        s.connect(new InetSocketAddress("127.0.0.1", MIXED), timeout);
        s.setSoTimeout(timeout);
        OutputStream os = s.getOutputStream(); InputStream is = s.getInputStream();
        os.write(new byte[]{5, 1, 0}); os.flush();
        byte[] h = readN(is, 2);
        if (h[0] != 5 || h[1] != 0) throw new IOException("socks handshake");
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(new byte[]{5, 1, 0});
        try {
            InetAddress ip = InetAddress.getByName(host);
            byte[] a = ip.getAddress();
            if (a.length == 4 && host.matches("[0-9.]+")) { req.write(1); req.write(a); }
            else throw new UnknownHostException();
        } catch (Exception e) {
            byte[] hb = host.getBytes(StandardCharsets.UTF_8);
            req.write(3); req.write(hb.length); req.write(hb);
        }
        req.write((port >> 8) & 255); req.write(port & 255);
        os.write(req.toByteArray()); os.flush();
        byte[] head = readN(is, 4);
        if (head[1] != 0) throw new IOException("socks rejected " + head[1]);
        int atyp = head[3];
        if (atyp == 1) readN(is, 6);
        else if (atyp == 3) { int ln = is.read(); readN(is, ln + 2); }
        else if (atyp == 4) readN(is, 18);
        return s;
    }
    SSLSocket tls(Socket raw, String sni) throws Exception {
        SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket s = (SSLSocket) f.createSocket(raw, sni, 443, true);
        SSLParameters p = s.getSSLParameters();
        p.setServerNames(Collections.singletonList(new SNIHostName(sni)));
        s.setSSLParameters(p);
        s.startHandshake();
        return s;
    }
    Map<String,String> trace(String dstHost, int dstPort) throws Exception {
        String sni = "speed.cloudflare.com";
        Socket raw = socksConnect(dstHost, dstPort, 10000);
        SSLSocket c = tls(raw, sni);
        c.getOutputStream().write(("GET /cdn-cgi/trace HTTP/1.1\r\nHost: " + sni +
            "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        String data = readAll(c.getInputStream(), 8192);
        c.close();
        Map<String,String> out = new HashMap<>();
        Matcher m = Pattern.compile("(?m)^(\\w+)=(.+)$").matcher(data);
        while (m.find()) out.put(m.group(1), m.group(2).trim());
        return out;
    }
    String getJsonViaSocks(String host, String path) throws Exception {
        Socket raw = socksConnect(host, 443, 15000);
        SSLSocket c = tls(raw, host);
        c.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host +
            "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        byte[] data = readAllBytes(c.getInputStream());
        c.close();
        String text = new String(data, StandardCharsets.UTF_8);
        int idx = text.indexOf("\r\n\r\n");
        String body = idx >= 0 ? text.substring(idx + 4) : text;
        if (text.toLowerCase().contains("transfer-encoding: chunked")) body = dechunk(body);
        return body;
    }
    static String dechunk(String body) {
        StringBuilder out = new StringBuilder(); String rest = body;
        while (!rest.isEmpty()) {
            int idx = rest.indexOf("\r\n"); if (idx < 0) break;
            int n;
            try { n = Integer.parseInt(rest.substring(0, idx).trim(), 16); }
            catch (Exception e) { break; }
            if (n == 0) break;
            out.append(rest, idx + 2, Math.min(rest.length(), idx + 2 + n));
            rest = rest.substring(Math.min(rest.length(), idx + 2 + n + 2));
        }
        return out.toString();
    }
    double[] downloadFast(double maxSeconds, double maxMb) throws Exception {
        String info = getJsonViaSocks("api.fast.com",
            "/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5");
        JSONArray targets = new JSONObject(info).getJSONArray("targets");
        String url = targets.getJSONObject(0).getString("url");
        URI u = new URI(url);
        String path = u.getRawPath() + (u.getRawQuery() != null ? "?" + u.getRawQuery() : "");
        long t0 = System.currentTimeMillis();
        Socket raw = socksConnect(u.getHost(), 443, 15000);
        SSLSocket c = tls(raw, u.getHost());
        c.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + u.getHost() +
            "\r\nUser-Agent: e2e-retest\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
            .getBytes(StandardCharsets.UTF_8));
        InputStream is = c.getInputStream();
        byte[] buf = new byte[65536];
        long total = 0, counted = 0, countStart = 0;
        boolean headerDone = false;
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        while (true) {
            int n;
            try { n = is.read(buf); } catch (Exception e) { break; }
            if (n < 0) break;
            long now = System.currentTimeMillis();
            int off = 0;
            if (!headerDone) {
                head.write(buf, 0, n);
                String hs = head.toString("UTF-8");
                int idx = hs.indexOf("\r\n\r\n");
                if (idx < 0) continue;
                headerDone = true;
                int bodyStart = idx + 4;
                int already = head.size() - bodyStart;
                if (already > 0) { total += already; }
                continue;
            }
            total += n;
            if (countStart == 0 && now - t0 >= 2000) countStart = now;
            if (countStart != 0) counted += n;
            if (total >= maxMb * 1e6 || now - t0 >= maxSeconds * 1000) break;
            if (stopped) break;
        }
        c.close();
        double speed;
        if (countStart != 0 && counted > 0)
            speed = counted / Math.max((System.currentTimeMillis() - countStart) / 1000.0, 0.001) / 1e6;
        else speed = total / Math.max((System.currentTimeMillis() - t0) / 1000.0, 0.001) / 1e6;
        return new double[]{speed, total / 1e6};
    }

    static List<String[]> parseCandidates(String text) {
        List<String[]> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String line : text.split("\n")) {
            String item = line.split("#")[0].split(",")[0].trim();
            if (item.isEmpty()) continue;
            String server; String port = "443";
            if (item.startsWith("[")) {
                int end = item.indexOf(']');
                server = item.substring(1, end);
                if (item.length() > end + 2) port = item.substring(end + 2);
            } else if (item.contains(":")) {
                int idx = item.lastIndexOf(':');
                String tail = item.substring(idx + 1);
                if (tail.matches("\\d+")) { server = item.substring(0, idx); port = tail; }
                else server = item;
            } else server = item;
            String key = server + ":" + port;
            if (seen.add(key)) out.add(new String[]{server, port});
        }
        return out;
    }

    static Node parseNodeLink(String link) throws Exception {
        URI u = new URI(link);
        Map<String,String> q = new HashMap<>();
        if (u.getRawQuery() != null) {
            for (String pair : u.getRawQuery().split("&")) {
                String[] kv = pair.split("=", 2);
                q.put(URLDecoder.decode(kv[0], "UTF-8"),
                    kv.length > 1 ? URLDecoder.decode(kv[1], "UTF-8") : "");
            }
        }
        String scheme = u.getScheme();
        String server = u.getHost();
        int port = u.getPort() > 0 ? u.getPort() : 443;
        String user = u.getRawUserInfo() == null ? "" : URLDecoder.decode(u.getRawUserInfo(), "UTF-8");
        StringBuilder sb = new StringBuilder();
        sb.append("  - name: 'node'\n");
        if ("vless".equals(scheme)) {
            sb.append("    type: vless\n    server: ").append(server).append("\n    port: ").append(port)
              .append("\n    udp: true\n    uuid: ").append(user)
              .append("\n    packet-encoding: xudp\n");
            if (q.containsKey("flow")) sb.append("    flow: ").append(q.get("flow")).append("\n");
        } else if ("trojan".equals(scheme)) {
            sb.append("    type: trojan\n    server: ").append(server).append("\n    port: ").append(port)
              .append("\n    udp: true\n    password: ").append(user).append("\n");
        } else throw new Exception("只支持 vless:// 或 trojan:// 节点链接");
        String sec = q.getOrDefault("security", "trojan".equals(scheme) ? "tls" : "none");
        if (sec.equals("tls") || sec.equals("reality")) {
            String sni = q.getOrDefault("sni", q.getOrDefault("peer", server));
            sb.append("    tls: true\n    servername: ").append(sni).append("\n");
            if (q.containsKey("alpn")) {
                sb.append("    alpn: [");
                String[] alpns = q.get("alpn").split(",");
                for (int i = 0; i < alpns.length; i++) {
                    if (i > 0) sb.append(", ");
                    sb.append("'").append(alpns[i].trim()).append("'");
                }
                sb.append("]\n");
            }
            sb.append("    client-fingerprint: ").append(q.getOrDefault("fp", "chrome")).append("\n");
            if (sec.equals("reality")) {
                sb.append("    reality-opts:\n      public-key: ").append(q.getOrDefault("pbk", ""))
                  .append("\n      short-id: '").append(q.getOrDefault("sid", "")).append("'\n");
            }
        }
        String net = q.getOrDefault("type", "tcp");
        String host = q.get("host");
        if (host == null || host.isEmpty()) host = q.get("sni");
        if (host == null || host.isEmpty()) host = server;
        String path = q.getOrDefault("path", "/");
        String mode = q.get("mode");
        String padding = q.get("x_padding_bytes");
        if (q.containsKey("extra")) {
            try {
                JSONObject extra = new JSONObject(q.get("extra"));
                if ((mode == null || mode.isEmpty()) && extra.has("mode"))
                    mode = extra.optString("mode", "");
                if ((padding == null || padding.isEmpty()) && extra.has("xPaddingBytes"))
                    padding = extra.optString("xPaddingBytes", "");
            } catch (Exception ignored) { }
        }
        if (mode == null || mode.isEmpty()) mode = "auto";
        if (net.equals("ws") || net.equals("xhttp") || net.equals("grpc"))
            sb.append("    network: ").append(net).append("\n");
        if (net.equals("ws")) {
            sb.append("    ws-opts:\n      path: ").append(path)
              .append("\n      headers:\n        Host: ").append(host).append("\n");
        } else if (net.equals("xhttp")) {
            sb.append("    xhttp-opts:\n      path: ").append(path)
              .append("\n      host: ").append(host)
              .append("\n      mode: ").append(mode);
            if (padding != null && !padding.isEmpty())
                sb.append("\n      x-padding-bytes: '").append(padding).append("'");
            sb.append("\n      sc-min-posts-interval-ms: 5-10\n      reuse-settings:\n")
              .append("        max-concurrency: 4-8\n        max-connections: '0'\n")
              .append("        c-max-reuse-times: '0'\n        h-max-request-times: '0'\n")
              .append("        h-max-reusable-secs: 1800-3000\n        h-keep-alive-period: 0\n");
        } else if (net.equals("grpc")) {
            sb.append("    grpc-opts:\n      grpc-service-name: ")
              .append(q.getOrDefault("serviceName", "")).append("\n");
        }
        Node n = new Node(); n.block = sb.toString().trim(); n.server = server; n.port = port;
        return n;
    }

    static void writeFile(File f, String text) throws Exception {
        try (FileOutputStream os = new FileOutputStream(f)) {
            os.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }
    static String readAll(InputStream is) throws Exception {
        return new String(readAllBytes(is), StandardCharsets.UTF_8);
    }
    static String readAll(InputStream is, int max) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (out.size() < max) {
            int n = is.read(buf); if (n < 0) break; out.write(buf, 0, n);
        }
        return out.toString("UTF-8");
    }
    static byte[] readAllBytes(InputStream is) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536]; int n;
        while ((n = is.read(buf)) >= 0) out.write(buf, 0, n);
        return out.toByteArray();
    }
    static byte[] readN(InputStream is, int n) throws Exception {
        byte[] buf = new byte[n]; int off = 0;
        while (off < n) {
            int r = is.read(buf, off, n - off);
            if (r < 0) throw new EOFException();
            off += r;
        }
        return buf;
    }
}
