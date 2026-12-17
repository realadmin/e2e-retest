package org.e2eretest.app;

import android.app.*;
import android.content.*;
import android.os.*;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class MainActivity extends Activity {
    private EditText nodeInput, candInput, remarkInput;
    private android.widget.Spinner probeConcSpinner;
    private TextView nodeSummary;
    private NodeStore nodeStore;
    private List<NodeStore.Item> nodeItems = new ArrayList<>();
    private String selectedNodeId = "";
    private boolean nodeVisible = false;
    private TextView statusView, resultView, elapsedView, logView;
    private ProgressBar progressBar;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private long runStartMs = 0;
    private boolean running = false;
    private String currentStage = "";
    private Button startBtn, stopBtn, copyBtn;
    private Engine engine;
    private List<Engine.Row> lastRows = new ArrayList<>();
    private PowerManager.WakeLock wakeLock;

    private static final int BG = Color.parseColor("#000000");
    private static final int SURFACE = Color.parseColor("#0A0A0A");
    private static final int BORDER = Color.parseColor("#2B2B2B");
    private static final int TEXT = Color.parseColor("#F2F2F2");
    private static final int MUTED = Color.parseColor("#BDBDBD");
    private static final int FAINT = Color.parseColor("#9E9E9E");

    private GradientDrawable box(int fill, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(radiusDp * getResources().getDisplayMetrics().density);
        d.setStroke(Math.max(1, (int) getResources().getDisplayMetrics().density), BORDER);
        return d;
    }
    private void styleInput(EditText e) {
        e.setTextColor(TEXT);
        e.setHintTextColor(Color.parseColor("#777777"));
        e.setBackground(box(SURFACE, 10));
        e.setPadding(28, 24, 28, 24);
    }
    private void styleButton(Button b, boolean primary) {
        b.setTextColor(primary ? Color.BLACK : Color.parseColor("#EEEEEE"));
        b.setBackground(box(primary ? Color.parseColor("#E8E8E8") : Color.parseColor("#1C1C1C"), 999));
        b.setPadding(36, 18, 36, 18);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 24, 20, 24);
        b.setLayoutParams(lp);
    }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        getWindow().setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(BG));
        if (getActionBar() != null) {
            getActionBar().setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(BG));
            getActionBar().setElevation(0);
        }
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(36, 36, 36, 36);
        root.setBackgroundColor(BG);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("优选端到端复测");
        title.setTextSize(24);
        title.setTextColor(TEXT);
        root.addView(title);
        TextView hint = new TextView(this);
        hint.setText("FlClash 保持开启。先把本 App 加入 FlClash「访问控制」黑名单排除，测试流量才会直出当前网络。");
        hint.setTextColor(MUTED);
        hint.setPadding(0, 12, 0, 0);
        root.addView(hint);

        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(box(SURFACE, 12));
        statusCard.setPadding(28, 24, 28, 24);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.setMargins(0, 28, 0, 8);
        statusCard.setLayoutParams(cardLp);
        statusView = new TextView(this);
        statusView.setTextIsSelectable(true);
        statusView.setTextColor(Color.parseColor("#8BC34A"));
        statusView.setTextSize(16);
        statusView.setText("就绪");
        statusCard.addView(statusView);
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        progressBar.setVisibility(View.GONE);
        statusCard.addView(progressBar);
        elapsedView = new TextView(this);
        elapsedView.setTextColor(MUTED);
        elapsedView.setText("");
        statusCard.addView(elapsedView);
        logView = new TextView(this);
        logView.setTextColor(FAINT);
        logView.setTextSize(12);
        logView.setTextIsSelectable(true);
        statusCard.addView(logView);
        root.addView(statusCard);

        nodeSummary = new TextView(this);
        nodeSummary.setTextColor(MUTED);
        nodeSummary.setText("未选择节点");
        root.addView(label("节点（本地加密存储）"));
        root.addView(nodeSummary);
        remarkInput = new EditText(this);
        remarkInput.setHint("备注名，如 美国31 xHTTP");
        remarkInput.setSingleLine(true);
        styleInput(remarkInput);
        root.addView(remarkInput);
        nodeInput = new EditText(this);
        nodeInput.setHint("粘贴节点链接 vless:// 或 trojan://");
        nodeInput.setMinLines(2);
        nodeInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
            android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        styleInput(nodeInput);
        root.addView(nodeInput);
        LinearLayout nodeButtons = new LinearLayout(this);
        Button saveNodeBtn = new Button(this); saveNodeBtn.setText("保存节点"); styleButton(saveNodeBtn, false);
        Button libraryBtn = new Button(this); libraryBtn.setText("节点库"); styleButton(libraryBtn, false);
        Button eyeBtn = new Button(this); eyeBtn.setText("显示"); styleButton(eyeBtn, false);
        Button scanBtn = new Button(this); scanBtn.setText("扫码导入"); styleButton(scanBtn, false);
        nodeButtons.addView(saveNodeBtn); nodeButtons.addView(libraryBtn); nodeButtons.addView(eyeBtn); nodeButtons.addView(scanBtn);
        scanBtn.setOnClickListener(v -> startActivityForResult(
            new android.content.Intent(this, ScanActivity.class), 42));
        root.addView(nodeButtons);
        saveNodeBtn.setOnClickListener(v -> saveNode());
        libraryBtn.setOnClickListener(v -> showNodeLibrary());
        eyeBtn.setOnClickListener(v -> {
            nodeVisible = !nodeVisible;
            nodeInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT |
                (nodeVisible ? android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                             : android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD));
            eyeBtn.setText(nodeVisible ? "隐藏" : "显示");
        });

        candInput = new EditText(this);
        candInput.setHint("留空用内置手机候选池；也可填名单链接或每行一个域名:端口");
        candInput.setMinLines(2);
        styleInput(candInput);
        root.addView(label("优选名单"));
        root.addView(candInput);
        LinearLayout probeRow = new LinearLayout(this);
        TextView probeLabel = new TextView(this);
        probeLabel.setText("探针并发（1=最准，越大越快）");
        probeLabel.setTextColor(MUTED);
        probeConcSpinner = new android.widget.Spinner(this);
        probeConcSpinner.setAdapter(new android.widget.ArrayAdapter<>(this,
            android.R.layout.simple_spinner_dropdown_item,
            new String[]{"1", "3", "5", "10"}));
        probeRow.addView(probeLabel, new LinearLayout.LayoutParams(0, -2, 1));
        probeRow.addView(probeConcSpinner);
        root.addView(probeRow);

        LinearLayout buttons = new LinearLayout(this);
        startBtn = new Button(this); startBtn.setText("开始测速"); styleButton(startBtn, true);
        stopBtn = new Button(this); stopBtn.setText("停止"); stopBtn.setEnabled(false); styleButton(stopBtn, false);
        copyBtn = new Button(this); copyBtn.setText("复制结果"); styleButton(copyBtn, false);
        buttons.addView(startBtn); buttons.addView(stopBtn); buttons.addView(copyBtn);
        root.addView(buttons);

        resultView = new TextView(this);
        resultView.setTextSize(13);
        resultView.setTextColor(Color.parseColor("#D8D8D8"));
        resultView.setTypeface(android.graphics.Typeface.MONOSPACE);
        root.addView(resultView);
        setContentView(scroll);

        SharedPreferences prefs = getSharedPreferences("e2e", MODE_PRIVATE);
        nodeStore = new NodeStore(this);
        nodeItems = nodeStore.load();
        String legacy = prefs.getString("node", "");
        if (!legacy.isEmpty() && nodeItems.isEmpty()) {
            NodeStore.Item item = new NodeStore.Item();
            item.id = String.valueOf(System.currentTimeMillis());
            item.remark = "已保存节点";
            item.link = legacy;
            nodeItems.add(item);
            try { nodeStore.save(nodeItems); } catch (Exception ignored) {}
        }
        if (!legacy.isEmpty()) prefs.edit().remove("node").apply();
        candInput.setText(prefs.getString("cands", ""));
        if (!nodeItems.isEmpty()) selectNode(nodeItems.get(0));

        startBtn.setOnClickListener(v -> startTest());
        stopBtn.setOnClickListener(v -> { if (engine != null) engine.stop(); });
        copyBtn.setOnClickListener(v -> showCopyDialog());
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        }
    }
    @Override protected void onActivityResult(int req, int res, android.content.Intent data) {
        super.onActivityResult(req, res, data);
        if (req == 42 && res == RESULT_OK && data != null) {
            String link = data.getStringExtra("node_link");
            if (link != null && (link.startsWith("vless://") || link.startsWith("trojan://"))) {
                nodeInput.setText(link);
                saveNode();
                toast("扫码导入成功，已存本地节点库");
            }
        }
    }
    private TextView label(String s) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(14);
        t.setTextColor(FAINT);
        t.setPadding(0, 24, 0, 8); return t;
    }
    private void setRunningUi(boolean on) {
        running = on;
        startBtn.setEnabled(!on);
        stopBtn.setEnabled(on);
        startBtn.setText(on ? "测速中…" : "开始测速");
        startBtn.setBackground(box(on ? Color.parseColor("#3A3A3A") : Color.parseColor("#E8E8E8"), 999));
        startBtn.setTextColor(on ? Color.parseColor("#BDBDBD") : Color.BLACK);
        stopBtn.setBackground(box(on ? Color.parseColor("#5A1F1F") : Color.parseColor("#1C1C1C"), 999));
        stopBtn.setTextColor(on ? Color.parseColor("#FFB4A2") : Color.parseColor("#EEEEEE"));
        progressBar.setVisibility(on ? View.VISIBLE : View.GONE);
        if (on) {
            runStartMs = System.currentTimeMillis();
            uiHandler.removeCallbacks(elapsedTick);
            uiHandler.post(elapsedTick);
        } else {
            uiHandler.removeCallbacks(elapsedTick);
        }
    }
    private final Runnable elapsedTick = new Runnable() {
        public void run() {
            if (!running) return;
            long sec = (System.currentTimeMillis() - runStartMs) / 1000;
            elapsedView.setText("已用 " + sec + " 秒" +
                (currentStage.isEmpty() ? "" : " · " + currentStage));
            uiHandler.postDelayed(this, 1000);
        }
    };
    private void showStage(String stage, String detail) {
        currentStage = stage;
        statusView.setText(detail);
        String line = new java.text.SimpleDateFormat("HH:mm:ss", Locale.US)
            .format(new java.util.Date()) + " " + detail;
        String old = logView.getText().toString();
        String next = old.isEmpty() ? line : old + "\n" + line;
        String[] lines = next.split("\n");
        if (lines.length > 8) next = String.join("\n",
            java.util.Arrays.copyOfRange(lines, lines.length - 8, lines.length));
        logView.setText(next);
        java.util.regex.Matcher m = java.util.regex.Pattern
            .compile("(\\d+)/(\\d+)").matcher(detail);
        if (m.find()) {
            int cur = Integer.parseInt(m.group(1));
            int total = Integer.parseInt(m.group(2));
            progressBar.setIndeterminate(false);
            progressBar.setProgress(total > 0 ? cur * 100 / total : 0);
        } else {
            progressBar.setIndeterminate(true);
        }
    }
    private String explainFailure(String stage, Exception e) {
        String msg = e.getMessage() == null ? e.toString() : e.getMessage();
        String hint = "";
        if (msg.contains("Read timed out") || msg.contains("timed out"))
            hint = "。这一步超时了，常见原因是当前网络直连不到目标地址。";
        else if (msg.contains("Unable to resolve host"))
            hint = "。域名解析失败，检查当前网络。";
        return "失败阶段：" + stage + "\n原因：" + msg + hint;
    }
    private String nodeSummaryText(NodeStore.Item item) {
        try {
            java.net.URI u = new java.net.URI(item.link);
            String type = item.link.contains("type=xhttp") ? "xhttp" :
                item.link.contains("type=ws") ? "ws" :
                item.link.contains("type=grpc") ? "grpc" : "tcp";
            return item.remark + " · " + u.getScheme() + " · " + type +
                " · " + (u.getPort() > 0 ? u.getPort() : 443);
        } catch (Exception e) { return item.remark; }
    }
    private void selectNode(NodeStore.Item item) {
        selectedNodeId = item.id;
        remarkInput.setText(item.remark);
        nodeInput.setText(item.link);
        nodeSummary.setText("当前：" + nodeSummaryText(item));
    }
    private void saveNode() {
        String link = nodeInput.getText().toString().trim();
        String remark = remarkInput.getText().toString().trim();
        if (!link.startsWith("vless://") && !link.startsWith("trojan://")) {
            toast("节点链接只认 vless:// 或 trojan://"); return;
        }
        if (remark.isEmpty()) remark = "未命名节点";
        NodeStore.Item found = null;
        for (NodeStore.Item item : nodeItems) if (item.link.equals(link)) found = item;
        if (found == null) {
            found = new NodeStore.Item();
            found.id = String.valueOf(System.currentTimeMillis());
            nodeItems.add(found);
        }
        found.remark = remark; found.link = link;
        try {
            nodeStore.save(nodeItems);
            selectNode(found);
            toast("已保存到本地节点库");
        } catch (Exception e) { toast("保存失败：" + e.getMessage()); }
    }
    private void showNodeLibrary() {
        if (nodeItems.isEmpty()) { toast("节点库是空的，先保存一个"); return; }
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(24, 12, 24, 12);
        scroll.addView(list);
        AlertDialog dialog = new AlertDialog.Builder(this,
            android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("本地节点库（点行选择，点删除移除）")
            .setView(scroll)
            .setNegativeButton("取消", null)
            .create();
        for (NodeStore.Item item : new java.util.ArrayList<>(nodeItems)) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(android.view.Gravity.CENTER_VERTICAL);
            TextView name = new TextView(this);
            name.setText(nodeSummaryText(item) +
                (item.id.equals(selectedNodeId) ? "  ✓当前" : ""));
            name.setTextSize(15);
            name.setPadding(8, 18, 8, 18);
            row.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
            Button del = new Button(this);
            del.setText("删除");
            row.addView(del);
            row.setOnClickListener(v -> { selectNode(item); dialog.dismiss(); });
            del.setOnClickListener(v -> {
                new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
                    .setTitle("删除节点")
                    .setMessage("确定删除「" + item.remark + "」吗？")
                    .setPositiveButton("删除", (d, w) -> {
                        nodeItems.removeIf(x -> x.id.equals(item.id));
                        try { nodeStore.save(nodeItems); } catch (Exception ignored) {}
                        if (item.id.equals(selectedNodeId)) {
                            selectedNodeId = "";
                            nodeInput.setText(""); remarkInput.setText("");
                            nodeSummary.setText("未选择节点");
                        }
                        toast("已删除");
                        dialog.dismiss();
                        if (!nodeItems.isEmpty()) showNodeLibrary();
                    })
                    .setNegativeButton("取消", null)
                    .show();
            });
            list.addView(row);
        }
        dialog.show();
    }
    private void startTest() {
        String node = nodeInput.getText().toString().trim();
        String cands = candInput.getText().toString().trim();
        if (node.isEmpty()) { toast("节点链接不能为空"); return; }
        if (!node.startsWith("vless://") && !node.startsWith("trojan://")) {
            toast("节点链接只认 vless:// 或 trojan://"); return;
        }
        getSharedPreferences("e2e", MODE_PRIVATE).edit()
            .putString("cands", cands).apply();
        setRunningUi(true);
        resultView.setText("");
        logView.setText("");
        showStage(cands.startsWith("http") ? "拉取优选名单" : "读取优选名单",
            cands.startsWith("http") ? "已开始，正在拉取优选名单…" : "已开始，正在读取优选名单…");
        startForegroundService(new Intent(this, TestService.class));
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "e2e:retest");
        wakeLock.acquire(30 * 60 * 1000L);
        new Thread(() -> {
            try {
                String candText = loadCandidates(cands);
                engine = new Engine(this, new Engine.Listener() {
                    public void onStatus(String s) {
                        runOnUiThread(() -> {
                            String stage = s.startsWith("粗筛") ? "粗筛" :
                                s.startsWith("探针") ? "探针" :
                                s.startsWith("下载") ? "下载测速" :
                                s.startsWith("闸门") ? "闸门验证" : "测速";
                            showStage(stage, s);
                        });
                    }
                    public void onResults(List<Engine.Row> rows) {
                        lastRows = rows;
                        runOnUiThread(() -> render(rows));
                    }
                    public void onDone(String s) {
                        runOnUiThread(() -> {
                            showStage(s.startsWith("失败") ? "失败" : "完成", s);
                            setRunningUi(false);
                            progressBar.setVisibility(View.GONE);
                        });
                        stopService(new Intent(MainActivity.this, TestService.class));
                        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
                    }
                });
                engine.run(node, candText, Integer.parseInt((String) probeConcSpinner.getSelectedItem()));
            } catch (Exception e) {
                String stage = currentStage.isEmpty() ? "启动" : currentStage;
                runOnUiThread(() -> {
                    showStage("失败", explainFailure(stage, e));
                    setRunningUi(false);
                    progressBar.setVisibility(View.GONE);
                });
                stopService(new Intent(this, TestService.class));
                if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
            }
        }).start();
    }
    private String loadCandidates(String cands) throws Exception {
        if (cands.isEmpty()) {
            try (InputStream is = getAssets().open("candidates.txt")) {
                return new String(readAll(is), StandardCharsets.UTF_8);
            }
        }
        if (cands.startsWith("http://") || cands.startsWith("https://")) {
            HttpURLConnection c = (HttpURLConnection) new URL(cands).openConnection();
            c.setConnectTimeout(15000); c.setReadTimeout(15000);
            try (InputStream is = c.getInputStream()) {
                return new String(readAll(is), StandardCharsets.UTF_8);
            }
        }
        return cands;
    }
    private byte[] readAll(InputStream is) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192]; int n;
        while ((n = is.read(buf)) >= 0) out.write(buf, 0, n);
        return out.toByteArray();
    }
    private void render(List<Engine.Row> rows) {
        StringBuilder sb = new StringBuilder();
        int i = 1;
        for (Engine.Row r : rows) sb.append(i++).append(". ").append(r.display()).append("\n");
        resultView.setText(sb.toString());
    }
    private EditText dialogInput(String text, String hint) {
        EditText e = new EditText(this);
        e.setText(text); e.setHint(hint);
        e.setInputType(android.text.InputType.TYPE_CLASS_NUMBER |
            android.text.InputType.TYPE_NUMBER_FLAG_DECIMAL);
        styleInput(e);
        return e;
    }
    private void showCopyDialog() {
        List<Engine.Row> rows = new ArrayList<>();
        for (Engine.Row r : lastRows) if (!r.baseline) rows.add(r);
        if (rows.isEmpty()) { toast("还没有结果"); return; }
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setBackgroundColor(BG);
        form.setPadding(36, 24, 36, 8);
        EditText startIn = dialogInput("1", "起始行");
        EditText endIn = dialogInput(String.valueOf(Math.min(8, rows.size())), "结束行");
        CheckBox qualified = new CheckBox(this);
        qualified.setText("只复制合格的");
        qualified.setTextColor(TEXT);
        EditText minDlIn = dialogInput("1", "下载下限 MB/s");
        EditText maxDelayIn = dialogInput("0", "延迟上限 ms，0=不限");
        TextView preview = new TextView(this);
        preview.setTextColor(MUTED);
        preview.setTextIsSelectable(true);
        form.addView(label("起始行")); form.addView(startIn);
        form.addView(label("结束行")); form.addView(endIn);
        form.addView(qualified);
        form.addView(label("下载下限 MB/s")); form.addView(minDlIn);
        form.addView(label("延迟上限 ms（0=不限）")); form.addView(maxDelayIn);
        form.addView(label("预览")); form.addView(preview);
        Runnable refresh = () -> {
            List<String> lines = buildCopyLines(rows, startIn, endIn,
                qualified.isChecked(), minDlIn, maxDelayIn);
            preview.setText("共 " + lines.size() + " 条\n" + String.join("\n", lines));
        };
        android.text.TextWatcher watcher = new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence c, int a, int b, int d) {}
            public void onTextChanged(CharSequence c, int a, int b, int d) { refresh.run(); }
            public void afterTextChanged(android.text.Editable e) {}
        };
        startIn.addTextChangedListener(watcher);
        endIn.addTextChangedListener(watcher);
        minDlIn.addTextChangedListener(watcher);
        maxDelayIn.addTextChangedListener(watcher);
        qualified.setOnCheckedChangeListener((v, checked) -> refresh.run());
        refresh.run();
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        scroll.addView(form);
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle("复制结果")
            .setView(scroll)
            .setNeutralButton("复制全部", (d, w) -> {
                startIn.setText("1");
                endIn.setText(String.valueOf(rows.size()));
                refresh.run();
                doCopy(buildCopyLines(rows, startIn, endIn,
                    qualified.isChecked(), minDlIn, maxDelayIn));
            })
            .setNegativeButton("取消", null)
            .setPositiveButton("复制", (d, w) -> doCopy(buildCopyLines(rows,
                startIn, endIn, qualified.isChecked(), minDlIn, maxDelayIn)))
            .show();
    }
    private List<String> buildCopyLines(List<Engine.Row> rows, EditText startIn,
            EditText endIn, boolean qualified, EditText minDlIn, EditText maxDelayIn) {
        int start = parseInt(startIn.getText().toString(), 1);
        int end = parseInt(endIn.getText().toString(), Math.min(8, rows.size()));
        double minDl = parseDouble(minDlIn.getText().toString(), 1);
        double maxDelay = parseDouble(maxDelayIn.getText().toString(), 0);
        start = Math.max(1, start);
        end = Math.min(rows.size(), end);
        List<String> lines = new ArrayList<>();
        for (int i = start; i <= end; i++) {
            Engine.Row r = rows.get(i - 1);
            if (qualified) {
                if (r.dlMbps < minDl) continue;
                if (maxDelay > 0 && (r.delayMs < 0 || r.delayMs > maxDelay)) continue;
            }
            lines.add(r.server + ":" + r.port);
        }
        return lines;
    }
    private int parseInt(String s, int fallback) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return fallback; }
    }
    private double parseDouble(String s, double fallback) {
        try { return Double.parseDouble(s.trim()); } catch (Exception e) { return fallback; }
    }
    private void doCopy(List<String> lines) {
        if (lines.isEmpty()) { toast("没有符合条件的条目"); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("e2e", String.join("\n", lines)));
        toast("已复制 " + lines.size() + " 条");
    }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }
}
