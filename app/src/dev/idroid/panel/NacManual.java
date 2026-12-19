// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Manual, offline NAC exchange between iOS and the Android UI.
 *
 * <p>The iOS side writes the exact data passed to AAAbsintheSigner to
 * private/var/tmp/idroid-nac-request.json.  The user copies it to a Mac, computes
 * the signature there and pastes it here.  The Android side writes
 * private/var/tmp/idroid-nac-signature.json back; the iOS process waits for it
 * and completes the same signin/v2 request.  Neither the full data nor the
 * signature is ever logged here.
 */
final class NacManual {
    private static final String REQUEST = "private/var/tmp/idroid-nac-request.json";
    private static final String SIGNATURE = "private/var/tmp/idroid-nac-signature.json";
    private static final long POLL_MS = 300;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private static volatile boolean running;
    private static volatile Activity activity;
    private static volatile File root;
    private static volatile String pendingId;
    private static volatile String pendingData;
    private static volatile String pendingKind = "nac";
    private static volatile String handledId;
    private static Thread worker;
    private static AlertDialog dialog;

    private NacManual() { }

    static void start(Activity a, File guestRoot) {
        if (guestRoot == null || !guestRoot.isDirectory()) return;
        stop();
        activity = a;
        root = guestRoot;
        running = true;
        worker = new Thread(NacManual::loop, "NacManual");
        worker.setDaemon(true);
        worker.start();
        showIfPending();
    }

    static void stop() {
        running = false;
        Thread t = worker;
        worker = null;
        if (t != null) t.interrupt();
        activity = null;
    }

    private static void loop() {
        while (running) {
            try {
                File f = new File(root, REQUEST);
                if (f.isFile()) {
                    String raw = readText(f);
                    JSONObject o = new JSONObject(raw);
                    String id = o.optString("id", "");
                    String data = o.optString("data", "");
                    String kind = o.optString("kind", "nac");
                    if (!id.isEmpty() && !data.isEmpty()
                            && !id.equals(handledId) && !id.equals(pendingId)) {
                        pendingId = id;
                        pendingData = data;
                        pendingKind = kind;
                        MAIN.post(NacManual::showIfPending);
                    }
                }
                Thread.sleep(POLL_MS);
            } catch (InterruptedException e) {
                return;
            } catch (Exception ignored) {
                // The writer may still be replacing the file; try again on the next tick.
            }
        }
    }

    private static void showIfPending() {
        Activity a = activity;
        String id = pendingId;
        String data = pendingData;
        String kind = pendingKind;
        if (!running || a == null || a.isFinishing() || a.isDestroyed()
                || id == null || data == null) {
            return;
        }
        if (dialog != null && dialog.isShowing()) return;
        try {
            show(a, id, data, kind);
        } catch (RuntimeException e) {
            // The activity can go away between the checks and show().
            pendingId = id;
            pendingData = data;
        }
    }

    private static void show(Activity a, String id, String data, String kind) {
        final int pad = dp(a, 16);
        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad, pad, pad);

        TextView info = new TextView(a);
        boolean nq = "nq".equals(kind);
        info.setText(nq
                ? "iOS 登录正在等待 Apple 设备验证签名（X-MMe-Nas-Qualify）。\n"
                    + "1. 复制完整数据。\n"
                    + "2. Mac 端运行：pbpaste | ./macos_nac_sign\n"
                    + "3. 把打印出的 Base64 签名粘贴到下面。\n"
                    + "完整数据只会通过剪贴板传递，不会写入日志。"
                : "iOS 登录正在等待 Apple NAC 签名。\n"
                    + "1. 复制完整数据，发到 Mac 端工具。\n"
                    + "2. Mac 端运行：pbpaste | ./macos_nac_sign\n"
                    + "3. 把打印出的 Base64 签名粘贴到下面。\n"
                    + "每次弹窗的数据都会变化，必须对当前数据重新签名，旧签名会因不匹配被拒绝。\n"
                    + "完整数据只会通过剪贴板传递，不会写入日志。");
        box.addView(info);

        ScrollView scroll = new ScrollView(a);
        LinearLayout.LayoutParams scrollParams =
                new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(a, 110));
        scroll.setLayoutParams(scrollParams);
        TextView masked = new TextView(a);
        masked.setText(mask(data));
        masked.setTypeface(Typeface.MONOSPACE);
        masked.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        masked.setTextIsSelectable(false);
        scroll.addView(masked);
        box.addView(scroll);

        Button copy = new Button(a);
        copy.setText("复制完整数据");
        box.addView(copy);

        TextView label = new TextView(a);
        label.setText("粘贴 Mac 工具生成的 NAC 签名（Base64）：");
        box.addView(label);

        EditText input = new EditText(a);
        input.setHint("粘贴签名");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setMinLines(2);
        input.setMaxLines(5);
        input.setGravity(Gravity.TOP | Gravity.START);
        input.setVerticalScrollBarEnabled(true);
        input.setMaxHeight(dp(a, 110));
        LinearLayout.LayoutParams inputParams =
                new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(a, 110));
        input.setLayoutParams(inputParams);
        box.addView(input);

        AlertDialog.Builder builder = new AlertDialog.Builder(a);
        builder.setTitle(nq ? "需要 Mac 计算设备验证签名" : "需要 Mac 计算 NAC 签名");
        builder.setView(box);
        // Keep the confirm action in the dialog footer: a custom button at the
        // bottom of the content gets pushed off-screen when a long signature is pasted.
        builder.setPositiveButton("提交签名", null);
        builder.setNegativeButton("取消", (d, which) -> {
            writeSignature(id, null, true);
            handledId = id;
            pendingId = null;
            pendingData = null;
        });
        final AlertDialog d = builder.create();
        d.setCanceledOnTouchOutside(false);
        d.setCancelable(false);
        d.setOnDismissListener(x -> {
            if (dialog == d) dialog = null;
        });

        copy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) a.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("NAC 数据", data));
                Toast.makeText(a, "完整数据已复制", Toast.LENGTH_SHORT).show();
            }
        });

        dialog = d;
        d.show();
        Button submit = d.getButton(AlertDialog.BUTTON_POSITIVE);
        if (submit != null) {
            submit.setOnClickListener(v -> {
                String sig = input.getText().toString().replaceAll("\\s+", "");
                if (sig.isEmpty()) {
                    Toast.makeText(a, "请先粘贴签名", Toast.LENGTH_SHORT).show();
                    return;
                }
                try {
                    byte[] raw = Base64.decode(sig, Base64.DEFAULT);
                    if (raw.length == 0) throw new IllegalArgumentException();
                } catch (IllegalArgumentException e) {
                    Toast.makeText(a, "签名不是有效的 Base64", Toast.LENGTH_SHORT).show();
                    return;
                }
                if (!nq) {
                    try {
                        byte[] dataBytes = Base64.decode(data, Base64.DEFAULT);
                        byte[] sigBytes = Base64.decode(sig, Base64.DEFAULT);
                        if (!containsBytes(sigBytes, dataBytes)) {
                            Toast.makeText(a,
                                    "签名不是对当前数据的签名（可能复用了旧签名）。请重新复制本次数据，在 Mac 上重新生成签名。",
                                    Toast.LENGTH_LONG).show();
                            return;
                        }
                    } catch (IllegalArgumentException e) {
                        Toast.makeText(a, "签名或请求数据不是有效的 Base64", Toast.LENGTH_SHORT).show();
                        return;
                    }
                }
                if (!writeSignature(id, sig, false)) {
                    Toast.makeText(a, "写入签名失败", Toast.LENGTH_SHORT).show();
                    return;
                }
                handledId = id;
                pendingId = null;
                pendingData = null;
                d.dismiss();
                Toast.makeText(a, "签名已提交，等待 iOS 继续登录", Toast.LENGTH_SHORT).show();
            });
        }
    }

    private static boolean containsBytes(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) return false;
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            int j = 0;
            while (j < needle.length && haystack[i + j] == needle[j]) j++;
            if (j == needle.length) return true;
        }
        return false;
    }

    private static boolean writeSignature(String id, String signature, boolean cancel) {
        File r = root;
        if (r == null || id == null) return false;
        try {
            JSONObject o = new JSONObject();
            o.put("id", id);
            if (cancel) {
                o.put("cancel", true);
            } else {
                o.put("signature", signature);
            }
            byte[] bytes = o.toString().getBytes(StandardCharsets.UTF_8);
            File dir = new File(r, "private/var/tmp");
            if (!dir.isDirectory() && !dir.mkdirs()) return false;
            File out = new File(dir, "idroid-nac-signature.json");
            File tmp = new File(dir, ".idroid-nac-signature.json.tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(bytes);
                fos.getFD().sync();
            }
            if (!tmp.renameTo(out)) {
                if (!tmp.delete()) return false;
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(bytes);
                    fos.getFD().sync();
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String readText(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > 65536) throw new IllegalStateException("NAC request too large");
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String mask(String s) {
        int n = s.length();
        if (n <= 4) {
            StringBuilder b = new StringBuilder(n);
            for (int i = 0; i < n; i++) b.append('*');
            return b.toString();
        }
        StringBuilder b = new StringBuilder(n);
        b.append(s, 0, 2);
        for (int i = 2; i < n - 2; i++) b.append('*');
        b.append(s, n - 2, n);
        return b.toString();
    }

    private static int dp(Activity a, int value) {
        return Math.round(value * a.getResources().getDisplayMetrics().density);
    }
}
