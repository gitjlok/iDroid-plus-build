// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

public final class StoreLogTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static final String START = "store-net AppStore pid=12 started mono_ms=1234\n";
    private static final String PENDING = "store-net AppStore pid=12 flow=1 tcp-pending darwin_error=36 mono_ms=1235\n";
    private static final String RECEIVED = "store-net appstored pid=13 flow=65 udp-received darwin_error=0 mono_ms=1236\n";
    private static final String REFUSED = "store-net appstored pid=13 flow=2 socket-error darwin_error=61 mono_ms=1237\n";
    private static final String OLD = "store-net AppStore connect-443 fd=10 darwin_error=36 dst=192.0.2.1 src=192.0.2.2\n";

    private static void split(String content, int step) throws Exception {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        StoreLog filter = new StoreLog(out);
        for (int i = 0; i < bytes.length; i += step) filter.write(bytes, i, Math.min(step, bytes.length - i));
        String status = filter.finish();
        String kept = out.toString("UTF-8");
        check(kept.contains(START + PENDING + RECEIVED + REFUSED + REFUSED), "unchanged valid lines");
        check(kept.endsWith("说明"), "UTF-8 partial final line");
        check(!kept.contains("192.0.2.") && !kept.contains("PRIVATE"), "address or text retained");
        check(status.contains("AppStore started count=1") && status.contains("AppStore tcp-pending darwin_error=36 count=1")
                && status.contains("appstored udp-received count=1")
                && status.contains("appstored socket-error darwin_error=61 count=2"), "counts");
        check(!status.contains("pid=") && !status.contains("PRIVATE") && !status.contains("192.0.2."), "private summary");
    }

    public static void main(String[] args) throws Exception {
        String large = new String(new char[65530]).replace('\0', 'x') + "\n";
        String content = large + OLD + START + PENDING + RECEIVED + REFUSED + REFUSED
                + "prefix " + OLD + START.replace("AppStore", "PRIVATE")
                + REFUSED.trim() + " PRIVATE\n" + large.trim() + OLD + "说明";
        for (int step : new int[] {1, 8, 512, 65536, content.length()}) split(content, step);
        byte[] bytes = OLD.trim().getBytes(StandardCharsets.UTF_8);
        check(!new String(StoreLog.clean(bytes, 0, bytes.length), StandardCharsets.UTF_8).contains("dst="),
                "partial legacy line");
        check(new StoreLog(new ByteArrayOutputStream()).finish().contains("no recognized"), "empty event list");
        System.out.println("Store network summary and redaction passed");
    }
}
