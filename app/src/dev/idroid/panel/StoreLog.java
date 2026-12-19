// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Filter kernel lines, counting only the fixed event vocabulary from kernel/store_net.h. */
final class StoreLog {
    private static final byte[] MARKER = "store-net ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OMITTED = "[omitted Store event]\n".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern EVENT = Pattern.compile("store-net "
            + "(AppStore|appstored|itunesstored|amsaccountsd|jetpackassetd|Preferences|accountsd|"
            + "appleaccountd|appleidsetupd|akd|amsengagementd|storekitd|nsurlsessiond|installd|"
            + "installcoordinationd|com\\.apple\\.MobileInstallationHelperService) pid=[0-9]{1,10} "
            + "(?:(started)|flow=[0-9]{1,2} (udp-443|udp-sent|udp-received|udp-error|udp-limit|"
            + "tcp-limit|tcp-pending|tcp-connected|tcp-received|tcp-error|read-error|write-error|"
            + "socket-error|closed-unconfirmed) darwin_error=([0-9]{1,3})) mono_ms=[0-9]{1,20}");
    private final OutputStream out;
    private final Map<String, Integer> counts = new TreeMap<>();
    // ikernel writes at most 4608 bytes per line. Limit memory even for arbitrary guest output.
    private final byte[] line = new byte[65536];
    private int used;
    private boolean overflow;
    private int omitted;

    StoreLog(OutputStream out) { this.out = out; }

    void write(byte[] data, int offset, int len) throws IOException {
        int end = offset + len;
        while (offset < end) {
            int next = offset;
            while (next < end && data[next] != '\n') ++next;
            int size = next - offset;
            if (size > line.length - used) overflow = true;
            if (!overflow) {
                System.arraycopy(data, offset, line, used, size);
                used += size;
            }
            if (next < end) emit(true);
            offset = next + 1;
        }
    }

    private boolean hasMarker() {
        for (int i = 0; i <= used - MARKER.length; i++) {
            if (line[i] != MARKER[0]) continue;
            int j = 1;
            while (j < MARKER.length && line[i + j] == MARKER[j]) ++j;
            if (j == MARKER.length) return true;
        }
        return false;
    }

    private void emit(boolean newline) throws IOException {
        boolean keep = !overflow;
        if (keep && hasMarker()) {
            // Earlier APKs appended source and destination addresses. A prefix
            // match would let those, or user text after the event, through.
            Matcher m = EVENT.matcher(new String(line, 0, used, StandardCharsets.US_ASCII));
            keep = m.matches();
            if (keep) {
                String key = m.group(1) + " " + (m.group(2) != null ? "started" : m.group(3));
                if (m.group(4) != null && !"0".equals(m.group(4))) key += " darwin_error=" + m.group(4);
                if (counts.size() < 256 || counts.containsKey(key)) counts.merge(key, 1, Integer::sum);
            }
        }
        if (keep) {
            out.write(line, 0, used);
            if (newline) out.write('\n');
        } else {
            out.write(OMITTED);
            omitted++;
        }
        used = 0;
        overflow = false;
    }

    String finish() throws IOException {
        if (used > 0 || overflow) emit(false);
        StringBuilder result = new StringBuilder();
        if (counts.isEmpty()) result.append("no recognized Store events\n");
        if (omitted != 0) result.append("legacy, invalid or oversized lines omitted=").append(omitted).append('\n');
        for (Map.Entry<String, Integer> entry : counts.entrySet())
            result.append(entry.getKey()).append(" count=").append(entry.getValue()).append('\n');
        return result.toString();
    }

    static byte[] clean(byte[] data, int offset, int len) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        StoreLog filter = new StoreLog(out);
        filter.write(data, offset, len);
        filter.finish();
        return out.toByteArray();
    }
}
