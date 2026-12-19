// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

public final class NetworkReportTest {
    private static void check(String raw, boolean done, String expected) {
        byte[] bytes = raw.getBytes(StandardCharsets.US_ASCII);
        if (NetworkReport.complete(bytes, bytes.length) != done ||
                !Objects.equals(NetworkReport.stages(raw), expected)) throw new AssertionError(raw);
    }

    public static void main(String[] args) {
        check("", false, null);
        check("B", true, null);
        check("+", false, "+T?");
        check("++", false, "++T");
        check("+D", false, "+-T");
        check("+D+", true, "+-+");
        check("-D-", true, "---");
        check("+DS", true, "+-S");
        check("+DH", true, "+-H");
        check("+DT", true, "+-T");
        check("+DX", true, null);
        check("+-", true, "+-?");
        check("-T", true, "-T?");
        for (String result : new String[]{"+++", "-++", "++-", "++H", "++T", "++S"})
            check(result, true, result);
        for (String invalid : new String[]{"+-+", "+T+", "++X", "123"})
            check(invalid, true, null);
        if (!"en0=ok DNS=failed HTTPS=ok".equals(NetworkReport.summary("+D+"))
                || !"en0=ok DNS=ok HTTPS=TLS-error".equals(NetworkReport.summary("++S"))
                || !"en0=ok DNS=timeout HTTPS=skipped".equals(NetworkReport.summary("+"))
                || !"not running".equals(NetworkReport.summary("N"))
                || !"busy".equals(NetworkReport.summary("B"))
                || !"unavailable".equals(NetworkReport.summary(null))
                || !"?".equals(NetworkReport.safeCodes("PRIVATE"))
                || !"unavailable".equals(NetworkReport.summary("+++\nPRIVATE")))
            throw new AssertionError("summary");
        System.out.println("Guest network reports passed");
    }
}
