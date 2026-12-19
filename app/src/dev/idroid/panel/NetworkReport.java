// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** One byte per guest check, in order: en0, DNS, HTTPS. Older helpers stop at a failed lookup. */
final class NetworkReport {
    static boolean complete(byte[] codes, int n) {
        return n == 3 || (n == 2 && (codes[1] == '-' || codes[1] == 'T')) || (n == 1 && codes[0] == 'B');
    }

    // After the deadline only the unfinished stage timed out. Never infer a pass from Android.
    static String stages(String codes) {
        if (!codes.matches("[+-](?:[-T]|[+D][+HTS-]?)?")) return null;
        if (codes.length() == 1) return codes + "T?";
        boolean lookupFailed = codes.charAt(1) == 'D';
        if (codes.length() == 2) codes += lookupFailed || codes.charAt(1) == '+' ? "T" : "?";
        return codes.replace('D', '-');
    }

    // Keep raw guest input out of settings and log exports.
    static String safeCodes(String codes) {
        if ("N".equals(codes) || "B".equals(codes)) return codes;
        return codes != null && stages(codes) != null ? codes : "?";
    }

    static String summary(String codes) {
        if ("N".equals(codes)) return "not running";
        if ("B".equals(codes)) return "busy";
        String s = stages(safeCodes(codes));
        if (s == null) return "unavailable";
        return "en0=" + status(s.charAt(0)) + " DNS=" + status(s.charAt(1)) + " HTTPS=" + status(s.charAt(2));
    }

    private static String status(char code) {
        switch (code) {
            case '+': return "ok";
            case '-': return "failed";
            case 'H': return "non-2xx";
            case 'S': return "TLS-error";
            case 'T': return "timeout";
            default: return "skipped";
        }
    }
}
