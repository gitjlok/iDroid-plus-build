// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.concurrent.TimeUnit;

/** Upgrade and configuration checks. Never open a guest account database or a legacy log. */
final class StoreFiles {
    private StoreFiles() {}

    // A previous APK can have left both binaries and a launchd job behind. Remove
    // the APK-owned helpers before refreshing launchd, even if that refresh fails.
    static boolean retireLegacy(File root) {
        return remove(root, "usr/libexec", "idroid-anisetted", "idroid-storehooks.dylib",
                "idroid-fphooks.dylib", "idroid-fpdec", "idroid-ldid")
                & remove(root, "private/var/idroid/sapd", "anisette_url.txt", "nac_manual.txt",
                        ".anisette_url.txt.tmp", ".nac_manual.txt.tmp")
                & remove(root, "private/var/tmp", "akd_gsa_body.plist",
                        "idroid-nac-request.json", "idroid-nac-signature.json");
    }

    private static boolean remove(File root, String path, String... names) {
        boolean ok = true;
        try {
            // Only target regular files in these real directories. A link in a
            // restored root must not redirect cleanup to a different directory.
            File dir = new File(root.getCanonicalFile(), path);
            if (!dir.equals(dir.getCanonicalFile())) return false;
            for (String name : names) {
                File file = new File(dir, name);
                try {
                    if (Files.notExists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) continue;
                    if (Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS))
                        Files.deleteIfExists(file.toPath());
                    else ok = false;
                } catch (IOException | SecurityException e) {
                    ok = false;
                }
            }
        } catch (IOException | SecurityException e) {
            return false;
        }
        return ok;
    }

    private static final String HEADER = "Apple Account and App Store job configuration\n";
    private static final int LIMIT = 4096;
    private static final java.util.regex.Pattern ROW = java.util.regex.Pattern.compile(
            "(?:com\\.apple|dev\\.idroid)\\.[a-zA-Z0-9._-]{1,60} "
            + "(?:present=(?:true|false) disabled=(?:true|false) mach=[0-9]{1,8} urlsession=[0-9]{1,8}"
            + "|job=(?:true|false) mach_service=(?:true|false))");

    static String report(File fwprep, File root) {
        return report(fwprep, root, 5000);
    }

    static String report(File fwprep, File root, int timeoutMs) {
        if (!fwprep.isFile() || !root.isDirectory())
            return HEADER + "fwprep or guest root unavailable\n";
        Process p = null;
        try {
            // The fixed set of job rows fits in a single pipe buffer. Waiting
            // first bounds a blocked child, including one flooding the pipe.
            p = new ProcessBuilder(fwprep.getPath(), "job", "-root", root.getPath(),
                    "-store-status").redirectError(new File("/dev/null")).start();
            try (InputStream in = p.getInputStream()) {
                if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly();
                    return HEADER + "status check timed out\n";
                }
                if (p.exitValue() != 0) return HEADER + "status check failed\n";
                byte[] data = new byte[LIMIT + 1];
                int used = 0;
                int ready;
                while (used < data.length && (ready = in.available()) > 0) {
                    int n = in.read(data, used, Math.min(ready, data.length - used));
                    if (n <= 0) break;
                    used += n;
                }
                if (used == 0 || used > LIMIT || data[used - 1] != '\n')
                    return HEADER + "invalid status report\n";
                String report = new String(data, 0, used, StandardCharsets.US_ASCII);
                for (String row : report.split("\n")) {
                    if (!ROW.matcher(row).matches()) return HEADER + "invalid status report\n";
                }
                return HEADER + report;
            }
        } catch (IOException | InterruptedException | SecurityException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return HEADER + "status check unavailable\n";
        } finally {
            if (p != null && p.isAlive()) p.destroyForcibly();
        }
    }
}
