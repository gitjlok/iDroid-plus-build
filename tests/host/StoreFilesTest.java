// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

/** Runs with a private fixture, without an installed firmware or account. */
public final class StoreFilesTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static Path write(Path base, String name, String text) throws IOException {
        Path target = base.resolve(name);
        Files.createDirectories(target.getParent());
        return Files.write(target, text.getBytes(StandardCharsets.UTF_8));
    }

    private static String run(Path base, Path root, String body, int timeout) throws IOException {
        Path tool = write(base, "status", "#!/bin/sh\n" + body + "\n");
        check(tool.toFile().setExecutable(true, true), "cannot set executable bit");
        String report = StoreFiles.report(tool.toFile(), root.toFile(), timeout);
        check(!report.contains("PRIVATE"), "unfiltered child output");
        return report;
    }

    private static void cleanup(Path base) throws IOException {
        Path root = base.resolve("root");
        Path account = write(root, "private/var/mobile/Library/Accounts/test.db", "unchanged");
        Path keychain = write(root, "private/var/Keychains/test.db", "unchanged");
        Path nativeJob = write(root, "usr/libexec/appstored", "native");
        Path current = write(root, "usr/libexec/idroid-installd", "current");
        Path old = write(root, "usr/libexec/idroid-anisetted", "old");
        Path flag = write(root, "private/var/idroid/sapd/nac_manual.txt", "old");
        Path request = write(root, "private/var/tmp/idroid-nac-request.json", "old");
        check(StoreFiles.retireLegacy(root.toFile()) && StoreFiles.retireLegacy(root.toFile()), "upgrade");
        check(!Files.exists(old) && !Files.exists(flag) && !Files.exists(request), "stale helper");
        check(Files.size(account) == 9 && Files.size(keychain) == 9 && Files.size(nativeJob) == 6
                && Files.size(current) == 7, "unrelated file lost");
        Path outside = write(base, "external/idroid-anisetted", "keep");
        Files.createSymbolicLink(old, outside);
        check(!StoreFiles.retireLegacy(root.toFile()) && Files.isSymbolicLink(old)
                && Files.exists(outside), "followed file link");
        Path linked = Files.createDirectories(base.resolve("linked/usr"));
        Files.createSymbolicLink(linked.resolve("libexec"), outside.getParent());
        check(!StoreFiles.retireLegacy(linked.getParent().toFile()) && Files.exists(outside), "followed directory link");
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("store-files");
        try {
            cleanup(dir);
            Path root = dir.resolve("root");
            String row = "com.apple.appstored present=true disabled=false mach=1 urlsession=1";
            String ok = "test \"$1\" = job && test \"$2\" = -root && test -d \"$3\" && test \"$4\" = -store-status || exit 4\n"
                    + "echo PRIVATE >&2\necho '" + row + "'";
            check(run(dir, root, ok, 2000).endsWith(row + "\n"), "wrong status");
            check(run(dir, root, "echo PRIVATE; exit 2", 2000).contains("failed"), "exit error");
            check(run(dir, root, "echo PRIVATE", 2000).contains("invalid"), "unexpected output");
            check(run(dir, root, "printf '%s' '" + row + "'", 2000).contains("invalid"), "truncated output");
            check(run(dir, root, "exec sleep 10", 100).contains("timed out"), "no deadline");
            String large = run(dir, root, "head -c 100000 /dev/zero", 250);
            check(large.contains("timed out") || large.contains("invalid"), "oversize");
            check(StoreFiles.report(new File(dir.toFile(), "missing"), root.toFile()).contains("unavailable"), "missing tool");
            if (args.length == 2) {
                String actual = StoreFiles.report(new File(args[0]), new File(args[1]));
                check(actual.contains(row) && !actual.contains("PRIVATE") && actual.contains("mach_service="),
                        "fwprep status integration");
            }
        } finally {
            try (Stream<Path> paths = Files.walk(dir)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        System.out.println("Store upgrade, file isolation and status checks passed");
    }
}
