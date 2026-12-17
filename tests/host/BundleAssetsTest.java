// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class BundleAssetsTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static final byte[] MACHO_64 = new byte[]{
            (byte) 0xcf, (byte) 0xfa, (byte) 0xed, (byte) 0xfe, 0, 0, 0, 0
    };

    private static void addEntry(ZipOutputStream zos, String name, byte[] data) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(data);
        zos.closeEntry();
    }

    private static Set<PosixFilePermission> perms(File f) throws IOException {
        return Files.getPosixFilePermissions(f.toPath());
    }

    private static void chmod(File f, Set<PosixFilePermission> mode) throws IOException {
        Files.setPosixFilePermissions(f.toPath(), mode);
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root)) return;
        Files.walk(root).sorted(Comparator.reverseOrder()).forEach(p -> {
            try { Files.deleteIfExists(p); } catch (IOException ignored) { }
        });
    }

    private static void checkPackageDigest(Path tmp) throws Exception {
        File apk = tmp.resolve("digest.apk").toFile();
        File root = tmp.resolve("digest").toFile();
        String prefix = "assets/graphics/";
        String binary = prefix + "renderer";
        byte[] contents = Arrays.copyOf(MACHO_64, 150003);
        contents[contents.length - 1] = 71;
        byte[] damaged = contents.clone();
        damaged[damaged.length - 1] ^= 1;

        Manifest index = new Manifest();
        index.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        Attributes digest = new Attributes();
        digest.putValue("SHA-256-Digest", Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(contents)));
        index.getEntries().put(binary, digest);
        Attributes malformed = new Attributes();
        malformed.putValue("SHA-256-Digest", "!" + digest.getValue("SHA-256-Digest").substring(1));
        index.getEntries().put(prefix + "malformed", malformed);
        try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(apk))) {
            out.putNextEntry(new ZipEntry("META-INF/MANIFEST.MF"));
            index.write(out);
            out.closeEntry();
            addEntry(out, binary, contents);
            addEntry(out, prefix + "malformed", contents);
            addEntry(out, prefix + "missing", contents);
        }
        BundleAssets.ModeSetter chmod = (file, mode) -> {
            if (!file.setExecutable((mode & 0111) != 0, false)) throw new IOException(file.toString());
        };
        check(BundleAssets.installFromPackage(apk, prefix, root, false, chmod) == 3);
        Path renderer = root.toPath().resolve("renderer");
        Object unchanged = Files.readAttributes(renderer, BasicFileAttributes.class).fileKey();
        check(BundleAssets.installFromPackage(apk, prefix, root, false, chmod) == 3);
        check(unchanged != null && unchanged.equals(
                Files.readAttributes(renderer, BasicFileAttributes.class).fileKey()));
        for (String name : new String[]{"renderer", "malformed", "missing"}) {
            Path file = root.toPath().resolve(name);
            Files.write(file, damaged);
            check(file.toFile().setExecutable(false, false));
        }
        check(BundleAssets.installFromPackage(apk, prefix, root, false, chmod) == 3);
        for (String name : new String[]{"renderer", "malformed", "missing"}) {
            Path file = root.toPath().resolve(name);
            check(Arrays.equals(contents, Files.readAllBytes(file)));
            check(Files.isExecutable(file));
        }
    }

    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempDirectory("bundle-assets-test");
        try {
            File apk = tmp.resolve("test.apk").toFile();
            byte[] plist = "<plist/>".getBytes(StandardCharsets.UTF_8);
            byte[] script = "#!/bin/sh\n".getBytes(StandardCharsets.UTF_8);

            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(apk))) {
                addEntry(zos, "assets/reims-graphics.bundle/Info.plist", plist);
                addEntry(zos, "assets/reims-graphics.bundle/reims-graphics", MACHO_64);
                addEntry(zos, "assets/reims-graphics.bundle/../../escape.txt", plist);
                addEntry(zos, "assets/reims-graphics-macos.bundle/Contents/Info.plist", plist);
                addEntry(zos, "assets/reims-graphics-macos.bundle/Contents/MacOS/reims-graphics", MACHO_64);
                addEntry(zos, "assets/clip/Clip.app/Clip", script);
            }

            // 1. Fresh iOS bundle install: dirs 0755-accessible, plist readable, Mach-O readable+exec.
            File iosBundle = tmp.resolve("ios/System/Library/Extensions/reims-graphics.bundle").toFile();
            check(BundleAssets.install(apk, "assets/reims-graphics.bundle/", iosBundle, false) == 2);
            check(!tmp.resolve("ios/System/Library/escape.txt").toFile().exists());
            check(perms(iosBundle).contains(PosixFilePermission.OTHERS_READ));
            check(perms(iosBundle).contains(PosixFilePermission.OTHERS_EXECUTE));
            File iosPlist = new File(iosBundle, "Info.plist");
            File iosBin = new File(iosBundle, "reims-graphics");
            check(perms(iosPlist).contains(PosixFilePermission.OTHERS_READ));
            check(!perms(iosPlist).contains(PosixFilePermission.OTHERS_EXECUTE));
            check(perms(iosBin).contains(PosixFilePermission.OTHERS_READ));
            check(perms(iosBin).contains(PosixFilePermission.OTHERS_EXECUTE));

            // 2. Upgrade repair from Android 0700/0600 with identical file bytes.
            Set<PosixFilePermission> dir0700 = EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE);
            Set<PosixFilePermission> file0600 = EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            chmod(iosPlist, file0600);
            chmod(iosBin, file0600);
            chmod(iosBundle, dir0700);
            check(BundleAssets.install(apk, "assets/reims-graphics.bundle/", iosBundle, false) == 2);
            check(perms(iosBundle).contains(PosixFilePermission.OTHERS_READ));
            check(perms(iosBundle).contains(PosixFilePermission.OTHERS_EXECUTE));
            check(perms(iosPlist).contains(PosixFilePermission.OTHERS_READ));
            check(perms(iosBin).contains(PosixFilePermission.OTHERS_READ));
            check(perms(iosBin).contains(PosixFilePermission.OTHERS_EXECUTE));

            // 3. macOS bundle layout with nested Contents/MacOS directory.
            File macBundle = tmp.resolve("mac/System/Library/Extensions/reims-graphics.bundle").toFile();
            check(BundleAssets.install(apk, "assets/reims-graphics-macos.bundle/", macBundle, false) == 2);
            File macMacOS = new File(macBundle, "Contents/MacOS");
            File macBin = new File(macMacOS, "reims-graphics");
            check(perms(macBundle).contains(PosixFilePermission.OTHERS_EXECUTE));
            check(perms(macMacOS).contains(PosixFilePermission.OTHERS_READ));
            check(perms(macMacOS).contains(PosixFilePermission.OTHERS_EXECUTE));
            check(perms(macBin).contains(PosixFilePermission.OTHERS_READ));
            check(perms(macBin).contains(PosixFilePermission.OTHERS_EXECUTE));

            // 4. Executable asset copy (GuestFiles.copy semantics).
            File clipDir = tmp.resolve("clip").toFile();
            check(BundleAssets.install(apk, "assets/clip/", clipDir, true) == 1);
            File clipBin = new File(clipDir, "Clip.app/Clip");
            check(perms(clipBin).contains(PosixFilePermission.OTHERS_READ));
            check(perms(clipBin).contains(PosixFilePermission.OTHERS_EXECUTE));

            // 5. Missing prefix returns 0 without creating target.
            File missing = tmp.resolve("missing/bundle").toFile();
            check(BundleAssets.install(apk, "assets/does-not-exist/", missing, false) == 0);
            check(!missing.exists());

            checkPackageDigest(tmp);
            System.out.println("BundleAssetsTest passed: fresh, permissions, layouts, traversal, package digest and fallback");
        } finally {
            deleteTree(tmp);
        }
    }
}
