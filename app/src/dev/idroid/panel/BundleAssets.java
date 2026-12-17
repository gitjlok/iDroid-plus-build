// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Unpacks APK bundle/asset subtrees into the guest filesystem with world-readable/executable
 * modes so non-root guest processes can traverse and read them under guest access(2) checks.
 */
final class BundleAssets {
    private BundleAssets() { }

    interface ModeSetter {
        void chmod(File f, int mode) throws IOException;
    }

    static int install(File archive, String prefix, File to, boolean executableFiles) throws IOException {
        return install(archive, prefix, to, executableFiles, BundleAssets::setPosixMode, false);
    }

    /** Use the digest index only for the app's own APK, verified by Android on installation. */
    static int installFromPackage(File archive, String prefix, File to, boolean executableFiles, ModeSetter chmod)
            throws IOException {
        return install(archive, prefix, to, executableFiles, chmod, true);
    }

    /**
     * Copies every file entry under {@code prefix} from {@code archive} into {@code to},
     * returning the number of matching file entries.
     */
    private static int install(File archive, String prefix, File to, boolean executableFiles, ModeSetter chmod,
                               boolean installedPackage) throws IOException {
        int files = 0;
        File root = to.getCanonicalFile();
        String rootPrefix = root.getPath() + File.separator;
        Set<File> verifiedDirs = new HashSet<>();
        try (ZipFile apk = new ZipFile(archive)) {
            Manifest manifest = installedPackage ? packageManifest(apk) : null;
            MessageDigest sha256 = manifest != null ? sha256() : null;
            byte[] buffer = new byte[65536];
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                File f = new File(to, e.getName().substring(prefix.length()));
                if (!f.getCanonicalPath().startsWith(rootPrefix)) continue;
                files++;
                File parent = f.getParentFile();
                if (!parent.isDirectory() && !parent.mkdirs())
                    throw new IOException("cannot create bundle directory: " + parent);
                ensureDirModes(parent, to, verifiedDirs, chmod);
                int mode = matchingMode(apk, e, f, executableFiles, manifest, sha256, buffer);
                if (mode != 0) chmod.chmod(f, mode);
                else replace(apk, e, f, executableFiles, chmod, buffer);
            }
        }
        return files;
    }

    private static Manifest packageManifest(ZipFile archive) {
        ZipEntry entry = archive.getEntry("META-INF/MANIFEST.MF");
        if (entry == null || entry.getSize() <= 0 || entry.getSize() > 128 * 1024) return null;
        try (InputStream in = archive.getInputStream(entry)) {
            return new Manifest(in);
        } catch (IOException e) {
            return null;
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            return null;
        }
    }

    private static byte[] packageDigest(Manifest manifest, ZipEntry entry) {
        Attributes attributes = manifest.getAttributes(entry.getName());
        String encoded = attributes == null ? null : attributes.getValue("SHA-256-Digest");
        if (encoded == null || encoded.length() != 44) return null;
        try {
            byte[] digest = Base64.getDecoder().decode(encoded);
            return digest.length == 32 ? digest : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static int matchingMode(ZipFile apk, ZipEntry entry, File file, boolean executableFiles,
                                    Manifest manifest, MessageDigest sha256, byte[] buffer) throws IOException {
        if (!file.isFile() || file.length() != entry.getSize()) return 0;
        byte[] digest = sha256 == null ? null : packageDigest(manifest, entry);
        try (BufferedInputStream installed = new BufferedInputStream(new FileInputStream(file))) {
            int mode = (executableFiles || isMachO(installed)) ? 0755 : 0644;
            if (digest != null) {
                sha256.reset();
                long size = 0;
                for (int count; (count = installed.read(buffer)) != -1; ) {
                    sha256.update(buffer, 0, count);
                    size += count;
                }
                return size == entry.getSize() && MessageDigest.isEqual(digest, sha256.digest()) ? mode : 0;
            }
            try (InputStream expected = apk.getInputStream(entry)) {
                return sameContents(expected, installed, entry.getSize(), buffer) ? mode : 0;
            }
        }
    }

    private static void replace(ZipFile apk, ZipEntry entry, File target, boolean executableFiles,
                                ModeSetter chmod, byte[] buffer) throws IOException {
        // Rename the replacement so a process that mapped the old file keeps it.
        File fresh = File.createTempFile(".bundle-", ".new", target.getParentFile());
        try {
            int mode;
            try (BufferedInputStream in = new BufferedInputStream(apk.getInputStream(entry));
                 OutputStream out = new FileOutputStream(fresh)) {
                mode = (executableFiles || isMachO(in)) ? 0755 : 0644;
                for (int count; (count = in.read(buffer)) != -1; ) out.write(buffer, 0, count);
            }
            if (entry.getSize() >= 0 && fresh.length() != entry.getSize())
                throw new IOException("incomplete bundle entry: " + entry.getName());
            chmod.chmod(fresh, mode);
            if (!fresh.renameTo(target)) throw new IOException("cannot put " + target + " in place");
        } catch (IOException | RuntimeException error) {
            try {
                Files.deleteIfExists(fresh.toPath());
            } catch (IOException cleanup) {
                error.addSuppressed(cleanup);
            }
            throw error;
        }
    }

    private static void ensureDirModes(File dir, File stopAt, Set<File> verifiedDirs, ModeSetter chmod)
            throws IOException {
        for (File cur = dir; cur != null; cur = cur.getParentFile()) {
            if (verifiedDirs.add(cur)) chmod.chmod(cur, 0755);
            if (cur.equals(stopAt)) break;
        }
    }

    private static void setPosixMode(File f, int mode) throws IOException {
        Set<PosixFilePermission> perms = EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.GROUP_READ,
                PosixFilePermission.OTHERS_READ);
        if ((mode & 0111) != 0) {
            perms.add(PosixFilePermission.OWNER_EXECUTE);
            perms.add(PosixFilePermission.GROUP_EXECUTE);
            perms.add(PosixFilePermission.OTHERS_EXECUTE);
        }
        Files.setPosixFilePermissions(f.toPath(), perms);
    }

    private static boolean isMachO(BufferedInputStream in) throws IOException {
        in.mark(4);
        int m = 0;
        for (int i = 0; i < 4; i++) {
            int b = in.read();
            if (b < 0) {
                in.reset();
                return false;
            }
            m = (m << 8) | b;
        }
        in.reset();
        return m == 0xFEEDFACE || m == 0xCEFAEDFE || m == 0xFEEDFACF || m == 0xCFFAEDFE
                || m == 0xCAFEBABE || m == 0xBEBAFECA;
    }

    private static boolean sameContents(InputStream apk, InputStream installed, long size, byte[] expected)
            throws IOException {
        byte[] actual = new byte[expected.length];
        while (size > 0) {
            int count = (int) Math.min(size, expected.length);
            if (!fill(apk, expected, count) || !fill(installed, actual, count)
                    || !Arrays.equals(expected, actual)) return false;
            size -= count;
        }
        return apk.read() == -1 && installed.read() == -1;
    }

    private static boolean fill(InputStream in, byte[] buffer, int count) throws IOException {
        for (int offset = 0; offset < count; ) {
            int n = in.read(buffer, offset, count - offset);
            if (n < 0) return false;
            offset += n;
        }
        return true;
    }
}
