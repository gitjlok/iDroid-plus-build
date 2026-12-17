// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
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
        return install(archive, prefix, to, executableFiles, BundleAssets::setPosixMode, null);
    }

    /**
     * Copies every file entry under {@code prefix} from {@code archive} into {@code to},
     * returning the number of matching file entries.
     */
    static int install(File archive, String prefix, File to, boolean executableFiles, ModeSetter chmod)
            throws IOException {
        return install(archive, prefix, to, executableFiles, chmod, null);
    }

    /** Returns a deterministic stamp file path outside the guest root for {@code prefix} and {@code to}. */
    static File stampFile(File stampDir, String prefix, File to) throws IOException {
        return new File(stampDir, sha256Hex(prefix + "\0" + to.getCanonicalPath()) + ".stamp");
    }

    private static String sha256Hex(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >>> 4) & 0xf, 16));
                hex.append(Character.forDigit(b & 0xf, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static final class StampedEntry {
        final File file;
        final int mode;

        StampedEntry(File file, int mode) {
            this.file = file;
            this.mode = mode;
        }
    }

    /**
     * Copies every file entry under {@code prefix} from {@code archive} into {@code to},
     * returning the number of matching file entries. When {@code stampFile} is non-null and its
     * recorded archive fingerprint, manifest checksum, and per-file metadata match the live files
     * on disk, skips opening {@code archive} and comparing file contents while still ensuring POSIX
     * modes. Note that the fingerprint detects metadata changes (length and modification time) and
     * does not guarantee byte-for-byte equality if file contents are altered while preserving both.
     */
    static int install(File archive, String prefix, File to, boolean executableFiles, ModeSetter chmod,
                       File stampFile) throws IOException {
        File root = to.getCanonicalFile();
        String rootPrefix = root.getPath() + File.separator;
        String headerPrefix = stampFile != null ? stampHeaderPrefix(archive, prefix, root, executableFiles) : null;
        if (stampFile != null) {
            int fast = tryFastSkip(stampFile, headerPrefix, to, rootPrefix, chmod);
            if (fast > 0) return fast;
        }
        int files = 0;
        Set<File> verifiedDirs = new HashSet<>();
        List<String> manifest = stampFile != null ? new ArrayList<>() : null;
        boolean canStamp = stampFile != null;
        try (ZipFile apk = new ZipFile(archive)) {
            // A signed APK's manifest lists each entry's SHA-256: comparing the installed file's
            // digest avoids decompressing the archive copy on an upgrade or first boot.
            Manifest index = packageManifest(apk);
            MessageDigest sha256 = index != null ? sha256() : null;
            byte[] buffer = new byte[65536];
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                String rel = e.getName().substring(prefix.length());
                File f = new File(to, rel);
                if (!f.getCanonicalPath().startsWith(rootPrefix)) {
                    canStamp = false;
                    continue;
                }
                files++;
                File parent = f.getParentFile();
                if (!parent.mkdirs() && !parent.isDirectory())
                    throw new IOException("cannot create bundle directory: " + parent);
                ensureDirModes(parent, to, verifiedDirs, chmod);
                int mode = matchingMode(apk, e, f, executableFiles, index, sha256, buffer);
                if (mode != 0) chmod.chmod(f, mode);
                else mode = replace(apk, e, f, executableFiles, chmod, buffer);
                if (canStamp) {
                    if (rel.indexOf('\t') >= 0 || rel.indexOf('\n') >= 0 || rel.indexOf('\r') >= 0) {
                        canStamp = false;
                    } else {
                        manifest.add(Integer.toOctalString(mode) + "\t" + f.length() + "\t"
                                + f.lastModified() + "\t" + rel);
                    }
                }
            }
        }
        if (stampFile != null) {
            if (canStamp && files > 0) {
                writeStamp(stampFile, headerPrefix, manifest);
            } else {
                stampFile.delete();
            }
        }
        return files;
    }

    private static String stampHeaderPrefix(File archive, String prefix, File root, boolean executableFiles)
            throws IOException {
        return "v2\t" + archive.getCanonicalPath() + "\t" + archive.length() + "\t"
                + archive.lastModified() + "\t" + prefix + "\t" + root.getPath() + "\t"
                + (executableFiles ? 1 : 0) + "\t";
    }

    private static int tryFastSkip(File stampFile, String expectedHeaderPrefix, File to, String rootPrefix,
                                   ModeSetter chmod) throws IOException {
        if (!stampFile.isFile()) return 0;
        List<String> lines;
        try {
            lines = Files.readAllLines(stampFile.toPath(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return 0;
        }
        if (lines.size() < 3) return 0;
        String header = lines.get(0);
        if (!header.startsWith(expectedHeaderPrefix)) return 0;
        int expectedCount;
        try {
            expectedCount = Integer.parseInt(header.substring(expectedHeaderPrefix.length()));
        } catch (NumberFormatException e) {
            return 0;
        }
        if (expectedCount <= 0 || lines.size() != expectedCount + 2) return 0;
        StringBuilder body = new StringBuilder();
        body.append(header).append('\n');
        for (int i = 1; i <= expectedCount; i++) body.append(lines.get(i)).append('\n');
        if (!("sha256\t" + sha256Hex(body.toString())).equals(lines.get(expectedCount + 1))) return 0;

        List<StampedEntry> entries = new ArrayList<>(expectedCount);
        for (int i = 1; i <= expectedCount; i++) {
            String line = lines.get(i);
            int t1 = line.indexOf('\t');
            int t2 = t1 >= 0 ? line.indexOf('\t', t1 + 1) : -1;
            int t3 = t2 >= 0 ? line.indexOf('\t', t2 + 1) : -1;
            if (t1 <= 0 || t2 <= t1 + 1 || t3 <= t2 + 1 || t3 + 1 >= line.length()) return 0;
            int mode;
            long len;
            long mtime;
            try {
                mode = Integer.parseInt(line.substring(0, t1), 8);
                len = Long.parseLong(line.substring(t1 + 1, t2));
                mtime = Long.parseLong(line.substring(t2 + 1, t3));
            } catch (NumberFormatException e) {
                return 0;
            }
            String rel = line.substring(t3 + 1);
            File f = new File(to, rel);
            if (!f.isFile() || !f.getCanonicalPath().startsWith(rootPrefix)) return 0;
            if (f.length() != len || f.lastModified() != mtime) return 0;
            entries.add(new StampedEntry(f, mode));
        }
        Set<File> verifiedDirs = new HashSet<>();
        for (StampedEntry entry : entries) {
            ensureDirModes(entry.file.getParentFile(), to, verifiedDirs, chmod);
            chmod.chmod(entry.file, entry.mode);
        }
        return entries.size();
    }

    private static void writeStamp(File stampFile, String headerPrefix, List<String> entries) {
        File parent = stampFile.getParentFile();
        if (parent != null && !parent.mkdirs() && !parent.isDirectory()) return;
        File fresh = new File(stampFile.getPath() + ".new");
        StringBuilder body = new StringBuilder();
        body.append(headerPrefix).append(entries.size()).append('\n');
        for (String line : entries) body.append(line).append('\n');
        String full = body + "sha256\t" + sha256Hex(body.toString()) + "\n";
        try {
            try (OutputStream out = new FileOutputStream(fresh)) {
                out.write(full.getBytes(StandardCharsets.UTF_8));
            }
            Files.move(fresh.toPath(), stampFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            fresh.delete();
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
            throw new AssertionError(e);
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

    private static int replace(ZipFile apk, ZipEntry entry, File target, boolean executableFiles,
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
            return mode;
        } catch (IOException | RuntimeException error) {
            try {
                Files.deleteIfExists(fresh.toPath());
            } catch (IOException cleanup) {
                error.addSuppressed(cleanup);
            }
            throw error;
        }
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
