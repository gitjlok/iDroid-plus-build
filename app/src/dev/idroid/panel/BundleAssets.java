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
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return sha256Hex(bytes, bytes.length);
    }

    private static String sha256Hex(byte[] bytes, int length) {
        MessageDigest md = sha256();
        md.update(bytes, 0, length);
        byte[] digest = md.digest();
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(Character.forDigit((b >>> 4) & 0xf, 16));
            hex.append(Character.forDigit(b & 0xf, 16));
        }
        return hex.toString();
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
        byte[] raw;
        try {
            if (stampFile.length() > 16L * 1024 * 1024) return 0;
            raw = Files.readAllBytes(stampFile.toPath());
        } catch (IOException e) {
            return 0;
        }
        if (raw.length < 2 || raw[raw.length - 1] != '\n') return 0;
        // The last line is "sha256\t" followed by 64 hex digits of all bytes before it.
        int lastStart = -1;
        for (int i = raw.length - 2; i >= 0; i--) {
            if (raw[i] == '\n') {
                lastStart = i + 1;
                break;
            }
        }
        if (lastStart < 0 || raw.length - 1 - lastStart != 7 + 64) return 0;
        if (!matches(raw, lastStart, "sha256\t")) return 0;
        MessageDigest md = sha256();
        md.update(raw, 0, lastStart);
        byte[] digest = md.digest();
        for (int i = 0; i < digest.length; i++) {
            int value = digest[i] & 0xff;
            if (hexDigit(raw[lastStart + 7 + i * 2]) != (value >>> 4)
                    || hexDigit(raw[lastStart + 7 + i * 2 + 1]) != (value & 0xf)) return 0;
        }
        int headerEnd = indexOf(raw, 0, raw.length, (byte) '\n');
        if (headerEnd < 0) return 0;
        byte[] expectedPrefix = expectedHeaderPrefix.getBytes(StandardCharsets.UTF_8);
        if (headerEnd < expectedPrefix.length) return 0;
        for (int i = 0; i < expectedPrefix.length; i++) {
            if (raw[i] != expectedPrefix[i]) return 0;
        }
        long parsedCount = parseDecimalLong(raw, expectedPrefix.length, headerEnd);
        if (parsedCount <= 0 || parsedCount > Integer.MAX_VALUE) return 0;
        int expectedCount = (int) parsedCount;

        List<StampedEntry> entries = new ArrayList<>(expectedCount);
        int cursor = headerEnd + 1;
        for (int i = 0; i < expectedCount; i++) {
            int lineEnd = indexOf(raw, cursor, raw.length, (byte) '\n');
            if (lineEnd < 0 || lineEnd >= lastStart) return 0;
            int t1 = indexOf(raw, cursor, lineEnd, (byte) '\t');
            int t2 = t1 < 0 ? -1 : indexOf(raw, t1 + 1, lineEnd, (byte) '\t');
            int t3 = t2 < 0 ? -1 : indexOf(raw, t2 + 1, lineEnd, (byte) '\t');
            if (t1 <= cursor || t2 <= t1 + 1 || t3 <= t2 + 1 || t3 + 1 >= lineEnd) return 0;
            int mode = parseOctal(raw, cursor, t1);
            long len = parseDecimalLong(raw, t1 + 1, t2);
            long mtime = parseDecimalLong(raw, t2 + 1, t3);
            if (mode < 0 || len < 0 || mtime < 0) return 0;
            String rel = new String(raw, t3 + 1, lineEnd - (t3 + 1), StandardCharsets.UTF_8);
            File f = new File(to, rel);
            if (!f.isFile() || !f.getCanonicalPath().startsWith(rootPrefix)) return 0;
            if (f.length() != len || f.lastModified() != mtime) return 0;
            entries.add(new StampedEntry(f, mode));
            cursor = lineEnd + 1;
        }
        if (cursor != lastStart) return 0;
        Set<File> verifiedDirs = new HashSet<>();
        for (StampedEntry entry : entries) {
            ensureDirModes(entry.file.getParentFile(), to, verifiedDirs, chmod);
            chmod.chmod(entry.file, entry.mode);
        }
        return entries.size();
    }

    private static int indexOf(byte[] bytes, int from, int to, byte value) {
        for (int i = from; i < to; i++) {
            if (bytes[i] == value) return i;
        }
        return -1;
    }

    private static boolean matches(byte[] raw, int offset, String text) {
        if (offset + text.length() > raw.length) return false;
        for (int i = 0; i < text.length(); i++) {
            if (raw[offset + i] != text.charAt(i)) return false;
        }
        return true;
    }

    private static int hexDigit(byte b) {
        if (b >= '0' && b <= '9') return b - '0';
        if (b >= 'a' && b <= 'f') return b - 'a' + 10;
        return -1;
    }

    private static long parseDecimalLong(byte[] bytes, int from, int to) {
        if (from >= to) return -1;
        long value = 0;
        for (int i = from; i < to; i++) {
            int digit = bytes[i] - '0';
            if (digit < 0 || digit > 9 || value > (Long.MAX_VALUE - digit) / 10) return -1;
            value = value * 10 + digit;
        }
        return value;
    }

    private static int parseOctal(byte[] bytes, int from, int to) {
        if (from >= to) return -1;
        int value = 0;
        for (int i = from; i < to; i++) {
            int digit = bytes[i] - '0';
            if (digit < 0 || digit > 7 || value > (Integer.MAX_VALUE - digit) / 8) return -1;
            value = value * 8 + digit;
        }
        return value;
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
