// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteException;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Enterprise (provisioning-profile) trust on devices without a SEP-backed trust prompt.
 *
 * iOS 27 stores user trust for enterprise teams in two places: the legacy
 * {@code trusted_team_ids} table in mis.db and the newer UserTrust.db beside
 * MobileIdentityData. The latter has a NOT NULL auxiliary signature column filled by
 * amfid from the SEP; with no SEP that prompt never completes. Write both tables before
 * boot for every installed non-Apple profile that applies to all devices, using a
 * placeholder auxiliary signature so the schema stays valid. The guest's own trust UI
 * and profile installation continue to write these rows normally.
 */
final class EnterpriseTrust {
    private static final String TAG = "iDroid";
    private static final byte[] PLACEHOLDER_SIGNATURE = new byte[32];

    private EnterpriseTrust() { }

    static void apply(File root) {
        File mis = new File(root, "private/var/MobileDevice/ProvisioningProfiles/mis.db");
        if (!mis.isFile()) return;

        List<String[]> profiles = new ArrayList<>();
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(mis.getPath(), null, SQLiteDatabase.OPEN_READWRITE);
            try (Cursor c = db.rawQuery(
                    "SELECT uuid, team_id FROM profiles "
                            + "WHERE is_for_all_devices = 1 AND COALESCE(is_apple_internal, 0) = 0",
                    null)) {
                while (c.moveToNext()) {
                    String uuid = c.getString(0);
                    String team = c.getString(1);
                    if (uuid == null || uuid.isEmpty() || team == null || team.isEmpty()) continue;
                    profiles.add(new String[] { uuid, team });
                }
            }
            if (profiles.isEmpty()) return;
            db.execSQL("CREATE TABLE IF NOT EXISTS trusted_team_ids "
                    + "( team_id TEXT PRIMARY KEY, signature BLOB )");
            db.beginTransaction();
            try {
                for (String[] p : profiles) {
                    db.execSQL("INSERT OR REPLACE INTO trusted_team_ids (team_id, signature) "
                            + "VALUES (?, NULL)",
                            new Object[] { p[1] });
                }
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }
        } catch (SQLiteException e) {
            Log.w(TAG, "cannot update enterprise trust in mis.db", e);
            return;
        } finally {
            if (db != null) db.close();
        }

        File dir = new File(root, "private/var/db/MobileIdentityData");
        File trust = new File(dir, "UserTrust.db");
        SQLiteDatabase udb = null;
        try {
            if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("cannot make " + dir);
            GuestFiles.chmod(dir, 0755);
            udb = SQLiteDatabase.openDatabase(trust.getPath(), null,
                    SQLiteDatabase.OPEN_READWRITE | SQLiteDatabase.CREATE_IF_NECESSARY);
            udb.execSQL("CREATE TABLE IF NOT EXISTS sep_trusted_team_ids ("
                    + "team_id TEXT PRIMARY KEY, signature BLOB NOT NULL)");
            udb.execSQL("CREATE TABLE IF NOT EXISTS user_trusted_profiles ("
                    + "uuid TEXT NOT NULL PRIMARY KEY, team_id TEXT, "
                    + "CONSTRAINT fk_team_id FOREIGN KEY (team_id) "
                    + "REFERENCES sep_trusted_team_ids(team_id) ON DELETE CASCADE)");
            udb.beginTransaction();
            try {
                for (String[] p : profiles) {
                    udb.execSQL("INSERT OR REPLACE INTO sep_trusted_team_ids (team_id, signature) "
                            + "VALUES (?, ?)",
                            new Object[] { p[1], PLACEHOLDER_SIGNATURE });
                    udb.execSQL("INSERT OR REPLACE INTO user_trusted_profiles (uuid, team_id) "
                            + "VALUES (?, ?)",
                            new Object[] { p[0], p[1] });
                }
                udb.setTransactionSuccessful();
            } finally {
                udb.endTransaction();
            }
            GuestFiles.chmod(trust, 0644);
        } catch (SQLiteException | IOException e) {
            Log.w(TAG, "cannot update enterprise trust in UserTrust.db", e);
        } finally {
            if (udb != null) udb.close();
        }
    }
}
