// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.IOException;
import java.net.CookieHandler;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import javax.net.ssl.SSLException;

/** User-initiated Android-side check of the public Store page. No Apple account APIs. */
final class StoreProbe {
    static final int SKIPPED = 0, DNS = -1, TLS = -2, TIMEOUT = -3, FAILED = -4;

    static int check() {
        try {
            // The launcher has no cookie store. Decline if a library has installed one.
            if (CookieHandler.getDefault() != null) return SKIPPED;
            return head((HttpURLConnection) new URL("https://apps.apple.com/").openConnection());
        } catch (IOException | RuntimeException e) {
            return FAILED;
        }
    }

    static int head(HttpURLConnection conn) {
        try {
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setUseCaches(false);
            conn.setAllowUserInteraction(false);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("HEAD");
            int code = conn.getResponseCode();
            return code >= 100 && code <= 599 ? code : FAILED;
        } catch (UnknownHostException e) {
            return DNS;
        } catch (SSLException e) {
            return TLS;
        } catch (SocketTimeoutException e) {
            return TIMEOUT;
        } catch (IOException | RuntimeException e) {
            return FAILED;
        } finally {
            conn.disconnect();
        }
    }

    static String summary(int code) {
        switch (code) {
            case SKIPPED: return "not tested";
            case DNS: return "DNS failed";
            case TLS: return "TLS failed";
            case TIMEOUT: return "timed out";
            default: return code >= 100 && code <= 599 ? "HTTP " + code : "failed";
        }
    }
}
