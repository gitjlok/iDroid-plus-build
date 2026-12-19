// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import javax.net.ssl.SSLHandshakeException;

/** No DNS queries or external requests. The stub captures the exact settings at dispatch. */
public final class StoreProbeTest {
    private static final class Stub extends HttpURLConnection {
        final int response;
        final IOException failure;
        boolean closed;

        Stub(int response, IOException failure) throws IOException {
            super(new URL("https://example.invalid/"));
            this.response = response;
            this.failure = failure;
        }
        @Override public void disconnect() { closed = true; }
        @Override public boolean usingProxy() { return false; }
        @Override public void connect() { throw new AssertionError("network"); }
        @Override public int getResponseCode() throws IOException {
            if (!"HEAD".equals(getRequestMethod()) || getAllowUserInteraction() || getUseCaches()
                    || getInstanceFollowRedirects() || getDoOutput() || getReadTimeout() <= 0
                    || getConnectTimeout() <= 0 || !getRequestProperties().isEmpty())
                throw new AssertionError("unexpected request");
            if (failure != null) throw failure;
            return response;
        }
    }

    private static void check(int response, IOException failure, int expected) throws IOException {
        Stub stub = new Stub(response, failure);
        int got = StoreProbe.head(stub);
        if (!stub.closed || got != expected || StoreProbe.summary(got).contains("PRIVATE"))
            throw new AssertionError("result " + got);
    }

    public static void main(String[] args) throws Exception {
        for (int code : new int[] {200, 204, 301, 302, 403, 429, 503}) check(code, null, code);
        check(-1, null, StoreProbe.FAILED);
        check(999, null, StoreProbe.FAILED);
        check(0, new UnknownHostException("PRIVATE"), StoreProbe.DNS);
        check(0, new SSLHandshakeException("PRIVATE"), StoreProbe.TLS);
        check(0, new SocketTimeoutException("PRIVATE"), StoreProbe.TIMEOUT);
        check(0, new IOException("PRIVATE"), StoreProbe.FAILED);
        System.out.println("Public Store page request and status mapping passed");
    }
}
