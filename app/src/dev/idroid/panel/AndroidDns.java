// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.os.Process;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Resolver for ROMs that deny ikernel direct access to dnsproxyd. */
final class AndroidDns {
    private static final int MAX_ADDRESSES = 16;
    private static final ThreadLocal<byte[]> NAME = ThreadLocal.withInitial(() -> new byte[254]);
    private static final ThreadLocal<byte[]> REPLY =
            ThreadLocal.withInitial(() -> new byte[1 + 4 * MAX_ADDRESSES]);
    private static boolean running;

    static synchronized void start(Context context) {
        if (running) return;
        ConnectivityManager manager = context.getApplicationContext().getSystemService(ConnectivityManager.class);
        if (manager == null) return;
        try {
            LocalServerSocket listener = new LocalServerSocket("idroid.dns." + Process.myUid());
            running = true;
            new Thread(() -> serve(listener, manager), "guest-dns").start();
        } catch (IOException e) {
            Log.w("iDroid", "Cannot open Android DNS bridge", e);
        }
    }

    private static void serve(LocalServerSocket listener, ConnectivityManager manager) {
        // Storefronts can resolve several hosts in parallel. A synchronous
        // handoff dropped the ninth lookup even for a short burst.
        ThreadPoolExecutor workers = new ThreadPoolExecutor(8, 8, 30, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(16), task -> new Thread(task, "guest-dns-query"));
        workers.allowCoreThreadTimeOut(true);
        try (LocalServerSocket server = listener) {
            while (true) {
                LocalSocket client = server.accept();
                try {
                    if (client.getPeerCredentials().getUid() == Process.myUid()) {
                        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                        workers.execute(() -> {
                            if (System.nanoTime() < deadline) resolve(client, manager);
                            else close(client);
                        });
                        continue;
                    }
                } catch (IOException | RejectedExecutionException ignored) { }
                close(client);
            }
        } catch (IOException e) {
            Log.w("iDroid", "Android DNS bridge stopped", e);
        } finally {
            workers.shutdown();
            synchronized (AndroidDns.class) { running = false; }
        }
    }

    private static void resolve(LocalSocket client, ConnectivityManager manager) {
        try (LocalSocket socket = client) {
            socket.setSoTimeout(1000);
            InputStream request = socket.getInputStream();
            int length = request.read();
            if (length <= 0 || length > 254) return;
            byte[] name = NAME.get();
            int have = 0;
            while (have < length) {
                int n = request.read(name, have, length - have);
                if (n < 0) return;
                have += n;
            }
            byte[] reply = REPLY.get();
            reply[0] = 0;
            // Resolve on Android's actual default network at dispatch time.
            // A cached Network may have been lost during cellular/VPN handover
            // or when callback registration failed. Keep Private DNS policy.
            Network network = manager.getActiveNetwork();
            if (network != null) {
                try {
                    InetAddress[] answers = network.getAllByName(
                            new String(name, 0, length, StandardCharsets.UTF_8));
                    for (InetAddress answer : answers) {
                        if (!(answer instanceof Inet4Address)) continue;
                        System.arraycopy(answer.getAddress(), 0, reply, 1 + 4 * reply[0], 4);
                        if (++reply[0] == MAX_ADDRESSES) break;
                    }
                } catch (UnknownHostException ignored) { }
            }
            OutputStream output = socket.getOutputStream();
            output.write(reply, 0, 1 + 4 * reply[0]);
        } catch (IOException | SecurityException ignored) { } // The guest may have timed out.
    }

    private static void close(LocalSocket socket) {
        try { socket.close(); } catch (IOException ignored) { }
    }
}
