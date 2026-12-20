// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.camera2.*;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.hardware.display.DisplayManager;
import android.content.Context;
import android.view.Display;
import android.util.DisplayMetrics;
import android.util.Size;
import android.util.SizeF;
import android.media.Image;
import android.media.ImageReader;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.view.Surface;
import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;
import org.json.JSONException;
import dev.idroid.panel.CameraSelection.Request;

/** Foreground Android endpoint for the guest capture service's camera streams. */
final class CameraLink implements Closeable {
    static final String ENABLED = "iphone_camera_enabled";
    static final String HAS_WIDE = "camera_has_ultra_wide";
    static final String PREFER_WIDE = "iphone_prefer_ultra_wide";
    /** Which lenses iOS sees (a set of inventory names); absent: every lens but the telephoto. */
    static final String LENSES = "iphone_camera_lenses";
    /** The lenses last detected, for Settings before the next preparation. */
    static final String DETECTED_LENSES = "camera_detected_lenses";
    static final int REQUEST = 71;
    private final Activity activity;
    private final HandlerThread thread = new HandlerThread("camera-frames");
    private final Handler handler;
    private final HandlerThread socketThread = new HandlerThread("camera-socket");
    private final Handler sender;
    private static final class Client {
        final LocalSocket socket;
        final boolean front;
        /** The back camera at its widest zoom ratio, the guest's "Back Ultra Wide Camera". */
        final boolean wide;
        /** The telephoto lens: its own camera, or the back camera at its telephoto zoom. */
        final boolean tele;
        // Camera handler only. Each shutter byte needs its own frame on a preview-only stream.
        int pendingPreviewShots;
        boolean asked; // UI thread only, once per guest connection
        // The guest reads the frame sizes once, at the start of its connection: what it was
        // told, as the streams deliver them (before rotation), for every camera opened after.
        String sentCameraId;
        Size sentPreview, sentStill;
        volatile boolean ready;
        Client(LocalSocket socket, boolean front, boolean wide, boolean tele) {
            this.socket = socket;
            this.front = front;
            this.wide = wide;
            this.tele = tele;
        }
        int mode() { return front ? 7 : (wide ? 6 : (tele ? 9 : 5)); }
    }

    /** The Camera2 source and zoom a guest mode asks for. */
    private static final class Lens {
        final Source source;
        final Float zoom;
        Lens(Source source, Float zoom) {
            this.source = source;
            this.zoom = zoom;
        }
    }

    /**
     * One open rear or front camera. Rear sessions are kept streaming while another rear lens
     * is shown, so a switch only moves the frame route instead of reopening Camera2.
     */
    private final class LinkSession {
        final Source source;
        CameraDevice camera;
        ImageReader reader;
        ImageReader stillReader;
        CameraCaptureSession session;
        Integer cameraRotation;
        Float zoomRatio;
        int copyRotation;
        int generation;
        boolean configured;
        Client pending;
        LinkSession(Source source) {
            this.source = source;
            this.zoomRatio = source.zoom;
        }
    }

    private final File path;
    private LocalSocket bound;
    private LocalServerSocket listener;
    private volatile Client current;
    private final List<LocalSocket> encoders = new ArrayList<>();
    private volatile boolean closed;
    private volatile boolean paused;
    private volatile boolean requestingPermission; // UI thread / peer thread
    /** Android's camera went from under an open stream: open it again on the next resume. */
    private volatile boolean lost;
    private final java.util.Map<String, LinkSession> sessions = new java.util.HashMap<>();
    private final java.util.Map<Integer, Lens> modeLenses = new java.util.HashMap<>();
    private volatile LinkSession active;
    private final Runnable releaseWarm = () -> {
        if (current == null) releaseSessions();
    };
    /** Timed retries, and hardware errors, since the last frame or resume. */
    private volatile int retries, errors;
    private static final int LIMIT = 5;
    private final Runnable retry = this::recover;
    private final TorchLink.CameraTorch torch = this::setTorch;
    private boolean torchOn; // Camera handler only
    private final CameraManager.AvailabilityCallback availability = new CameraManager.AvailabilityCallback() {
        // Any camera: with no concurrent cameras, letting another one go frees ours too.
        @Override public void onCameraAvailable(String id) { recover(); }
        @Override public void onCameraAccessPrioritiesChanged() { recover(); }
    };
    /** The name the guest's ultrawide lens has in the capabilities and the D27 profile. */
    static final String ULTRA_WIDE = "Back Ultra Wide Camera";
    /** The name the guest's telephoto lens has in the capabilities and the D27 profile. */
    static final String TELEPHOTO = "Back Telephoto Camera";
    static final String BACK = "Back Camera";
    static final String FRONT = "Front Camera";
    /** The order the lens settings present, and the only inventory names the guest knows. */
    static final String[] LENS_ORDER = {BACK, FRONT, ULTRA_WIDE, TELEPHOTO};
    /**
     * A rear camera's horizontal field of view in degrees that separates a dedicated ultra
     * wide sensor (at or above {@link #ULTRA_WIDE_FOV}) or telephoto sensor (at or below
     * {@link #TELEPHOTO_FOV}) from the ordinary wide camera between them.
     */
    static final double ULTRA_WIDE_FOV = 85, TELEPHOTO_FOV = 45;

    CameraLink(Activity activity) throws IOException {
        this.activity = activity;
        path = new File(Kernel.home(activity), "camera.sock");  // beside the root: where ikernel looks
        path.delete();
        bound = new LocalSocket(LocalSocket.SOCKET_STREAM);
        bound.bind(new LocalSocketAddress(path.toString(), LocalSocketAddress.Namespace.FILESYSTEM));
        listener = new LocalServerSocket(bound.getFileDescriptor());
        thread.start();
        handler = new Handler(thread.getLooper());
        CameraManager manager = activity.getSystemService(CameraManager.class);
        if (manager != null) manager.registerAvailabilityCallback(availability, handler);
        socketThread.start();
        sender = new Handler(socketThread.getLooper());
        new Thread(this::serve, "camera-link").start();
    }

    private void serve() {
        while (!closed) {
            try {
                LocalSocket peer = listener.accept();
                if (closed) {
                    try { peer.close(); } catch (IOException ignored) {}
                    break;
                }
                new Thread(() -> handleClient(peer), "camera-peer").start();
            } catch (IOException e) {
                if (!closed) Log.w("iDroidCamera", "Capture listener closed", e);
            }
        }
    }

    private void handleClient(LocalSocket peer) {
        Client client = null;
        try (LocalSocket socket = peer) {
            if (socket.getPeerCredentials().getUid() != android.os.Process.myUid()) return;
            socket.setSoTimeout(5000);
            InputStream in = new LocalSocketInput(socket.getInputStream());
            int mode = in.read();
            if (mode == 8) {
                synchronized (this) {
                    if (closed) return;
                    encoders.add(socket);
                }
                try { VideoEncoderLink.serve(socket); }
                finally {
                    synchronized (this) { encoders.remove(socket); }
                }
                return;
            }
            if (mode != 5 && mode != 6 && mode != 7 && mode != 9) return;
            socket.setSoTimeout(0);
            client = new Client(socket, mode == 7, mode == 6, mode == 9);
            Client previous;
            synchronized (this) {
                if (closed) return;
                previous = current;
                current = client;
            }
            if (previous != null) {
                // Keep the rear camera warm across the short gap while the guest reconnects.
                handler.removeCallbacks(releaseWarm);
                disconnect(previous.socket);
            }
            handler.removeCallbacks(releaseWarm);
            Client active = client;
            startWhenAllowed(active);
            while (in.read() == 1)
                handler.post(() -> captureStill(active));
        } catch (IOException e) {
            if (!closed) Log.w("iDroidCamera", "Capture connection closed", e);
        } finally {
            if (client != null) {
                Client finishing = client;
                boolean wasCurrent;
                synchronized (this) {
                    wasCurrent = (current == finishing);
                    if (wasCurrent) current = null;
                }
                if (wasCurrent) Log.i("iDroidCamera", "stream ended" + (paused ? " while away" : ""));
                if (wasCurrent) handler.postDelayed(releaseWarm, 2000);
            }
        }
    }

    private void startWhenAllowed(Client client) {
        if (closed || paused || current != client || requestingPermission) return;
        if (granted()) {
            handler.post(() -> open(client));
            return;
        }
        final Client requested = client;
        activity.runOnUiThread(() -> {
            if (closed || paused || current != requested || requestingPermission || requested.asked)
                return;
            requested.asked = true;
            requestingPermission = true;
            activity.requestPermissions(new String[]{Manifest.permission.CAMERA}, REQUEST);
        });
    }

    private boolean granted() {
        return activity.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
    }

    void permissionResult(boolean allowed) {
        requestingPermission = false;
        Client client = current;
        if (closed || client == null) return;
        client.asked = true;
        if (allowed) handler.post(() -> open(client));
        // A denial must not cut the guest socket. The user can grant access in Android
        // settings and return to the same preview without relaunching Camera.
        else if (!paused) android.widget.Toast.makeText(activity, R.string.camera_permission_off,
                android.widget.Toast.LENGTH_LONG).show();
    }

    private void open(Client client) {
        if (closed || paused || current != client || !granted()) return;
        lost = false;
        retries = errors = 0;
        handler.removeCallbacks(retry);
        handler.removeCallbacks(releaseWarm);
        CameraManager manager = activity.getSystemService(CameraManager.class);
        if (manager == null) { disconnect(client.socket); return; }
        try {
            Lens lens = modeLenses.get(client.mode());
            if (lens == null || !sessions.containsKey(lens.source.id)) {
                lens = lensFor(client.mode(), client.sentCameraId, manager);
                if (lens != null) modeLenses.put(client.mode(), lens);
            }
            if (lens == null) { disconnect(client.socket); return; }
            if (client.front) {
                // The guest only needs the rear cameras warm. Front keeps its normal open path.
                releaseSessions();
                createSession(lens, client, manager);
                return;
            }
            for (LinkSession s : new ArrayList<>(sessions.values()))
                if (s.source.front) releaseSession(s);
            LinkSession s = sessions.get(lens.source.id);
            if (s == null) {
                createSession(lens, client, manager);
                return;
            }
            s.pending = client;
            s.zoomRatio = lens.zoom;
            if (s.configured) activate(client, s);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.w("iDroidCamera", "Cannot open requested camera", e);
            if (e instanceof CameraAccessException) {  // in use elsewhere, for now
                lose();
                return;
            }
        }
        disconnect(client.socket);
    }

    /** The Camera2 source and zoom the guest's mode byte asks for. */
    private Lens lensFor(int mode, String fixedId, CameraManager manager)
            throws CameraAccessException {
        Request request;
        if (mode == 7) request = Request.FRONT;
        else if (mode == 9) request = Request.TELEPHOTO;
        else if (mode == 6) request = Request.WIDE;
        else {
            boolean preferWide = Device.current(activity) == Device.PHONE
                    && ultraWideEnabled(activity)
                    && activity.getSharedPreferences("panel", Context.MODE_PRIVATE)
                            .getBoolean(PREFER_WIDE, false);
            request = preferWide ? Request.PREFER_WIDE : backRequest(activity);
        }
        Source source = sources(activity, manager, request, fixedId).selected();
        Float zoom = null;
        if (source == null && request == Request.TELEPHOTO) {
            // The inventory's synthetic 2x tele stop: use the main camera at 2x, not the
            // logical rear camera, because its 0.6x path returns no frames on this phone.
            source = sources(activity, manager, Request.BACK, fixedId).selected();
            if (source != null) zoom = 2.0f;
        } else if (source != null && !source.front) {
            zoom = source.zoom;
        }
        return source == null ? null : new Lens(source, zoom);
    }

    private LinkSession createSession(Lens lens, Client pending, CameraManager manager) {
        final LinkSession s = new LinkSession(lens.source);
        s.pending = pending;
        s.zoomRatio = lens.zoom;
        sessions.put(lens.source.id, s);
        final int opened = ++s.generation;
        final String id = lens.source.id;
        CameraCharacteristics info = lens.source.info;
        Integer mount = info.get(CameraCharacteristics.SENSOR_ORIENTATION);
        int degrees = mount == null ? 0 : (mount + 270) % 360;
        Integer rotation = scalerRotation(info, degrees);
        int softwareRotation = rotation != null && rotation != CaptureRequest.SCALER_ROTATE_AND_CROP_NONE
                ? 0 : degrees;
        try {
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
                    if (opened != s.generation || sessions.get(id) != s || closed || paused) {
                        device.close();
                        return;
                    }
                    s.camera = device;
                    s.cameraRotation = rotation;
                    s.copyRotation = softwareRotation;
                    startPreview(s);
                }
                @Override public void onDisconnected(CameraDevice device) {
                    if (opened != s.generation) { device.close(); return; }
                    Log.w("iDroidCamera", "Android took camera " + id + " away");
                    sessionLost(s, id, 0);
                }
                @Override public void onError(CameraDevice device, int error) {
                    if (opened != s.generation) { device.close(); return; }
                    Log.w("iDroidCamera", "Camera " + id + " error " + error);
                    sessionLost(s, id, error);
                }
            }, handler);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            sessions.remove(id);
            s.generation++;
            Log.w("iDroidCamera", "Cannot open camera " + id, e);
            if (pending != null) {
                if (e instanceof CameraAccessException) lose();
                else disconnect(pending.socket);
            }
        }
        return s;
    }

    /** A session ended underneath us: current one retries, an extra warm one is dropped. */
    private void sessionLost(LinkSession s, String id, int error) {
        boolean currentSession = (s == active && current != null)
                || (s.pending != null && s.pending == current);
        releaseSession(s);
        if (currentSession) {
            if (error == CameraDevice.StateCallback.ERROR_CAMERA_DEVICE
                    || error == CameraDevice.StateCallback.ERROR_CAMERA_SERVICE) errors++;
            lose();
        } else {
            Log.i("iDroidCamera", "Warm camera " + id + " ended");
        }
    }

    private void activate(Client client, LinkSession s) {
        if (closed || paused || current != client || s.camera == null || s.session == null) return;
        try {
            s.session.setRepeatingRequest(
                    request(s, CameraDevice.TEMPLATE_PREVIEW, s.reader.getSurface()), null, handler);
        } catch (CameraAccessException | IllegalStateException e) {
            lose();
            return;
        }
        if (!client.ready) {
            try {
                writeHeader(client, s);
            } catch (IOException e) {
                disconnect(client.socket);
                return;
            }
        }
        LinkSession old = active;
        active = s;
        if (old != s) {
            if (torchOn && old != null && old.session != null) {
                // A prewarmed camera stays streaming; take the torch off the one we left.
                torchOn = false;
                try {
                    old.session.setRepeatingRequest(
                            request(old, CameraDevice.TEMPLATE_PREVIEW, old.reader.getSurface()),
                            null, handler);
                } catch (CameraAccessException | IllegalStateException ignored) {}
            }
            TorchLink.cameraClosed(torch);
            TorchLink.cameraStreaming(s.camera.getId(), torch);
        }
        s.pending = null;
        Log.i("iDroidCamera", "Camera2 " + s.camera.getId() + " active "
                + s.reader.getWidth() + "x" + s.reader.getHeight()
                + (s.zoomRatio == null ? "" : " zoom " + s.zoomRatio));
        if (!client.front) prewarmRear(s);
    }

    private void writeHeader(Client client, LinkSession s) throws IOException {
        ImageReader still = s.stillReader != null ? s.stillReader : s.reader;
        boolean swap = s.copyRotation == 90 || s.copyRotation == 270;
        ByteBuffer dimensions = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        for (ImageReader src : new ImageReader[]{s.reader, still})
            dimensions.putInt(swap ? src.getHeight() : src.getWidth())
                    .putInt(swap ? src.getWidth() : src.getHeight());
        client.socket.getOutputStream().write(dimensions.array());
        client.sentCameraId = s.camera.getId();
        client.sentPreview = new Size(s.reader.getWidth(), s.reader.getHeight());
        client.sentStill = new Size(still.getWidth(), still.getHeight());
        client.ready = true;
    }

    /** Open the other rear cameras now, while the guest is on one, for an instant switch. */
    private void prewarmRear(LinkSession currentSession) {
        Client client = current;
        if (closed || paused || client == null || client.front) return;
        CameraManager manager = activity.getSystemService(CameraManager.class);
        if (manager == null) return;
        try {
            boolean ultra = ultraWideEnabled(activity);
            java.util.Set<String> detected = activity.getSharedPreferences(
                    "panel", Context.MODE_PRIVATE).getStringSet(DETECTED_LENSES,
                    java.util.Collections.emptySet());
            java.util.Set<String> selectedLenses = enabledLenses(activity, detected);
            boolean teleKnown = false, tele = false;
            for (int mode : new int[]{5, 6, 9}) {
                if (mode == 6 && !ultra) continue;
                Lens cached = modeLenses.get(mode);
                if (cached != null && sessions.containsKey(cached.source.id)) continue;
                if (mode == 9 && !teleKnown) {
                    Source realTele = sources(activity, manager, Request.TELEPHOTO, null).selected();
                    tele = selectedLenses.contains(TELEPHOTO) || (realTele == null && ultra);
                    teleKnown = true;
                }
                if (mode == 9 && !tele) continue;
                Lens lens = lensFor(mode, null, manager);
                if (lens == null) continue;
                modeLenses.put(mode, lens);
                if (sessions.containsKey(lens.source.id)) continue;
                createSession(lens, null, manager);
            }
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.w("iDroidCamera", "Cannot prewarm rear cameras", e);
        }
    }

    private static Size[] yuvSizes(CameraCharacteristics info) {
        StreamConfigurationMap map = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        return map == null ? null : map.getOutputSizes(ImageFormat.YUV_420_888);
    }

    private static Size previewSize(Context context, Size[] sizes) {
        int w = 0, h = 0;
        DisplayManager dm = context.getSystemService(DisplayManager.class);
        Display display = dm == null ? null : dm.getDisplay(Display.DEFAULT_DISPLAY);
        if (display != null) {
            Display.Mode mode = display.getMode();
            w = mode.getPhysicalWidth();
            h = mode.getPhysicalHeight();
        }
        if (w <= 0 || h <= 0) {
            DisplayMetrics metrics = context.getResources().getDisplayMetrics();
            w = metrics.widthPixels;
            h = metrics.heightPixels;
        }
        if (w <= 0 || h <= 0) {
            w = 1920;
            h = 1080;
        }
        // Camera2 PREVIEW is bounded by the display and 1080p when paired with maximum YUV.
        return selectSize(sizes, Math.min(1920, Math.max(w, h)),
                          Math.min(1080, Math.min(w, h)));
    }

    private static boolean constrainedMemory(Context context) {
        ActivityManager am = context.getSystemService(ActivityManager.class);
        if (am == null) return false;
        ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
        am.getMemoryInfo(info);
        // 8 GB phones expose ~7.3–7.8 GiB totalMem; 12 GB+ phones expose >10.5 GiB.
        return info.totalMem > 0 && info.totalMem <= 9L * 1024 * 1024 * 1024;
    }

    private static Size stillSize(Context context, CameraCharacteristics info, Size[] sizes) {
        // On 8 GB devices, pairing a 12 MP YUV_420_888 burst stream with preview causes
        // Android's camera HAL (DMA-BUF/ISP rings), ImageReader, and guest pixel-buffer
        // pools to spike hundreds of megabytes and trigger Android LMK seconds after
        // opening Camera. Reuse the preview stream for stills on 8 GB phones, falling
        // back to the smallest valid YUV size if no preview size fits the display.
        if (constrainedMemory(context)) {
            Size preview = previewSize(context, sizes);
            if (preview != null) return preview;
            return selectSmallestSize(sizes, 4096, 3072);
        }
        int[] caps = info.get(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES);
        if (caps != null) {
            for (int cap : caps)
                if (cap == CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES_BURST_CAPTURE)
                    return selectSize(sizes, 4096, 3072);
        }
        return previewSize(context, sizes);
    }

    static Size selectSmallestSize(Size[] sizes, int maxLongSide, int maxShortSide) {
        Size best = null;
        long bestArea = Long.MAX_VALUE;
        for (Size size : sizes) {
            int w = size.getWidth(), h = size.getHeight();
            long longSide = Math.max(w, h), shortSide = Math.min(w, h);
            if (((w | h) & 1) != 0 || longSide > maxLongSide || shortSide > maxShortSide) continue;
            long area = (long) w * h;
            if (area < bestArea) {
                best = size;
                bestArea = area;
            }
        }
        return best;
    }

    // Prefer pixels that survive the guest sensor's 4:3 crop within the stream's budget.
    static Size selectSize(Size[] sizes, int maxLongSide, int maxShortSide) {
        Size best = null;
        long bestUsable = 0, bestArea = Long.MAX_VALUE;
        for (Size size : sizes) {
            int w = size.getWidth(), h = size.getHeight();
            long area = (long) w * h;
            long longSide = Math.max(w, h), shortSide = Math.min(w, h);
            if (((w | h) & 1) != 0 || longSide > maxLongSide || shortSide > maxShortSide) continue;
            long usable = Math.min(longSide, shortSide * 4 / 3) * Math.min(shortSide, longSide * 3 / 4);
            if (usable > bestUsable || (usable == bestUsable && area < bestArea)) {
                best = size;
                bestUsable = usable;
                bestArea = area;
            }
        }
        return best;
    }

    /**
     * The lowest CONTROL_ZOOM_RATIO of a camera whose range goes below 1x (a logical camera that
     * switches to its ultrawide lens there, as the S24 Ultra's back camera does at 0.6x), or null.
     */
    static Float widestZoom(CameraCharacteristics info) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null;
        android.util.Range<Float> range = info.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
        if (range == null || range.getLower() == null || range.getLower() >= 0.95f) return null;
        return range.getLower();
    }

    /** A camera's horizontal field of view in degrees from sensor width and focal length,
     *  or NaN where Camera2 names neither. */
    static double horizontalFov(CameraCharacteristics info) {
        SizeF physical = info.get(CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE);
        float[] focal = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
        if (physical == null || physical.getWidth() <= 0 || focal == null || focal.length == 0 || focal[0] <= 0)
            return Double.NaN;
        return Math.toDegrees(2 * Math.atan(physical.getWidth() / (2 * focal[0])));
    }

    private static float focalOf(CameraCharacteristics info) {
        float[] focal = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
        return focal != null && focal.length > 0 && focal[0] > 0 ? focal[0] : 0;
    }

    /**
     * The CONTROL_ZOOM_RATIO that reaches a longer physical camera behind this one (its
     * telephoto sensor), clamped to the camera's own range so the crop stays inside it, or
     * null where there is none. CONTROL_ZOOM_RATIO needs API 30: below it the ratio cannot
     * be set, so a logical camera's telephoto lens is not reachable.
     */
    static Float teleZoom(CameraManager manager, CameraCharacteristics info) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null;
        float own = focalOf(info);
        if (own <= 0) return null;
        float longest = 0;
        for (String id : info.getPhysicalCameraIds()) {
            try {
                float[] f = manager.getCameraCharacteristics(id)
                        .get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                if (f != null && f.length > 0 && f[0] > own * 1.5f && f[0] > longest) longest = f[0];
            } catch (CameraAccessException | IllegalArgumentException e) {
                // not readable: not this one
            }
        }
        if (longest == 0) return null;
        float ratio = longest / own;
        android.util.Range<Float> range = info.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
        if (range != null && range.getUpper() != null) ratio = Math.min(ratio, range.getUpper());
        return Math.max(1f, ratio);
    }

    /**
     * The lenses a rear camera serves (bitmask): its own field of view says whether it is a
     * dedicated ultra wide (at or above {@link #ULTRA_WIDE_FOV} degrees) or telephoto (at or
     * below {@link #TELEPHOTO_FOV}) sensor — the ordinary wide camera sits between them —
     * while a logical camera reaching below 1x also serves the ultra wide lens at its widest
     * zoom, and a longer physical camera behind it adds the telephoto lens at its zoom ratio.
     * A camera whose field of view is unknown keeps the back role: the safe default of the
     * first rear camera.
     */
    static int rearRoles(double fov, Float zoomWide, Float teleZoom) {
        boolean known = fov == fov;  // NaN is not equal to itself
        boolean wide = zoomWide != null || (known && fov >= ULTRA_WIDE_FOV);
        boolean tele = (known && fov <= TELEPHOTO_FOV) || teleZoom != null;
        boolean back = !(known && fov >= ULTRA_WIDE_FOV && zoomWide == null)
                && !(known && fov <= TELEPHOTO_FOV);
        return (back ? ROLE_BACK : 0) | (wide ? ROLE_WIDE : 0) | (tele ? ROLE_TELE : 0);
    }

    /**
     * Where no field of view told the dedicated lenses apart (no sensor size), the focal
     * lengths of the ordinary rear cameras still can: adjacent cameras whose focal lengths
     * differ by at most 0.65 have the shorter one as the ultra wide, and below 0.45 the
     * longer one is the telephoto. A 2x telephoto and a 0.5x ultra wide both land near 0.5
     * and this may name the wrong lens — the field of view decides whenever the camera
     * reports its sensor.
     */
    private static void guessRoles(List<Source> rears, int[] roles) {
        List<Integer> plain = new ArrayList<>();
        for (int i = 0; i < rears.size(); i++)
            if (roles[i] == ROLE_BACK && focalOf(rears.get(i).info) > 0) plain.add(i);
        if (plain.size() < 2) return;
        plain.sort((a, b) -> Float.compare(focalOf(rears.get(a).info), focalOf(rears.get(b).info)));
        for (int p = 0; p + 1 < plain.size(); p++) {
            int shorter = plain.get(p), longer = plain.get(p + 1);
            float ratio = focalOf(rears.get(shorter).info) / focalOf(rears.get(longer).info);
            if (ratio < 0.45f) {
                if (roles[longer] == ROLE_BACK) roles[longer] = ROLE_TELE;
            } else if (ratio <= 0.65f) {
                if (roles[shorter] == ROLE_BACK) roles[shorter] = ROLE_WIDE;
            }
        }
    }

    /** Rear-camera roles (bitmask) a camera can serve. */
    private static final int ROLE_BACK = 1, ROLE_WIDE = 2, ROLE_TELE = 4;

    private static final class Source {
        final String id;
        final CameraCharacteristics info;
        final Size[] sizes;
        final Size still;
        final Float zoom;
        final boolean front;

        Source(String id, CameraCharacteristics info, Size[] sizes, Size still, Float zoom, boolean front) {
            this.id = id;
            this.info = info;
            this.sizes = sizes;
            this.still = still;
            this.zoom = zoom;
            this.front = front;
        }
    }

    private static final java.util.Map<String, Boolean> HIDDEN_OPENABLE =
            new java.util.HashMap<>();
    private static final Handler PROBE_HANDLER =
            new Handler(android.os.Looper.getMainLooper());

    // Use the same selection for fwprep's inventory and the live stream. At open, stop
    // on the requested lens. Keep the first rear source as fallback for a stale preference.
    private static CameraSelection<Source> sources(Context context, CameraManager manager,
            Request request, String fixedId) throws CameraAccessException {
        CameraSelection<Source> cameras = new CameraSelection<>(request);
        Source front = null;
        List<Source> rears = new ArrayList<>();
        List<String> official = engineIds(manager);
        List<String> ids = new ArrayList<>();
        if (fixedId != null) {
            ids.add(fixedId);
        } else {
            ids.addAll(official);
            // Some vendors hide auxiliary cameras from getCameraIdList while the camera service
            // still answers for their small numeric IDs (the same IDs GCam's manual lens picker
            // asks users for). Probe only when a lens may be missing; a listed camera always
            // wins over the same ID found here.
            if (request != Request.BACK && request != Request.FRONT) {
                for (int n = 0; n < 64; n++) {
                    String id = Integer.toString(n);
                    if (!official.contains(id)) ids.add(id);
                }
            }
        }
        for (String id : ids) {
            // A resumed connection cannot renegotiate sizes if a preference changed while away.
            Source source = readSource(context, manager, id, request, !official.contains(id));
            if (source == null) continue;
            if (source.front) {
                if (front == null) front = source;
            } else {
                rears.add(source);
            }
        }
        int[] roles = new int[rears.size()];
        for (int i = 0; i < rears.size(); i++) {
            Source rear = rears.get(i);
            roles[i] = rearRoles(horizontalFov(rear.info), widestZoom(rear.info),
                    teleZoom(manager, rear.info));
            if (request == Request.INVENTORY)
                Log.i("iDroidCamera", "camera " + rear.id + " roles=" + roles[i]);
        }
        guessRoles(rears, roles);
        if (front != null && cameras.needs(true, false, false, false))
            cameras.add(front, true, false, false, false);
        // Prefer a dedicated lens for a role over a logical camera that merely offers it at a
        // zoom ratio. On phones whose camera list has a main camera, a composite back+wide
        // camera and a dedicated wide camera, keep the real ultra-wide id for widest instead
        // of asking the composite camera to zoom to it.
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < rears.size(); i++) order.add(i);
        // The guest profile keeps the vendor's logical widest-zoom description for the 0.5x
        // lens, because iOS Camera expects that combination. Live requests use the dedicated
        // wide source below so they do not open the logical camera at 0.6x, which goes black on
        // this vivo. The profile and the live source are deliberately separate.
        if (request != Request.INVENTORY)
            order.sort((a, b) -> Integer.compare(Integer.bitCount(roles[a]), Integer.bitCount(roles[b])));
        for (int i : order) {
            boolean back = (roles[i] & ROLE_BACK) != 0, wide = (roles[i] & ROLE_WIDE) != 0,
                    tele = (roles[i] & ROLE_TELE) != 0;
            if (cameras.needs(false, back, wide, tele))
                cameras.add(rears.get(i), false, back, wide, tele);
            if (cameras.complete()) break;
        }
        // Odd hardware classified no ordinary rear camera: the first rear one still opens,
        // the selection before roles existed (a stale preference must not disconnect).
        if (cameras.back == null && !rears.isEmpty() &&
                (request == Request.BACK || request == Request.PREFER_WIDE))
            cameras.back = rears.get(0);
        return cameras;
    }

    private static List<String> engineIds(CameraManager manager) throws CameraAccessException {
        try {
            return java.util.Arrays.asList(manager.getCameraIdList());
        } catch (IllegalArgumentException e) {
            throw new CameraAccessException(CameraAccessException.CAMERA_ERROR, "camera list",
                    e);
        }
    }

    private static Source readSource(Context context, CameraManager manager, String id,
            Request request, boolean hidden) {
        CameraCharacteristics info;
        try {
            info = manager.getCameraCharacteristics(id);
        } catch (CameraAccessException | IllegalArgumentException | SecurityException e) {
            // IDs can disappear, be a non-openable physical, or be blocked by the vendor.
            return null;
        }
        Integer facing = info.get(CameraCharacteristics.LENS_FACING);
        if (facing == null || (facing != CameraCharacteristics.LENS_FACING_FRONT &&
                              facing != CameraCharacteristics.LENS_FACING_BACK)) return null;
        if (request == Request.INVENTORY) {
            android.util.Range<Float> range =
                    info.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
            String physical = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? info.getPhysicalCameraIds().toString() : "?";
            Log.i("iDroidCamera", "camera " + id + " facing=" + facing
                    + " fov=" + horizontalFov(info) + " zoom=" + range + " physical=" + physical);
        }
        Size[] sizes = yuvSizes(info);
        if (sizes == null) return null;
        Size still = stillSize(context, info, sizes);
        if (still == null) return null;
        if (hidden && !openable(manager, id)) {
            Log.i("iDroidCamera", "hidden camera " + id + " is not openable");
            return null;
        }
        boolean front = facing == CameraCharacteristics.LENS_FACING_FRONT;
        Float zoom;
        if (front) zoom = null;
        else if (request == Request.TELEPHOTO) zoom = teleZoom(manager, info);
        else if (request == Request.BACK || request == Request.FRONT) zoom = null;
        else zoom = widestZoom(info);  // the inventory's wide lens scales its focal by this
        return new Source(id, info, sizes, still, zoom, front);
    }

    /**
     * A hidden ID that the camera service knows but does not list may still open; some vendors
     * keep only the logical camera listed and need this for an auxiliary lens. Opening it for a
     * moment also filters IDs that the vendor rejects, so iOS is never offered a black stream.
     */
    private static boolean openable(CameraManager manager, String id) {
        Boolean known = HIDDEN_OPENABLE.get(id);
        if (known != null) return known;
        final CountDownLatch done = new CountDownLatch(1);
        final CameraDevice[] opened = new CameraDevice[1];
        boolean ok = false;
        try {
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
                    synchronized (opened) {
                        opened[0] = device;
                    }
                    done.countDown();
                }
                @Override public void onDisconnected(CameraDevice device) {
                    device.close();
                    done.countDown();
                }
                @Override public void onError(CameraDevice device, int error) {
                    device.close();
                    done.countDown();
                }
            }, PROBE_HANDLER);
            ok = done.await(1, TimeUnit.SECONDS);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.i("iDroidCamera", "hidden camera " + id + " rejected: " + e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        CameraDevice device;
        synchronized (opened) {
            device = opened[0];
        }
        if (device != null) device.close();
        boolean result = ok && device != null;
        HIDDEN_OPENABLE.put(id, result);
        return result;
    }

    /**
     * Proves the first frame arrives, not just that openCamera accepts the id. A vendor may allow
     * an auxiliary id to open and still refuse a YUV stream; such a lens must not be advertised to
     * iOS because its preview switch would revert to the back camera.
     */
    private static boolean frames(Context context, CameraManager manager, String id,
            CameraCharacteristics info) {
        return frames(context, manager, id, info, null);
    }

    private static boolean frames(Context context, CameraManager manager, String id,
            CameraCharacteristics info, Float zoom) {
        Size[] sizes = yuvSizes(info);
        Size preview = sizes == null ? null : previewSize(context, sizes);
        if (preview == null) return false;
        final CountDownLatch opened = new CountDownLatch(1);
        final CountDownLatch configured = new CountDownLatch(1);
        final CountDownLatch frame = new CountDownLatch(1);
        final CameraDevice[] deviceRef = new CameraDevice[1];
        ImageReader reader = null;
        CameraCaptureSession session = null;
        try {
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice device) {
                    synchronized (deviceRef) {
                        deviceRef[0] = device;
                    }
                    opened.countDown();
                }
                @Override public void onDisconnected(CameraDevice device) {
                    device.close();
                    opened.countDown();
                }
                @Override public void onError(CameraDevice device, int error) {
                    device.close();
                    opened.countDown();
                }
            }, PROBE_HANDLER);
            if (!opened.await(2, TimeUnit.SECONDS)) return false;
            CameraDevice device;
            synchronized (deviceRef) {
                device = deviceRef[0];
            }
            if (device == null) return false;
            reader = ImageReader.newInstance(preview.getWidth(), preview.getHeight(),
                    ImageFormat.YUV_420_888, 2);
            final ImageReader frameReader = reader;
            reader.setOnImageAvailableListener(r -> {
                Image image = null;
                try {
                    image = r.acquireLatestImage();
                } catch (RuntimeException ignored) {
                    // Closing the device can race the queued image.
                }
                if (image != null) image.close();
                frame.countDown();
            }, PROBE_HANDLER);
            final CameraCaptureSession[] sessionRef = new CameraCaptureSession[1];
            device.createCaptureSession(java.util.Collections.singletonList(frameReader.getSurface()),
                    new CameraCaptureSession.StateCallback() {
                        @Override public void onConfigured(CameraCaptureSession ready) {
                            sessionRef[0] = ready;
                            try {
                                CaptureRequest.Builder builder =
                                        device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                                builder.addTarget(frameReader.getSurface());
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && zoom != null)
                                    builder.set(CaptureRequest.CONTROL_ZOOM_RATIO, zoom);
                                ready.setRepeatingRequest(builder.build(), null, PROBE_HANDLER);
                            } catch (CameraAccessException | IllegalStateException |
                                     IllegalArgumentException e) {
                                Log.i("iDroidCamera", "frame probe " + id + " rejected: " + e);
                            }
                            configured.countDown();
                        }
                        @Override public void onConfigureFailed(CameraCaptureSession failed) {
                            configured.countDown();
                        }
                    }, PROBE_HANDLER);
            boolean ok = configured.await(2, TimeUnit.SECONDS)
                    && frame.await(2, TimeUnit.SECONDS);
            synchronized (sessionRef) {
                session = sessionRef[0];
            }
            return ok;
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.i("iDroidCamera", "frame probe " + id + " failed: " + e);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            if (session != null) session.close();
            if (reader != null) reader.close();
            CameraDevice device;
            synchronized (deviceRef) {
                device = deviceRef[0];
            }
            if (device != null) device.close();
        }
    }

    static JSONObject capabilities(Context context) throws CameraAccessException, JSONException {
        return capabilities(context, false);
    }

    static JSONObject capabilities(Context context, boolean noUltraWide) throws CameraAccessException, JSONException {
        CameraManager manager = context.getSystemService(CameraManager.class);
        JSONObject lenses = new JSONObject();
        if (manager == null) return lenses;
        CameraSelection<Source> cameras = sources(context, manager, Request.INVENTORY, null);
        if (cameras.front != null) lenses.put(FRONT, lens(cameras.front));
        if (cameras.back != null) {
            JSONObject back = lens(cameras.back);
            back.put("DisplayZoom", 1.0);
            lenses.put(BACK, back);
        }
        if (!noUltraWide && cameras.wide != null) {
            JSONObject wide;
            if (cameras.wide.zoom != null) {
                CameraCharacteristics info = cameras.wide.info;
                Size still = cameras.wide.still;
                float[] focal = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                Float zoom = cameras.wide.zoom;
                // The logical camera's stream at its widest zoom: its size, and a focal length
                // scaled by the ratio. Aperture, pixel size and focus are the ultra wide sensor's
                // own where Camera2 names it (the widest of the physical cameras), else left out
                // rather than taken from the wide lens.
                wide = new JSONObject();
                wide.put("width", still.getWidth()).put("height", still.getHeight());
                if (focal != null && focal.length > 0) wide.put("FocalLength", focal[0] * zoom);
                // iPhone Camera names its ultra wide stop 0.5x. The guest's CameraUI takes
                // this display factor literally; keep the profile's 0.6 optical ratio for
                // the lens, but show Apple's familiar 0.5x label.
                wide.put("DisplayZoom", 0.5);
                CameraCharacteristics ultra = widestPhysical(manager, info);
                if (ultra != null) {
                    float[] uApertures = ultra.get(CameraCharacteristics.LENS_INFO_AVAILABLE_APERTURES);
                    SizeF uPhysical = ultra.get(CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE);
                    Size uPixels = ultra.get(CameraCharacteristics.SENSOR_INFO_PIXEL_ARRAY_SIZE);
                    Float uFocus = ultra.get(CameraCharacteristics.LENS_INFO_MINIMUM_FOCUS_DISTANCE);
                    if (uPhysical != null && uPixels != null && uPixels.getWidth() > 0)
                        wide.put("PixelSize", 1000.0 * uPhysical.getWidth() / uPixels.getWidth());
                    if (uApertures != null && uApertures.length > 0)
                        wide.put("LensFNumber", uApertures[0]);
                    if (uFocus != null) wide.put("hasAutoFocus", uFocus > 0);
                }
            } else {
                // A dedicated ultra wide camera id: its own sensor's geometry and optics.
                wide = lens(cameras.wide);
                wide.put("DisplayZoom", 0.5);
                // The iPhone camera decides whether a rear device is its 0.5x ultra wide from
                // the reported focal length and still size relative to the ordinary back
                // camera. This phone's dedicated sensor reports 1.66mm against 5.56mm (0.3x)
                // and only 2560x1920, which made iOS omit the 0.5x control; the profile's
                // logical 0.6x lens has always shown it. Keep the dedicated sensor's actual
                // stream but advertise the familiar 0.6x focal and photo dimensions.
                if (cameras.back != null) {
                    float[] backFocal = cameras.back.info.get(
                            CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                    Size backStill = cameras.back.still;
                    wide.put("width", backStill.getWidth()).put("height", backStill.getHeight());
                    if (backFocal != null && backFocal.length > 0)
                        wide.put("FocalLength", backFocal[0] * 0.6f);
                }
            }
            lenses.put(ULTRA_WIDE, wide);
        }
        if (cameras.tele != null) {
            CameraCharacteristics info = cameras.tele.info;
            Float zoom = teleZoom(manager, info);
            if (zoom == null && !(horizontalFov(info) <= TELEPHOTO_FOV)) {
                Log.w("iDroidCamera", "not exposing " + cameras.tele.id + " as telephoto");
            } else if (zoom == null) {
                // A dedicated telephoto camera id: its own sensor's geometry and optics.
                lenses.put(TELEPHOTO, lens(cameras.tele));
            } else {
                // The logical camera at its telephoto zoom: its size, a focal length scaled
                // by the ratio, and the longer physical camera's own optics where named.
                JSONObject tele = new JSONObject();
                Size still = cameras.tele.still;
                tele.put("width", still.getWidth()).put("height", still.getHeight());
                float[] focal = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                if (focal != null && focal.length > 0) tele.put("FocalLength", focal[0] * zoom);
                CameraCharacteristics sub = longestPhysical(manager, info);
                if (sub != null) {
                    float[] apertures = sub.get(CameraCharacteristics.LENS_INFO_AVAILABLE_APERTURES);
                    SizeF physical = sub.get(CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE);
                    Size pixels = sub.get(CameraCharacteristics.SENSOR_INFO_PIXEL_ARRAY_SIZE);
                    Float focus = sub.get(CameraCharacteristics.LENS_INFO_MINIMUM_FOCUS_DISTANCE);
                    if (physical != null && pixels != null && pixels.getWidth() > 0)
                        tele.put("PixelSize", 1000.0 * physical.getWidth() / pixels.getWidth());
                    if (apertures != null && apertures.length > 0)
                        tele.put("LensFNumber", apertures[0]);
                    if (focus != null) tele.put("hasAutoFocus", focus > 0);
                }
                lenses.put(TELEPHOTO, tele);
            }
        }
        if (cameras.tele == null && !noUltraWide && Device.current(context) == Device.PHONE
                && cameras.back != null && cameras.wide != null && cameras.wide.zoom != null) {
            // Apple's CameraUI only lays out its multi-lens zoom platter for a third zoom stop
            // on this dual-camera iPhone14,7 identity. The logical rear camera already exposes
            // a 2x crop, so advertise it as the familiar 2x digital tele stop instead of a
            // missing hardware lens. Settings hides this synthetic entry; the iPhone camera
            // gets the three-stop 0.5x/1x/2x control and CameraLink opens the logical camera
            // at 2x for that stream.
            JSONObject tele = lens(cameras.back);
            float[] focal = cameras.back.info.get(
                    CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
            if (focal != null && focal.length > 0) tele.put("FocalLength", focal[0] * 2.0f);
            tele.put("DisplayZoom", 2.0);
            tele.put("Synthetic", true);
            lenses.put(TELEPHOTO, tele);
        }
        return lenses;
    }

    /** The lenses an inventory actually detected, in the settings' order. */
    static java.util.Set<String> detectedLenses(JSONObject lenses) {
        java.util.Set<String> found = new java.util.LinkedHashSet<>();
        for (String name : LENS_ORDER) {
            JSONObject lens = lenses.optJSONObject(name);
            if (lens != null && !lens.optBoolean("Synthetic", false)) found.add(name);
        }
        return found;
    }

    /**
     * The lenses iOS should see: the user's selected set, or every detected lens except the
     * telephoto when no choice has been made yet. The ordinary back camera cannot be turned
     * off, because iOS expects one rear camera; a selection can never name a lens Android no
     * longer detects.
     */
    static java.util.Set<String> enabledLenses(Context context, java.util.Set<String> detected) {
        android.content.SharedPreferences prefs =
                context.getSharedPreferences("panel", Context.MODE_PRIVATE);
        java.util.Set<String> selected = prefs.getStringSet(LENSES, null);
        java.util.Set<String> active = new java.util.LinkedHashSet<>();
        for (String name : LENS_ORDER) {
            if (!detected.contains(name)) continue;
            if (name.equals(BACK) || (selected == null ? !name.equals(TELEPHOTO) : selected.contains(name)))
                active.add(name);
        }
        return active;
    }

    /** The lens that stands in for iOS's ordinary back camera when the user turned that one off. */
    static Request backRequest(Context context) {
        android.content.SharedPreferences prefs =
                context.getSharedPreferences("panel", Context.MODE_PRIVATE);
        java.util.Set<String> detected = prefs.getStringSet(DETECTED_LENSES,
                java.util.Collections.emptySet());
        java.util.Set<String> active = enabledLenses(context, detected);
        if (active.contains(BACK)) return Request.BACK;
        if (active.contains(ULTRA_WIDE)) return Request.WIDE;
        if (active.contains(TELEPHOTO)) return Request.TELEPHOTO;
        return Request.BACK;
    }

    static boolean ultraWideEnabled(Context context) {
        android.content.SharedPreferences prefs =
                context.getSharedPreferences("panel", Context.MODE_PRIVATE);
        java.util.Set<String> detected = prefs.getStringSet(DETECTED_LENSES,
                java.util.Collections.emptySet());
        return enabledLenses(context, detected).contains(ULTRA_WIDE);
    }

    /**
     * Writes what Camera2 exposes to the app's external files directory. On phones whose vendor
     * hides the extra lenses, this is the only way to tell an unsupported ROM from a detection
     * miss from the phone's own log sharing. No image data or identifiers leave the device.
     */
    static void writeDiagnostic(Context context) {
        StringBuilder text = new StringBuilder();
        text.append("device ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
                .append(" Android ").append(Build.VERSION.RELEASE)
                .append(" API ").append(Build.VERSION.SDK_INT).append('\n');
        CameraManager manager = context.getSystemService(CameraManager.class);
        if (manager != null) {
            android.content.SharedPreferences bp =
                    context.getSharedPreferences("panel", Context.MODE_PRIVATE);
            text.append("brightness guestPref=").append(bp.getBoolean(WindowBrightness.GUEST, false))
                    .append(" follow=").append(bp.getBoolean("windowBrightnessFollowSystem", false))
                    .append(" custom=").append(bp.getInt("windowBrightness", 50))
                    .append(" lastGuest=").append(WindowBrightness.lastGuest).append('\n');
            java.util.Set<String> listed = new java.util.HashSet<>();
            try {
                for (String id : manager.getCameraIdList()) {
                    listed.add(id);
                    text.append("\ncamera ").append(id).append('\n');
                    try {
                        CameraCharacteristics info = manager.getCameraCharacteristics(id);
                        appendCameraInfo(text, info);
                    } catch (RuntimeException e) {
                        text.append(" error=").append(e).append('\n');
                    }
                }
            } catch (CameraAccessException | RuntimeException e) {
                text.append("camera list error=").append(e).append('\n');
            }
            for (int n = 0; n < 64; n++) {
                String id = Integer.toString(n);
                if (listed.contains(id)) continue;
                try {
                    CameraCharacteristics info = manager.getCameraCharacteristics(id);
                    text.append("\nprobe ").append(id).append('\n');
                    appendCameraInfo(text, info);
                    boolean opened = openable(manager, id);
                    text.append(" openable=").append(opened).append('\n');
                    if (opened)
                        text.append(" frames=").append(frames(context, manager, id, info)).append('\n');
                } catch (CameraAccessException | RuntimeException ignored) {
                    // Not a camera ID the service still knows.
                }
            }
        }
        File dir = context.getExternalFilesDir(null);
        if (dir == null) return;
        dir.mkdirs();
        try (FileOutputStream out = new FileOutputStream(new File(dir, "camera-diagnostics.txt"))) {
            out.write(text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w("iDroidCamera", "cannot write camera diagnostic", e);
        }
        writePublicDiagnostic(context, text.toString());
    }

    /** Also expose the report through Downloads, which is readable without the app's private dir. */
    private static void writePublicDiagnostic(Context context, String text) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return;
        try {
            android.content.ContentValues values = new android.content.ContentValues();
            values.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, "camera-diagnostics.txt");
            values.put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "text/plain");
            values.put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH,
                    android.os.Environment.DIRECTORY_DOWNLOADS + "/DSH-Go");
            android.net.Uri uri = context.getContentResolver().insert(
                    android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) return;
            try (OutputStream out = context.getContentResolver().openOutputStream(uri)) {
                if (out == null) return;
                out.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        } catch (IOException | RuntimeException e) {
            Log.w("iDroidCamera", "cannot share camera diagnostic", e);
        }
    }

    /** Copy a prepared camera file to Downloads so its device metadata can be checked on a PC. */
    static void writePublicFile(Context context, File source, String name) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !source.isFile()) return;
        try {
            android.content.ContentValues values = new android.content.ContentValues();
            values.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, name);
            values.put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
            values.put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH,
                    android.os.Environment.DIRECTORY_DOWNLOADS + "/DSH-Go");
            android.net.Uri uri = context.getContentResolver().insert(
                    android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) return;
            byte[] data = java.nio.file.Files.readAllBytes(source.toPath());
            try (OutputStream out = context.getContentResolver().openOutputStream(uri)) {
                if (out == null) return;
                out.write(data);
            }
        } catch (IOException | RuntimeException e) {
            Log.w("iDroidCamera", "cannot share " + name, e);
        }
    }

    /**
     * Opens two rear cameras and configures a YUV preview on both at once. This is the actual
     * hardware check for CameraLink's multi-rear prewarm; getConcurrentCameraIds alone may omit
     * physical ids that the vendor only exposes through a logical camera.
     */
    private static boolean concurrentFrames(Context context, CameraManager manager,
            String first, String second) {
        final String[] ids = {first, second};
        final CountDownLatch opened = new CountDownLatch(2);
        final CameraDevice[] devices = new CameraDevice[2];
        final ImageReader[] readers = new ImageReader[2];
        final CameraCaptureSession[] sessions = new CameraCaptureSession[2];
        final CountDownLatch[] frameLatches = {new CountDownLatch(1), new CountDownLatch(1)};
        try {
            for (int i = 0; i < 2; i++) {
                final int index = i;
                manager.openCamera(ids[i], new CameraDevice.StateCallback() {
                    @Override public void onOpened(CameraDevice device) {
                        synchronized (devices) { devices[index] = device; }
                        opened.countDown();
                    }
                    @Override public void onDisconnected(CameraDevice device) {
                        device.close();
                        opened.countDown();
                    }
                    @Override public void onError(CameraDevice device, int error) {
                        device.close();
                        opened.countDown();
                    }
                }, PROBE_HANDLER);
            }
            if (!opened.await(3, TimeUnit.SECONDS)) return false;
            synchronized (devices) {
                if (devices[0] == null || devices[1] == null) return false;
            }
            for (int i = 0; i < 2; i++) {
                final int index = i;
                CameraCharacteristics info = manager.getCameraCharacteristics(ids[i]);
                Size[] sizes = yuvSizes(info);
                Size preview = sizes == null ? null : previewSize(context, sizes);
                if (preview == null) return false;
                final ImageReader frameReader = ImageReader.newInstance(
                        preview.getWidth(), preview.getHeight(), ImageFormat.YUV_420_888, 2);
                readers[index] = frameReader;
                frameReader.setOnImageAvailableListener(r -> {
                    Image image = null;
                    try {
                        image = r.acquireLatestImage();
                    } catch (RuntimeException ignored) {
                        // Closing the device can race the queued image.
                    }
                    if (image != null) image.close();
                    frameLatches[index].countDown();
                }, PROBE_HANDLER);
                CameraDevice selectedDevice;
                synchronized (devices) { selectedDevice = devices[index]; }
                final CameraDevice device = selectedDevice;
                device.createCaptureSession(java.util.Collections.singletonList(frameReader.getSurface()),
                        new CameraCaptureSession.StateCallback() {
                            @Override public void onConfigured(CameraCaptureSession ready) {
                                sessions[index] = ready;
                                try {
                                    CaptureRequest.Builder builder = device.createCaptureRequest(
                                            CameraDevice.TEMPLATE_PREVIEW);
                                    builder.addTarget(frameReader.getSurface());
                                    ready.setRepeatingRequest(builder.build(), null, PROBE_HANDLER);
                                } catch (CameraAccessException | IllegalStateException |
                                         IllegalArgumentException e) {
                                    Log.i("iDroidCamera", "concurrent probe " + ids[index]
                                            + " rejected: " + e);
                                }
                            }
                            @Override public void onConfigureFailed(CameraCaptureSession failed) {}
                        }, PROBE_HANDLER);
            }
            return frameLatches[0].await(4, TimeUnit.SECONDS)
                    && frameLatches[1].await(1, TimeUnit.SECONDS);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.i("iDroidCamera", "concurrent frame probe failed: " + e);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            for (int i = 0; i < 2; i++) {
                if (sessions[i] != null) sessions[i].close();
                if (readers[i] != null) readers[i].close();
                CameraDevice device;
                synchronized (devices) { device = devices[i]; }
                if (device != null) device.close();
            }
        }
    }

    private static void appendCameraInfo(StringBuilder text, CameraCharacteristics info) {
        text.append(" facing=").append(info.get(CameraCharacteristics.LENS_FACING)).append('\n');
        text.append(" fov=").append(horizontalFov(info)).append('\n');
        text.append(" focal=").append(java.util.Arrays.toString(
                info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS))).append('\n');
        text.append(" sensor=").append(info.get(
                CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE)).append('\n');
        text.append(" zoom=").append(info.get(
                CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE)).append('\n');
        text.append(" digital=").append(info.get(
                CameraCharacteristics.SCALER_AVAILABLE_MAX_DIGITAL_ZOOM)).append('\n');
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            text.append(" physical=").append(info.getPhysicalCameraIds()).append('\n');
    }

    private static JSONObject lens(Source source) throws JSONException {
        CameraCharacteristics info = source.info;
        Size still = source.still;
        JSONObject lens = new JSONObject();
        lens.put("width", still.getWidth()).put("height", still.getHeight());
        float[] focal = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
        float[] apertures = info.get(CameraCharacteristics.LENS_INFO_AVAILABLE_APERTURES);
        SizeF physical = info.get(CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE);
        Size pixels = info.get(CameraCharacteristics.SENSOR_INFO_PIXEL_ARRAY_SIZE);
        if (physical != null && pixels != null && pixels.getWidth() > 0)
            lens.put("PixelSize", 1000.0 * physical.getWidth() / pixels.getWidth());
        if (focal != null && focal.length > 0) lens.put("FocalLength", focal[0]);
        if (apertures != null && apertures.length > 0) lens.put("LensFNumber", apertures[0]);
        Float focus = info.get(CameraCharacteristics.LENS_INFO_MINIMUM_FOCUS_DISTANCE);
        if (focus != null) lens.put("hasAutoFocus", focus > 0);
        return lens;
    }

    /**
     * The physical camera behind a logical one with the shortest focal length, shorter than the
     * logical camera's own: its ultra wide sensor. Null where Camera2 names none (API < 28, a
     * camera that is not logical, or no physical camera wider than the logical one).
     */
    private static CameraCharacteristics widestPhysical(CameraManager manager, CameraCharacteristics logical) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null;
        float[] own = logical.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
        float best = own != null && own.length > 0 ? own[0] : Float.MAX_VALUE;
        CameraCharacteristics widest = null;
        for (String id : logical.getPhysicalCameraIds()) {
            try {
                CameraCharacteristics c = manager.getCameraCharacteristics(id);
                float[] f = c.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                if (f != null && f.length > 0 && f[0] < best) {
                    best = f[0];
                    widest = c;
                }
            } catch (CameraAccessException | IllegalArgumentException e) {
                // not readable: not this one
            }
        }
        return widest;
    }

    /**
     * The physical camera behind a logical one with the longest focal length, longer than the
     * logical camera's own: its telephoto sensor. Null where Camera2 names none (API < 28, a
     * camera that is not logical, or no physical camera longer than the logical one).
     */
    private static CameraCharacteristics longestPhysical(CameraManager manager, CameraCharacteristics logical) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null;
        float[] own = logical.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
        float best = own != null && own.length > 0 ? own[0] : 0;
        CameraCharacteristics longest = null;
        for (String id : logical.getPhysicalCameraIds()) {
            try {
                CameraCharacteristics c = manager.getCameraCharacteristics(id);
                float[] f = c.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                if (f != null && f.length > 0 && f[0] > best) {
                    best = f[0];
                    longest = c;
                }
            } catch (CameraAccessException | IllegalArgumentException e) {
                // not readable: not this one
            }
        }
        return longest;
    }

    private static Integer scalerRotation(CameraCharacteristics info, int degrees) {
        if (degrees == 0 || Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null;
        int[] modes = info.get(CameraCharacteristics.SCALER_AVAILABLE_ROTATE_AND_CROP_MODES);
        if (modes == null) return null;
        int wanted = degrees == 90 ? CaptureRequest.SCALER_ROTATE_AND_CROP_90
                : degrees == 180 ? CaptureRequest.SCALER_ROTATE_AND_CROP_180 : CaptureRequest.SCALER_ROTATE_AND_CROP_270;
        for (int mode : modes) if (mode == wanted) return mode;
        return CaptureRequest.SCALER_ROTATE_AND_CROP_NONE;
    }

    private CaptureRequest request(LinkSession s, int template, Surface target)
            throws CameraAccessException {
        CaptureRequest.Builder builder = s.camera.createCaptureRequest(template);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && s.cameraRotation != null)
            builder.set(CaptureRequest.SCALER_ROTATE_AND_CROP, s.cameraRotation);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && s.zoomRatio != null)
            builder.set(CaptureRequest.CONTROL_ZOOM_RATIO, s.zoomRatio);
        if (torchOn && s == active)
            builder.set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_TORCH);
        builder.addTarget(target);
        return builder.build();
    }

    /** Open the readers and configure the session for one camera, active or prewarmed. */
    private void startPreview(LinkSession s) {
        try {
            Client client = s.pending;
            Size still = client != null && client.sentStill != null ? client.sentStill : s.source.still;
            Size preview = client != null && client.sentPreview != null ? client.sentPreview
                    : previewSize(activity, s.source.sizes);
            if (preview == null) preview = still;
            s.reader = makeReader(s, preview, 0);
            if (!still.equals(preview)) s.stillReader = makeReader(s, still, 1);
            try {
                configureSession(s);
            } catch (IllegalArgumentException e) {
                retryPreviewOnly(s);
            }
        } catch (CameraAccessException | IllegalStateException | IllegalArgumentException e) {
            Log.w("iDroidCamera", "Preview configuration failed for " + s.source.id, e);
            boolean currentSession = s.pending != null && s.pending == current;
            Client pending = s.pending;
            releaseSession(s);
            if (currentSession) {
                if (e instanceof CameraAccessException || e instanceof IllegalStateException) lose();
                else if (pending != null) disconnect(pending.socket);
            }
        }
    }

    private void configureSession(LinkSession s) throws CameraAccessException {
        List<Surface> targets = new ArrayList<>();
        targets.add(s.reader.getSurface());
        if (s.stillReader != null) targets.add(s.stillReader.getSurface());
        final String id = s.source.id;
        final int opened = s.generation;
        s.camera.createCaptureSession(targets, new CameraCaptureSession.StateCallback() {
            @Override public void onConfigured(CameraCaptureSession configured) {
                if (opened != s.generation || sessions.get(id) != s || closed || paused) {
                    configured.close();
                    return;
                }
                s.session = configured;
                s.configured = true;
                try {
                    configured.setRepeatingRequest(
                            request(s, CameraDevice.TEMPLATE_PREVIEW, s.reader.getSurface()), null, handler);
                } catch (CameraAccessException | IllegalStateException e) {
                    boolean currentSession = s.pending != null && s.pending == current;
                    releaseSession(s);
                    if (currentSession) lose();
                    return;
                }
                if (s.pending != null && s.pending == current) {
                    activate(s.pending, s);
                } else {
                    Log.i("iDroidCamera", "Camera2 " + id + " warm "
                            + s.reader.getWidth() + "x" + s.reader.getHeight()
                            + (s.zoomRatio == null ? "" : " zoom " + s.zoomRatio));
                }
            }
            @Override public void onConfigureFailed(CameraCaptureSession failed) {
                if (opened != s.generation || sessions.get(id) != s || closed || paused) return;
                try {
                    retryPreviewOnly(s);
                } catch (CameraAccessException | IllegalStateException | IllegalArgumentException e) {
                    Client pending = s.pending;
                    releaseSession(s);
                    if (pending != null && pending == current) {
                        if (e instanceof CameraAccessException) lose();
                        else disconnect(pending.socket);
                    }
                }
            }
        }, handler);
    }

    private void retryPreviewOnly(LinkSession s) throws CameraAccessException {
        Client client = s.pending;
        boolean toldLarger = client != null && client.sentStill != null
                && !client.sentStill.equals(client.sentPreview);
        if (s.stillReader == null || toldLarger) {
            releaseSession(s);
            if (client != null && client == current) {
                if (toldLarger) disconnect(client.socket);
                else lose();
            }
            return;
        }
        s.stillReader.close();
        s.stillReader = null;
        configureSession(s);
    }

    private ImageReader makeReader(LinkSession s, Size size, int tag) {
        int width = size.getWidth(), height = size.getHeight(), rotation = s.copyRotation;
        int payload = 1 + Long.BYTES;
        byte[] frame = new byte[payload + width * height * 3 / 2];
        CameraYuv yuv = new CameraYuv(width, height, rotation);
        frame[0] = (byte) tag;
        ByteBuffer header = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
        // acquireLatestImage needs two free slots in addition to the waiting preview.
        int maxImages = tag == 1 ? 2 : 3;
        ImageReader images = ImageReader.newInstance(width, height, ImageFormat.YUV_420_888, maxImages);
        images.setOnImageAvailableListener(new ImageReader.OnImageAvailableListener() {
            private boolean sending;
            private Image pending;
            private boolean shotAtAcquisition;
            private ImageReader sendingSource;
            private final Runnable finish = () -> {
                sending = false;
                ImageReader source = sendingSource;
                sendingSource = null;
                if (tag == 1) onImageAvailable(source);
                else if (pending != null) {
                    Image latest = pending;
                    pending = null;
                    if (s == active && current != null && current.ready && source == s.reader)
                        send(source, latest);
                    else latest.close();
                }
            };

            @Override public void onImageAvailable(ImageReader source) {
                if (source != s.reader && source != s.stillReader) return;
                Client client = current;
                boolean activeNow = s == active && client != null && client.ready;
                if (!activeNow) {
                    // Keep an inactive, prewarmed reader drained so its buffers cannot stall.
                    Image stale = tag == 1 ? source.acquireNextImage() : source.acquireLatestImage();
                    if (stale != null) stale.close();
                    return;
                }
                if (sending && tag == 1) return;
                Image next = tag == 1 ? source.acquireNextImage() : source.acquireLatestImage();
                if (next == null) return;
                // A preview waiting on the socket cannot satisfy a later shutter request.
                shotAtAcquisition = client.pendingPreviewShots > 0;
                if (sending) {
                    // A short socket stall shouldn't cost the recorder a frame. On
                    // longer stalls keep draining Camera2 and replace stale previews.
                    if (pending != null) pending.close();
                    pending = next;
                    return;
                }
                send(source, next);
            }

            private void send(ImageReader source, Image next) {
                Client client = current;
                if (s != active || client == null || !client.ready
                        || (source != s.reader && source != s.stillReader)) {
                    next.close();
                    return;
                }
                try (Image image = next) {
                    retries = errors = 0;
                    header.putLong(1, image.getTimestamp());
                    Image.Plane[] planes = image.getPlanes();
                    Image.Plane y = planes[0], u = planes[1], v = planes[2];
                    yuv.copy(frame, payload,
                            y.getBuffer(), y.getRowStride(), y.getPixelStride(),
                            u.getBuffer(), u.getRowStride(), u.getPixelStride(),
                            v.getBuffer(), v.getRowStride(), v.getPixelStride());
                    if (tag == 0) {
                        frame[0] = 0;
                        if (shotAtAcquisition) {
                            frame[0] = 1;
                            client.pendingPreviewShots--;
                        }
                    }
                }
                sending = true;
                sendingSource = source;
                final Client target = client;
                sender.post(() -> {
                    if (s == active && current == target && target.ready) {
                        try {
                            target.socket.getOutputStream().write(frame);
                        } catch (IOException e) {
                            disconnect(target.socket);
                        }
                    }
                    handler.post(finish);
                });
            }
        }, handler);
        return images;
    }

    private void captureStill(Client client) {
        LinkSession s = active;
        if (current != client || s == null || s.session == null) return;
        if (s.stillReader == null) { client.pendingPreviewShots++; return; }
        try {
            CaptureRequest shot = request(s, CameraDevice.TEMPLATE_STILL_CAPTURE,
                    s.stillReader.getSurface());
            s.session.capture(shot, new CameraCaptureSession.CaptureCallback() {
                @Override public void onCaptureFailed(CameraCaptureSession c, CaptureRequest req,
                                                      CaptureFailure failure) {
                    if (!paused && !lost) disconnect(client.socket);
                }
            }, handler);
        } catch (CameraAccessException | IllegalStateException e) { lose(); }
    }

    private void setTorch(boolean on) {
        handler.post(() -> {
            LinkSession s = active;
            if (s == null || s.session == null) return;
            if (torchOn != on) {
                torchOn = on;
                try {
                    s.session.setRepeatingRequest(
                            request(s, CameraDevice.TEMPLATE_PREVIEW, s.reader.getSurface()), null, handler);
                } catch (CameraAccessException | IllegalStateException e) {
                    releaseSessions();  // or the reopening would undo a later request
                    lose();
                    return;
                }
            }
            TorchLink.cameraTorchSet(torch, torchOn);
        });
    }

    /** Camera handler only. The camera is gone or was not to be had: ask again shortly, and
     *  whenever Android says it is free. */
    private void lose() {
        lost = true;
        handler.removeCallbacks(retry);
        if (retries < LIMIT) handler.postDelayed(retry, 500L << retries++);
    }

    private void recover() {
        Client client = current;
        if (lost && !paused && !closed && client != null && errors < LIMIT) {
            releaseSessions();
            open(client);
        }
    }

    private void releaseSessions() {
        handler.removeCallbacks(releaseWarm);
        for (LinkSession s : new ArrayList<>(sessions.values())) releaseSession(s);
        sessions.clear();
        modeLenses.clear();
        active = null;
        torchOn = false;
        TorchLink.cameraClosed(torch);
    }

    private void releaseSession(LinkSession s) {
        s.generation++;
        sessions.remove(s.source.id);
        s.pending = null;
        if (s.session != null) { s.session.close(); s.session = null; }
        if (s.camera != null) { s.camera.close(); s.camera = null; }
        if (s.reader != null) { s.reader.close(); s.reader = null; }
        if (s.stillReader != null) { s.stillReader.close(); s.stillReader = null; }
        s.configured = false;
        if (active == s) {
            active = null;
            TorchLink.cameraClosed(torch);
        }
    }

    private static void disconnect(LocalSocket peer) {
        try { peer.shutdownInput(); } catch (IOException ignored) {}
        try { peer.shutdownOutput(); } catch (IOException ignored) {}
    }

    /** The activity is out of sight: let Android's camera go, but keep the guest's connection.
     *  iOS does not reconnect a stream that is cut, and its preview stayed frozen. */
    void pause() {
        paused = true;
        Log.i("iDroidCamera", "paused, " + (current != null ? "iOS connected" : "no stream"));
        releaseNow();
    }

    void resume() {
        if (!paused && !lost) return;
        paused = false;
        lost = false;
        retries = errors = 0;
        Client client = current;
        Log.i("iDroidCamera", "resumed, " + (client != null ? "iOS connected" : "no stream"));
        if (client != null) startWhenAllowed(client);
    }

    private void releaseNow() {
        if (Thread.currentThread() == thread) {
            releaseSessions();
        } else {
            CountDownLatch released = new CountDownLatch(1);
            if (handler.post(() -> {
                try { releaseSessions(); }
                finally { released.countDown(); }
            })) {
                try { released.await(1, TimeUnit.SECONDS); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
        }
    }

    @Override public void close() {
        Client peer;
        synchronized (this) {
            closed = true;
            peer = current;
            current = null;
            for (LocalSocket encoder : encoders) disconnect(encoder);
        }
        if (peer != null) disconnect(peer.socket);
        try { listener.close(); } catch (IOException ignored) {}
        try { bound.close(); } catch (IOException ignored) {}
        path.delete();
        CameraManager manager = activity.getSystemService(CameraManager.class);
        if (manager != null) manager.unregisterAvailabilityCallback(availability);
        releaseNow();
        thread.quitSafely();
        socketThread.quitSafely();
    }
}
