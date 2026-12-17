// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;

/**
 * Priority-ordered outgoing queue and wire framer for PanelLink.
 *
 * Touch, pointer, key, and orientation events are queued ahead of high-rate motion sensor
 * samples, and TIME packets are emitted strictly in wire order when draining so priority
 * reordering can never misassociate a timestamp with the wrong event.
 */
final class PanelOutbox {
    static final int TIME = 0x4D544449;  // 'IDTM'
    static final int TIME_SIZE = 20;
    static final int MAX_SENSOR_BACKLOG = 8;

    private static final int MAX_SPARE_TOUCHES = 32;
    private static final int MAX_SPARE_SENSORS = 16;
    private static final int MAX_SPARE_INPUTS = 16;
    private static final int MIN_SENSOR_BUFFER = 48;
    private static final int MIN_INPUT_BUFFER = 48;

    private static final class Event {
        boolean hasTime;
        long nanos;
        final byte[] payload;
        int length;
        final ByteBuffer touch;
        final boolean pooled;

        Event(boolean hasTime, long nanos, byte[] payload) {
            this.hasTime = hasTime;
            this.nanos = nanos;
            this.payload = payload;
            length = payload.length;
            touch = null;
            pooled = false;
        }

        Event() {
            hasTime = true;
            touch = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN);
            payload = touch.array();
            length = payload.length;
            pooled = false;
        }

        Event(int capacity) {
            hasTime = true;
            payload = new byte[capacity];
            touch = null;
            pooled = true;
        }
    }

    private static final class SensorEvent {
        final byte[] payload;
        long nanos;
        int length;

        SensorEvent(byte[] payload) {
            this.payload = payload;
        }
    }

    private final ArrayDeque<Event> inputQueue = new ArrayDeque<>();
    private final ArrayDeque<SensorEvent> sensorQueue = new ArrayDeque<>();
    private final ArrayDeque<Event> spareTouches = new ArrayDeque<>();
    private final ArrayDeque<Event> spareInputs = new ArrayDeque<>();
    private final ArrayDeque<SensorEvent> spareSensors = new ArrayDeque<>();
    private final ByteBuffer time = ByteBuffer.allocate(TIME_SIZE).order(ByteOrder.LITTLE_ENDIAN).putInt(TIME);
    private long sentTime;

    // PanelLink holds queueLock for both enqueue and drain. Only reuse a touch
    // after its bytes have been copied to the writer's independent batch.
    void enqueueTouch(long nanos, int magic, int finger, int phase, float x, float y) {
        Event event = spareTouches.pollFirst();
        if (event == null) event = new Event();
        event.nanos = nanos;
        event.touch.putInt(0, magic).putInt(4, finger).putInt(8, phase).putFloat(12, x).putFloat(16, y);
        inputQueue.addLast(event);
    }

    void enqueueInput(boolean hasTime, long nanos, byte[] payload) {
        inputQueue.addLast(new Event(hasTime, nanos, payload));
    }

    /** Copies the first {@code length} bytes of {@code source} into a pooled input event. */
    void enqueueInput(boolean hasTime, long nanos, byte[] source, int length) {
        Event event = spareInputs.pollFirst();
        if (event == null || event.payload.length < length)
            event = new Event(Math.max(MIN_INPUT_BUFFER, length));
        event.hasTime = hasTime;
        event.nanos = nanos;
        event.length = length;
        System.arraycopy(source, 0, event.payload, 0, length);
        inputQueue.addLast(event);
    }

    boolean enqueueSensor(long nanos, byte[] payload) {
        return enqueueSensor(nanos, payload, payload.length);
    }

    /**
     * Copies a sensor sample into a recycled buffer so a high-rate sensor source can reuse its
     * packet staging buffer without allocating per sample.
     */
    boolean enqueueSensor(long nanos, byte[] source, int length) {
        if (sensorQueue.size() > MAX_SENSOR_BACKLOG) return false;
        SensorEvent event = spareSensors.pollFirst();
        if (event == null || event.payload.length < length)
            event = new SensorEvent(new byte[Math.max(MIN_SENSOR_BUFFER, length)]);
        event.nanos = nanos;
        event.length = length;
        System.arraycopy(source, 0, event.payload, 0, length);
        sensorQueue.addLast(event);
        return true;
    }

    boolean isEmpty() {
        return inputQueue.isEmpty() && sensorQueue.isEmpty();
    }

    void reset() {
        // Recycle queued touches and sensor buffers instead of allocating again on reconnect.
        for (Event event : inputQueue) {
            if (event.touch != null && spareTouches.size() < MAX_SPARE_TOUCHES) spareTouches.addFirst(event);
            else if (event.pooled && spareInputs.size() < MAX_SPARE_INPUTS) spareInputs.addFirst(event);
        }
        inputQueue.clear();
        for (SensorEvent event : sensorQueue) {
            if (spareSensors.size() < MAX_SPARE_SENSORS) spareSensors.addFirst(event);
        }
        sensorQueue.clear();
        sentTime = 0;
    }

    /**
     * Drains one priority-ordered batch (input before sensors) into {@code batch}, framing any
     * required TIME packets in the exact order events will be written to the socket.
     *
     * Requires `batch.length` to be at least `TIME_SIZE + max_payload_size` (68 bytes).
     */
    int drainBatch(byte[] batch) {
        int len = 0;
        if (!inputQueue.isEmpty()) {
            while (!inputQueue.isEmpty()) {
                Event next = inputQueue.peekFirst();
                boolean emitTime = next.hasTime && next.nanos != sentTime;
                int need = (emitTime ? TIME_SIZE : 0) + next.length;
                if (len > 0 && len + need > batch.length) return len;
                if (need > batch.length) {
                    throw new IllegalArgumentException("batch buffer too small: " + batch.length + " < " + need);
                }
                inputQueue.pollFirst();
                if (emitTime) {
                    time.putLong(4, next.nanos);
                    System.arraycopy(time.array(), 0, batch, len, TIME_SIZE);
                    len += TIME_SIZE;
                    sentTime = next.nanos;
                }
                System.arraycopy(next.payload, 0, batch, len, next.length);
                len += next.length;
                if (next.touch != null && spareTouches.size() < MAX_SPARE_TOUCHES) spareTouches.addFirst(next);
                else if (next.pooled && spareInputs.size() < MAX_SPARE_INPUTS) spareInputs.addFirst(next);
            }
            return len;
        }
        while (!sensorQueue.isEmpty()) {
            SensorEvent next = sensorQueue.peekFirst();
            boolean emitTime = next.nanos != sentTime;
            int need = (emitTime ? TIME_SIZE : 0) + next.length;
            if (len > 0 && len + need > batch.length) break;
            if (need > batch.length) {
                throw new IllegalArgumentException("batch buffer too small: " + batch.length + " < " + need);
            }
            sensorQueue.pollFirst();
            if (emitTime) {
                time.putLong(4, next.nanos);
                System.arraycopy(time.array(), 0, batch, len, TIME_SIZE);
                len += TIME_SIZE;
                sentTime = next.nanos;
            }
            System.arraycopy(next.payload, 0, batch, len, next.length);
            len += next.length;
            if (spareSensors.size() < MAX_SPARE_SENSORS) spareSensors.addFirst(next);
        }
        return len;
    }
}
