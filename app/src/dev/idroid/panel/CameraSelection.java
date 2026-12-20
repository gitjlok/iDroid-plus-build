// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * First usable Camera2 source for each guest lens, in Android's enumeration order. A rear
 * camera names the roles it can serve: the ordinary wide camera is the back one, a logical
 * camera with sub-1x zoom is both back and ultra wide, a dedicated ultra wide or telephoto
 * sensor serves only its own lens, and a longer physical camera behind a logical one adds
 * the telephoto role (reached by zoom ratio).
 */
final class CameraSelection<T> {
    enum Request { INVENTORY, FRONT, BACK, WIDE, PREFER_WIDE, TELEPHOTO }

    private final Request request;
    T front, back, wide, tele;

    CameraSelection(Request request) { this.request = request; }

    boolean needs(boolean frontFacing, boolean back, boolean wide, boolean tele) {
        if (frontFacing) return front == null && (request == Request.FRONT || request == Request.INVENTORY);
        switch (request) {
            case FRONT: return false;
            case BACK: return back && this.back == null;
            case WIDE: return wide && this.wide == null;
            case TELEPHOTO: return tele && this.tele == null;
            case PREFER_WIDE: return (wide && this.wide == null) || (back && this.back == null);
            // The inventory takes every role a camera offers; it never stops early, or a
            // telephoto camera later in the list would be missed.
            default: return (back && this.back == null) || (wide && this.wide == null)
                    || (tele && this.tele == null);
        }
    }

    void add(T camera, boolean frontFacing, boolean back, boolean wide, boolean tele) {
        if (frontFacing) {
            if (front == null) front = camera;
        } else {
            if (back && this.back == null) this.back = camera;
            if (wide && this.wide == null) this.wide = camera;
            if (tele && this.tele == null) this.tele = camera;
        }
    }

    boolean complete() {
        switch (request) {
            case INVENTORY: return false;
            case FRONT: return front != null;
            case BACK: return back != null;
            case WIDE: case PREFER_WIDE: return wide != null;
            default: return tele != null;
        }
    }

    T selected() {
        switch (request) {
            case FRONT: return front;
            case BACK: return back;
            case WIDE: return wide;
            case PREFER_WIDE: return wide != null ? wide : back;
            case TELEPHOTO: return tele;
            default: throw new IllegalStateException("inventory has no single camera");
        }
    }
}
