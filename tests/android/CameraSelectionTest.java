// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import dev.idroid.panel.CameraSelection.Request;

public final class CameraSelectionTest {
    private static CameraSelection<String> scan(Request request, String... ids) {
        CameraSelection<String> cameras = new CameraSelection<>(request);
        for (String id : ids) {
            boolean front = id.startsWith("front");
            boolean wide = id.contains("wide");
            boolean tele = id.contains("tele");
            boolean back = !front && !id.startsWith("ultra") && !id.startsWith("tele")
                    && (id.startsWith("back") || id.startsWith("wide"));
            if (!cameras.needs(front, back, wide, tele) || id.endsWith("unusable")) continue;
            cameras.add(id, front, back, wide, tele);
            if (cameras.complete()) break;
        }
        return cameras;
    }

    public static void main(String[] args) {
        String[] ids = {"back", "front", "wide-unusable", "back2", "wide", "wide2"};
        CameraSelection<String> inventory = scan(Request.INVENTORY, ids);
        if (!"back".equals(inventory.back) || !"front".equals(inventory.front) || !"wide".equals(inventory.wide))
            throw new AssertionError("a later logical camera must supply only the ultra wide lens");
        if (!inventory.back.equals(scan(Request.BACK, ids).selected())
                || !inventory.front.equals(scan(Request.FRONT, ids).selected())
                || !inventory.wide.equals(scan(Request.WIDE, ids).selected())
                || !inventory.wide.equals(scan(Request.PREFER_WIDE, ids).selected()))
            throw new AssertionError("live source disagrees with guest inventory");

        CameraSelection<String> logical = scan(Request.INVENTORY, "wide", "back", "front");
        if (!"wide".equals(logical.back) || !"wide".equals(logical.wide))
            throw new AssertionError("one logical camera may serve both rear lenses");
        String[] ordinary = {"front-wide", "back", "wide-unusable"};
        if (scan(Request.WIDE, ordinary).selected() != null)
            throw new AssertionError("no rear ultra wide");
        if (!"back".equals(scan(Request.PREFER_WIDE, ordinary).selected()))
            throw new AssertionError("stale preference must fall back to ordinary rear camera");

        CameraSelection<String> tele = scan(Request.INVENTORY, "front", "back", "wide", "tele");
        if (!"tele".equals(tele.tele) || !"tele".equals(scan(Request.TELEPHOTO, "back", "tele").selected()))
            throw new AssertionError("a later telephoto camera must be found");
        String[] logicalTele = {"back", "wide", "back-tele"};
        if (!"back-tele".equals(scan(Request.TELEPHOTO, logicalTele).selected()))
            throw new AssertionError("a logical camera may serve the telephoto role");
        if (scan(Request.TELEPHOTO, "back", "front").selected() != null)
            throw new AssertionError("no telephoto camera must not fall back to the wide or front camera");
        if (!"back".equals(scan(Request.BACK, "front", "back", "tele").selected()))
            throw new AssertionError("a telephoto-only camera must not replace the back camera");
    }
}
