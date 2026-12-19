// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** One bracketed pair is one panel outbox entry. */
public final class VolumeKeysTest extends VolumeKeys {
    private boolean waiting;
    private String events = "";

    @Override void delay(int millis) {
        boolean start = millis > 0;
        if (waiting == start) throw new AssertionError("unexpected timer change");
        if (start && millis != (events.endsWith("+P") ? SIRI_HOLD_MS : CHORD_MS))
            throw new AssertionError("unexpected hold time " + millis);
        waiting = start;
    }

    @Override void key(int usage, boolean down) {
        if (usage != POWER && usage != VOLUME_UP && usage != VOLUME_DOWN) throw new AssertionError(usage);
        events += (down ? "+" : "-") + (usage == POWER ? "P" : usage == VOLUME_UP ? "U" : "D");
    }

    @Override void pair(int first, boolean firstDown, int second, boolean secondDown) {
        events += "[";
        key(first, firstDown);
        key(second, secondDown);
        events += "]";
    }

    private void press(boolean up) { handle(up, true, false, true); }
    private void lift(boolean up) { handle(up, false, false, true); }
    private void timeout() {
        if (!waiting) throw new AssertionError("no timer");
        waiting = false;
        run();
    }

    private void expect(String expected) {
        if (waiting || !events.equals(expected)) throw new AssertionError("expected " + expected
                + ", got " + events + " waiting=" + waiting);
        events = "";
    }

    private void test() {
        wakeSiri();
        wakeSiri();
        press(true);
        timeout();
        press(false);
        lift(true);
        lift(false);
        expect("+P-P");
        wakeSiri();
        cancel();  // lost focus during a long press
        run();
        expect("+P-P");
        for (boolean first : new boolean[]{true, false}) {
            for (boolean lifted : new boolean[]{true, false}) {
                press(first);
                wakeSiri();
                press(first);  // duplicate
                press(!first);
                wakeSiri();
                expect("[+P+U]");
                lift(lifted);
                expect("[-U-P]");
                press(lifted);  // still holding the other button
                lift(!lifted);
                lift(lifted);
                expect("");
            }
            press(first);
            lift(first);
            expect(first ? "[+U-U]" : "[+D-D]");
            press(first);
            timeout();
            wakeSiri();
            expect(first ? "+U" : "+D");
            press(!first);
            expect(first ? "+P" : "-D[+P+U]");
            cancel();
            expect("[-U-P]");
        }

        press(true);
        handle(true, false, true, true);  // canceled before the timeout
        expect("");
        press(false);
        cancel();  // lost focus before the timeout
        run();
        lift(false);
        expect("");
        press(false);
        timeout();
        cancel();
        lift(false);
        expect("+D-D");
        handle(true, true, false, false);  // no delay on a Mac
        expect("+U");
        lift(true);
        expect("-U");
    }

    public static void main(String[] args) { new VolumeKeysTest().test(); }
}
