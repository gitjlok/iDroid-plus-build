// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;
import android.view.Window;
import android.view.WindowManager;
import android.widget.SeekBar;
import android.widget.Switch;

/** Overrides only the panel's own window. No WRITE_SETTINGS or global changes. */
final class WindowBrightness {
    static final String GUEST = "windowBrightnessGuest";
    static volatile int lastGuest = -1;
    private static final String KEY = "windowBrightness";

    private static final String FOLLOW = "windowBrightnessFollowSystem";

    private static SharedPreferences prefs(Activity a) {
        return a.getSharedPreferences("panel", Activity.MODE_PRIVATE);
    }

    private static void set(Window w, int value) {
        WindowManager.LayoutParams p = w.getAttributes();
        float level = value < 0 ? WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
                : Math.max(.04f, value / 100f);
        if (p.screenBrightness == level) return;
        p.screenBrightness = level;
        w.setAttributes(p);
    }

    private static boolean followsSystem(SharedPreferences prefs) {
        // 兼容旧版仅保存自定义亮度的配置。
        return prefs.getBoolean(FOLLOW, !prefs.contains(KEY));
    }

    static void apply(Activity a, int guest) {
        lastGuest = guest;
        SharedPreferences p = prefs(a);
        boolean useGuest = guest >= 0 && p.getBoolean(GUEST, false)
                && Device.current(a) == Device.PHONE;
        set(a.getWindow(), useGuest ? guest
                : followsSystem(p) ? -1 : p.getInt(KEY, 50));
        logState(a, p, useGuest ? "guest" : "host", useGuest);
    }

    static void apply(Activity a) {
        SharedPreferences p = prefs(a);
        set(a.getWindow(), followsSystem(p) ? -1 : p.getInt(KEY, 50));
        logState(a, p, "host", false);
    }

    private static void logState(Activity a, SharedPreferences p, String source, boolean useGuest) {
        try {
            WindowManager.LayoutParams attrs = a.getWindow().getAttributes();
            int system = -1, mode = -1, thermal = -1;
            try {
                system = Settings.System.getInt(a.getContentResolver(),
                        Settings.System.SCREEN_BRIGHTNESS, -1);
                mode = Settings.System.getInt(a.getContentResolver(),
                        Settings.System.SCREEN_BRIGHTNESS_MODE, -1);
            } catch (RuntimeException ignored) {}
            if (Build.VERSION.SDK_INT >= 29) {
                PowerManager pm = a.getSystemService(PowerManager.class);
                if (pm != null) thermal = pm.getCurrentThermalStatus();
            }
            Log.i("iDroidBrightness", "source=" + source + " guest=" + lastGuest
                    + " useGuest=" + useGuest + " guestPref=" + p.getBoolean(GUEST, false)
                    + " follow=" + followsSystem(p) + " custom=" + p.getInt(KEY, 50)
                    + " window=" + attrs.screenBrightness + " system=" + system
                    + " auto=" + mode + " thermal=" + thermal);
        } catch (RuntimeException ignored) {}
    }

    static Switch controls(Activity a, Window overlay, SeekBar bar) {
        SharedPreferences p = prefs(a);
        bar.setContentDescription(a.getString(R.string.panel_brightness));
        bar.setMax(100);
        Switch follow = new Switch(bar.getContext()) {
            @Override
            public void onWindowFocusChanged(boolean focused) {
                super.onWindowFocusChanged(focused);
                if (focused) refresh(a, overlay, this, bar);
            }
        };
        follow.setText(R.string.panel_brightness_follow);
        follow.setOnCheckedChangeListener((button, checked) -> {
            if (checked == followsSystem(p)) return; // refresh() restores the saved state
            p.edit().putBoolean(FOLLOW, checked).apply();
            refresh(a, overlay, follow, bar);
        });
        // While the seek bar is dragged, coalesce its disk writes to the last value.
        final int[] pending = {-1};
        final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
        final Runnable save = () -> {
            int v = pending[0];
            if (v < 0) return;
            pending[0] = -1;
            p.edit().putInt(KEY, v).apply();
        };
        bar.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            public void onProgressChanged(SeekBar view, int value, boolean user) {
                if (!user || followsSystem(p)) return;
                pending[0] = value;
                handler.removeCallbacks(save);
                handler.postDelayed(save, 300);
                set(a.getWindow(), value);
                if (overlay != null) set(overlay, value);
            }
            public void onStartTrackingTouch(SeekBar view) {}
            public void onStopTrackingTouch(SeekBar view) {
                handler.removeCallbacks(save);
                save.run();
            }
        });
        refresh(a, overlay, follow, bar);
        return follow;
    }

    private static void refresh(Activity a, Window overlay, Switch follow, SeekBar bar) {
        SharedPreferences p = prefs(a);
        boolean system = followsSystem(p);
        int custom = p.getInt(KEY, 50);
        follow.setChecked(system);
        bar.setEnabled(!system);
        bar.setProgress(custom);
        set(a.getWindow(), system ? -1 : custom);
        if (overlay != null) set(overlay, system ? -1 : custom);
    }
}
