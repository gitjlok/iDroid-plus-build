// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import com.k2fsa.sherpa.onnx.KeywordSpotter;
import com.k2fsa.sherpa.onnx.KeywordSpotterConfig;
import com.k2fsa.sherpa.onnx.LibraryLoader;
import com.k2fsa.sherpa.onnx.OnlineModelConfig;
import com.k2fsa.sherpa.onnx.OnlineStream;
import com.k2fsa.sherpa.onnx.OnlineTransducerModelConfig;
import java.io.File;

/** Foreground keyword detection. All native objects belong to one MicLink worker. */
final class SiriWake implements AutoCloseable {
    private final KeywordSpotter spotter;
    private OnlineStream stream;
    private final float[] frame = new float[960];  // 20 ms, before guest gain and stereo conversion
    private int used;
    private long resumeAt;

    SiriWake(File dir) {
        // Use the APK's native library, never the desktop loader's temp directory.
        System.loadLibrary("sherpa-onnx-jni");
        LibraryLoader.setAutoLoadEnabled(false);
        OnlineTransducerModelConfig network = OnlineTransducerModelConfig.builder()
                .setEncoder(new File(dir, "encoder.onnx").getPath())
                .setDecoder(new File(dir, "decoder.onnx").getPath())
                .setJoiner(new File(dir, "joiner.onnx").getPath()).build();
        OnlineModelConfig model = OnlineModelConfig.builder()
                .setTransducer(network).setTokens(new File(dir, "tokens.txt").getPath())
                .setNumThreads(1).setProvider("cpu").build();
        spotter = new KeywordSpotter(KeywordSpotterConfig.builder()
                .setOnlineModelConfig(model).setKeywordsFile(new File(dir, "keywords.txt").getPath())
                .setKeywordsScore(1.5f).setKeywordsThreshold(0.25f).setNumTrailingBlanks(1).build());
    }

    boolean accept(short[] samples, int count, long now) {
        if (now < resumeAt) return false;
        if (stream == null) stream = spotter.createStream();
        // Nonblocking AudioRecord reads can return a fraction of a frame.
        for (int i = 0; i < count; i++) {
            frame[used++] = samples[i] / 32768f;
            if (used != frame.length) continue;
            used = 0;
            stream.acceptWaveform(frame, 48000);
            while (spotter.isReady(stream)) {
                spotter.decode(stream);
                if (!spotter.getResult(stream).getKeyword().isEmpty()) {
                    resumeAt = now + 4000;
                    reset();
                    return true;
                }
            }
        }
        return false;
    }

    // Drop all acoustic context, even a partial word, across input sessions.
    void reset() {
        used = 0;
        if (stream != null) stream.release();
        stream = null;
    }

    @Override public void close() {
        reset();
        spotter.release();
    }
}
