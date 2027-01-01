package com.frostwire.android.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

class IceBridgeNative {
    static native long start(String identityFile, int role, String host, int udpPort,
                             int controlPort, String authToken, boolean shared) throws IOException;
    static native int udpPort(long handle);
    static native int controlPort(long handle);
    static native int sessionCount(long handle);
    static native void stop(long handle);
    static native String version();

    private static void reject(String path, int role, int udp, String token, String reason) {
        try {
            stop(start(path, role, "127.0.0.1", udp, 0, token, false));
            throw new AssertionError("accepted " + reason);
        } catch (IOException expected) {
            assert expected.getMessage().contains(reason) : expected;
        }
    }

    public static void main(String[] args) throws IOException {
        System.loadLibrary("icebridge_jni");
        assert version().equals(args[0]);
        Path file = Files.createTempFile("relay", ".dat");
        try {
            String path = file.toString();
            byte[] saved = System.in.readAllBytes();
            if (saved.length == 0) throw new IOException("missing identity fixture");
            Files.write(file, saved);
            stop(0);
            assert udpPort(0) == 0 && controlPort(-1) == 0 && sessionCount(0) == 0;
            reject(path, 3, 0, "fixture", "role");
            reject(path, 0, -1, "fixture", "UDP");
            reject(path, 0, 0, "", "token");
            long previous = 0;
            int udp = 0, http = 0;
            for (int role = 0; role <= 2; role++) {
                long h = start(path, role, "127.0.0.1", udp, http, "fixture", true);
                assert h > previous;
                stop(previous);
                udp = udpPort(h);
                http = controlPort(h);
                assert sessionCount(h) == 0;
                assert udp > 0 && http > 0;
                reject(path, role, udp, "fixture", "UDP");
                stop(h);
                stop(h);
                assert udpPort(h) == 0 && controlPort(h) == 0;
                previous = h;
            }
            Files.write(file, new byte[]{1});
            reject(path, 0, 0, "fixture", "invalid identity");
        } finally {
            Files.delete(file);
        }
    }
}
