package com.alpha.dpi.rules;

import java.nio.charset.StandardCharsets;

public class ProtocolRules {

    public static boolean isHttp(byte[] payload) {
        if (payload == null || payload.length == 0) return false;

        String data = new String(payload, StandardCharsets.US_ASCII);

        return data.startsWith("GET ")
                || data.startsWith("POST ")
                || data.startsWith("PUT ")
                || data.startsWith("HEAD ")
                || data.contains("HTTP/1.");
    }

    public static boolean isDns(int dstPort, int srcPort) {
        return dstPort == 53 || srcPort == 53;
    }

    public static boolean isFtp(byte[] payload, int port) {
        if (payload == null) return false;
        if (port != 21) return false;

        String data = new String(payload, StandardCharsets.US_ASCII);
        return data.startsWith("USER")
                || data.startsWith("PASS")
                || data.startsWith("FTP");
    }
}