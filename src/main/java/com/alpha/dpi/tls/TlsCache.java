package com.alpha.dpi.tls;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class TlsCache {

    private static final Map<String, String> ipToSni =
            new ConcurrentHashMap<>();

    public static void map(String ip, String sni) {
        if (ip != null && sni != null) {
            ipToSni.put(ip, sni);
        }
    }

    public static String resolve(String ip) {
        return ipToSni.get(ip);
    }
}