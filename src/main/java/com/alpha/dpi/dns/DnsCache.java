package com.alpha.dpi.dns;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class DnsCache {

    private static final Map<String, String> ipToDomain =
            new ConcurrentHashMap<>();

    public static void map(String ip, String domain) {
        if (ip != null && domain != null) {
            ipToDomain.put(ip, domain);
        }
    }

    public static String resolve(String ip) {
        return ipToDomain.get(ip);
    }
}