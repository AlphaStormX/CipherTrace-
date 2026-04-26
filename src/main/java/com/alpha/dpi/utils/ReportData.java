package com.alpha.dpi.utils;

import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicLong;

public class ReportData {

    public static AtomicLong totalPackets = new AtomicLong();
    public static AtomicLong tcpPackets = new AtomicLong();
    public static AtomicLong udpPackets = new AtomicLong();
    public static AtomicLong alertsCount = new AtomicLong();

    public static Map<String, AtomicLong> protocolCount = new HashMap<>();

    public static void recordProtocol(String protocol) {
        protocolCount.putIfAbsent(protocol, new AtomicLong());
        protocolCount.get(protocol).incrementAndGet();
    }
}