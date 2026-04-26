package com.alpha.dpi.security;

import com.alpha.dpi.decode.DecodedPacket;
import com.alpha.dpi.decode.IpInfo;
import com.alpha.dpi.decode.TcpInfo;
import com.alpha.dpi.decode.UdpInfo;
import com.alpha.dpi.decode.IcmpInfo;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class SuspiciousTrafficDetector {

    // =========================
    // Simple counters (Phase 1)
    // =========================

    // SYN packets per source IP
    private static final Map<String, AtomicInteger> synCounter =
            new ConcurrentHashMap<>();

    // UDP packets per source IP
    private static final Map<String, AtomicInteger> udpCounter =
            new ConcurrentHashMap<>();

    // ICMP packets per source IP
    private static final Map<String, AtomicInteger> icmpCounter =
            new ConcurrentHashMap<>();

    // Thresholds (conservative, exam-safe)
    private static final int SYN_THRESHOLD = 100;
    private static final int UDP_THRESHOLD = 500;
    private static final int ICMP_THRESHOLD = 50;

    /**
     * Analyze a packet and return alerts (if any).
     */
    public static List<String> analyze(DecodedPacket packet) {

        List<String> alerts = new ArrayList<>();

        IpInfo ip = packet.getIpInfo();
        TcpInfo tcp = packet.getTcpInfo();
        UdpInfo udp = packet.getUdpInfo();
        IcmpInfo icmp = packet.getIcmpInfo();

        // No IP → nothing to analyze
        if (ip == null) {
            return alerts;
        }

        String srcIp = ip.getSrcIp();

        // =========================
        // TCP SYN scan / flood
        // =========================
        if (tcp != null) {
            if (tcp.isSyn() && !tcp.isAck()) {

                int count = synCounter
                        .computeIfAbsent(srcIp, k -> new AtomicInteger())
                        .incrementAndGet();

                if (count == SYN_THRESHOLD) {
                    alerts.add("⚠ Possible TCP SYN Flood / Port Scan from " + srcIp);
                }
            }
        }

        // =========================
        // UDP flood detection
        // =========================
        if (udp != null) {
            int count = udpCounter
                    .computeIfAbsent(srcIp, k -> new AtomicInteger())
                    .incrementAndGet();

            if (count == UDP_THRESHOLD) {
                alerts.add("⚠ Possible UDP Flood from " + srcIp);
            }
        }

        // =========================
        // ICMP scan / flood
        // =========================
        if (icmp != null) {
            int count = icmpCounter
                    .computeIfAbsent(srcIp, k -> new AtomicInteger())
                    .incrementAndGet();

            if (count == ICMP_THRESHOLD) {
                alerts.add("⚠ Excessive ICMP traffic from " + srcIp);
            }
        }

        // =========================
        // Suspicious ports (basic)
        // =========================
        if (tcp != null) {
            int dstPort = tcp.getDstPort();

            if (dstPort == 23 || dstPort == 2323) {
                alerts.add("⚠ Telnet traffic detected (Insecure protocol)");
            }

            if (dstPort == 3389) {
                alerts.add("⚠ RDP traffic detected");
            }
        }

        return alerts;
    }
}