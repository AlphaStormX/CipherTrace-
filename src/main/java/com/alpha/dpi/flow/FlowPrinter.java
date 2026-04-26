package com.alpha.dpi.flow;

import com.alpha.dpi.decode.DecodedPacket;
import com.alpha.dpi.tls.TlsInfo;

public class FlowPrinter {

    public static void print(FlowRecord flow, DecodedPacket packet) {

        String srcIp = packet.getIpInfo().getSrcIp();
        String dstIp = packet.getIpInfo().getDstIp();

        int srcPort =
                packet.getTcpInfo() != null
                        ? packet.getTcpInfo().getSrcPort()
                        : packet.getUdpInfo().getSrcPort();

        int dstPort =
                packet.getTcpInfo() != null
                        ? packet.getTcpInfo().getDstPort()
                        : packet.getUdpInfo().getDstPort();

        String protocol =
                packet.getTcpInfo() != null ? "TCP" : "UDP";

        System.out.println("\nSERVICE: " + flow.service);
        System.out.println("SITE: " + (flow.site != null ? flow.site : "unknown"));
        System.out.println("APP: " + flow.application);

        // =========================
        // TLS DETAILS (if available)
        // =========================
        TlsInfo tls = packet.getTlsInfo();
        if (tls != null) {
            System.out.println("TLS:");
            if (tls.getTlsVersion() != null)
                System.out.println("  Version: " + tls.getTlsVersion());
            if (tls.getSni() != null)
                System.out.println("  SNI: " + tls.getSni());
            if (tls.getCipherSuites() != null)
                System.out.println("  CipherSuites: " + tls.getCipherSuites().size());
            if (tls.getJa3Hash() != null)
                System.out.println("  JA3 Hash: " + tls.getJa3Hash());
        }

        // =========================
        // FLOW (bidirectional)
        // =========================
        System.out.println(
                "FLOW: " + srcIp + ":" + srcPort +
                        " ↔ " + dstIp + ":" + dstPort
        );

        System.out.println("PROTOCOL: " + protocol);
        System.out.println("PACKETS: " + flow.packetCount);
        System.out.println("BYTES: " + flow.bytesKb() + " KB");

        // =========================
        // DURATION (FIXED)
        // =========================
        System.out.println(
                "DURATION: " +
                        String.format("%.2f", flow.durationSeconds()) + " seconds"
        );

        // =========================
        // STATUS (FIXED)
        // =========================
        System.out.println(
                "STATUS: " +
                        (flow.suspicious ? "⚠ SUSPICIOUS" : "NORMAL")
        );
        if (!flow.anomalies.isEmpty()) {
            System.out.println("ANOMALIES:");
            flow.anomalies.forEach(a ->
                    System.out.println("  - " + a)
            );
        }
    }
}