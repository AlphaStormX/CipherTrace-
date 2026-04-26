package com.alpha.dpi.utils;

import com.alpha.dpi.decode.*;

import java.time.LocalTime;
import java.util.List;

public class LiveConsoleView {

    public static void display(
            DecodedPacket packet,
            String trafficType,
            List<String> alerts
    ) {
        IpInfo ip = packet.getIpInfo();
        FrameInfo frame = packet.getFrameInfo();
        TcpInfo tcp = packet.getTcpInfo();
        UdpInfo udp = packet.getUdpInfo();
        IcmpInfo icmp = packet.getIcmpInfo();

        // No IP → ignore
        if (ip == null) return;

        StringBuilder out = new StringBuilder();

        out.append("\n[").append(LocalTime.now()).append("] ");
        out.append(trafficType);

        // ======================
        // Layer 3 – IP
        // ======================
        out.append("\n IP  ")
                .append(ip.getSrcIp())
                .append(" → ")
                .append(ip.getDstIp())
                .append("  TTL=")
                .append(ip.getTtl());

        // ======================
        // Layer 2 – MAC (optional)
        // ======================
        if (frame != null) {
            out.append("\n MAC ")
                    .append(frame.getSrcMac())
                    .append(" → ")
                    .append(frame.getDstMac());
        }

        // ======================
        // TCP
        // ======================
        if (tcp != null) {
            out.append("\n TCP ")
                    .append(tcp.getSrcPort())
                    .append(" → ")
                    .append(tcp.getDstPort())
                    .append("  [");

            if (tcp.isSyn()) out.append("SYN ");
            if (tcp.isAck()) out.append("ACK ");
            if (tcp.isFin()) out.append("FIN ");
            if (tcp.isRst()) out.append("RST ");
            if (tcp.isPsh()) out.append("PSH ");
            if (tcp.isUrg()) out.append("URG ");

            out.append("]");

            out.append("\n  SEQ=").append(tcp.getSequenceNumber())
                    .append(" ACK=").append(tcp.getAcknowledgmentNumber())
                    .append(" WIN=").append(tcp.getWindowSize());
        }

        // ======================
        // UDP
        // ======================
        if (udp != null) {
            out.append("\n UDP ")
                    .append(udp.getSrcPort())
                    .append(" → ")
                    .append(udp.getDstPort())
                    .append(" LEN=")
                    .append(udp.getLength());
        }

        // ======================
        // ICMP
        // ======================
        if (icmp != null) {
            out.append("\n ICMP ")
                    .append(icmp.getType())
                    .append(" CODE=")
                    .append(icmp.getCode());
        }

        // ======================
        // Payload preview (safe)
        // ======================
        if (packet.getPayload() != null && packet.getPayload().length > 0) {
            out.append("\n DATA \"")
                    .append(sanitize(packet.getPayload()))
                    .append("\"");
        }

        // ======================
        // Alerts
        // ======================
        if (alerts != null && !alerts.isEmpty()) {
            out.append("\n ALERTS ").append(alerts);
        }

        System.out.println(out);
    }

    /**
     * Convert payload to safe printable string (max 32 bytes)
     */
    private static String sanitize(byte[] payload) {
        int len = Math.min(payload.length, 32);
        StringBuilder sb = new StringBuilder();

        for (int i = 0; i < len; i++) {
            byte b = payload[i];
            if (b >= 32 && b <= 126) {
                sb.append((char) b);
            } else {
                sb.append('.');
            }
        }
        return sb.toString();
    }
}