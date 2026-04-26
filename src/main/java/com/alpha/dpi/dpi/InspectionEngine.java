package com.alpha.dpi.dpi;

import com.alpha.dpi.decode.DecodedPacket;
import com.alpha.dpi.decode.IpInfo;
import com.alpha.dpi.decode.TcpInfo;
import com.alpha.dpi.decode.UdpInfo;
import com.alpha.dpi.decode.IcmpInfo;

import java.nio.charset.StandardCharsets;

public class InspectionEngine {

    /**
     * Inspect a decoded packet and classify traffic.
     * This is signature + metadata based (industry correct).
     */
    public static String inspect(DecodedPacket packet) {

        IpInfo ip = packet.getIpInfo();
        TcpInfo tcp = packet.getTcpInfo();
        UdpInfo udp = packet.getUdpInfo();
        IcmpInfo icmp = packet.getIcmpInfo();

        // No IP → not inspectable at L7
        if (ip == null) {
            return "NON-IP";
        }

        // =========================
        // ICMP TRAFFIC
        // =========================
        if (icmp != null) {
            return "ICMP (" + icmp.getType() + ")";
        }

        // =========================
        // UDP TRAFFIC
        // =========================
        if (udp != null) {
            int srcPort = udp.getSrcPort();
            int dstPort = udp.getDstPort();

            if (srcPort == 53 || dstPort == 53) {
                return "DNS Traffic";
            }

            if (srcPort == 123 || dstPort == 123) {
                return "NTP Traffic";
            }

            if (srcPort == 67 || srcPort == 68 ||
                    dstPort == 67 || dstPort == 68) {
                return "DHCP Traffic";
            }

            return "UDP Traffic";
        }

        // =========================
        // TCP TRAFFIC
        // =========================
        if (tcp != null) {
            int srcPort = tcp.getSrcPort();
            int dstPort = tcp.getDstPort();

            // --- Port-based classification ---
            if (srcPort == 80 || dstPort == 80) {
                return "HTTP Traffic";
            }

            if (srcPort == 443 || dstPort == 443) {
                return "HTTPS (Encrypted)";
            }

            if (srcPort == 21 || dstPort == 21) {
                return "FTP Traffic";
            }

            if (srcPort == 22 || dstPort == 22) {
                return "SSH Traffic";
            }

            if (srcPort == 25 || dstPort == 25) {
                return "SMTP Traffic";
            }

            // --- Payload-based (best effort) ---
            byte[] payload = packet.getPayload();
            if (payload != null && payload.length > 0) {

                String data = new String(
                        payload,
                        0,
                        Math.min(payload.length, 64),
                        StandardCharsets.US_ASCII
                );

                if (data.startsWith("GET ") ||
                        data.startsWith("POST ") ||
                        data.startsWith("HEAD ")) {
                    return "HTTP Traffic";
                }
            }

            // --- TCP control packets ---
            if (tcp.isSyn() && !tcp.isAck()) {
                return "TCP SYN (Connection Start)";
            }

            if (tcp.isFin() || tcp.isRst()) {
                return "TCP Connection Teardown";
            }

            return "TCP Traffic";
        }

        // =========================
        // FALLBACK
        // =========================
        return "UNKNOWN";
    }
}