package com.alpha.dpi.flow;

import com.alpha.dpi.decode.*;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class FlowTracker {

    private static final Map<FlowKey, FlowRecord> flows =
            new ConcurrentHashMap<>();

    public static FlowRecord update(DecodedPacket packet, String service) {

        if (packet.getIpInfo() == null) return null;

        String protocol;
        int srcPort;
        int dstPort;

        if (packet.getTcpInfo() != null) {
            protocol = "TCP";
            srcPort = packet.getTcpInfo().getSrcPort();
            dstPort = packet.getTcpInfo().getDstPort();
        } else if (packet.getUdpInfo() != null) {
            protocol = "UDP";
            srcPort = packet.getUdpInfo().getSrcPort();
            dstPort = packet.getUdpInfo().getDstPort();
        } else {
            return null;
        }

        FlowKey key = new FlowKey(
                packet.getIpInfo().getSrcIp(),
                packet.getIpInfo().getDstIp(),
                srcPort,
                dstPort,
                protocol
        );

        long now = System.currentTimeMillis();

        FlowRecord record =
                flows.computeIfAbsent(key, k -> new FlowRecord(now));

        record.lastSeen = now;
        record.packetCount++;

        int size = packet.getPayload() != null ? packet.getPayload().length : 0;
        record.byteCount += size;

        // Direction-aware accounting
        if (srcPort < dstPort) {
            record.uploadBytes += size;
        } else {
            record.downloadBytes += size;
        }

        record.service = service;

        // Simple anomaly logic
        if (record.packetCount > 800 || record.bytesKb() > 8000) {
            record.suspicious = true;
        }

        return record;
    }
}