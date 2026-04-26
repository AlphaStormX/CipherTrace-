package com.alpha.dpi;

import com.alpha.dpi.anomaly.AnomalyDetector;
import com.alpha.dpi.capture.PacketCaptureService;
import com.alpha.dpi.decode.DecodedPacket;
import com.alpha.dpi.decode.PacketDecoder;
import com.alpha.dpi.dpi.InspectionEngine;
import com.alpha.dpi.dns.DnsCache;
import com.alpha.dpi.flow.FlowRecord;
import com.alpha.dpi.flow.FlowTracker;
import com.alpha.dpi.flow.FlowPrinter;
import com.alpha.dpi.tls.TlsCache;

public class Main {

    public static void main(String[] args) throws Exception {

        PacketCaptureService captureService = new PacketCaptureService();

        // ==================================
        // Auto-select Wi-Fi interface
        // ==================================
        for (int i = 0; i < PacketCaptureService.listInterfaces().size(); i++) {
            var nif = PacketCaptureService.listInterfaces().get(i);
            if (nif.getDescription() != null &&
                    nif.getDescription().toLowerCase().contains("wi-fi")) {

                captureService.selectInterface(i);
                System.out.println("Selected interface: " + nif.getDescription());
                break;
            }
        }

        System.out.println("Starting FLOW-BASED DPI capture...");

        // ==================================
        // Start packet capture
        // ==================================
        captureService.startCapture(packet -> {

            // Decode raw packet
            DecodedPacket decoded = PacketDecoder.decode(packet);

            // Ignore non-IP traffic
            if (decoded.getIpInfo() == null) return;

            // ==================================
            // DNS → Domain mapping
            // ==================================
            if (decoded.getDnsInfo() != null &&
                    decoded.getDnsInfo().getQueryName() != null) {

                // Map DNS server IP → domain
                DnsCache.map(
                        decoded.getIpInfo().getSrcIp(),
                        decoded.getDnsInfo().getQueryName()
                );
            }

            // ==================================
            // TLS SNI → Domain mapping (HTTPS)
            // ==================================
            if (decoded.getTlsInfo() != null &&
                    decoded.getTlsInfo().getSni() != null) {

                // Map destination IP → SNI hostname
                TlsCache.map(
                        decoded.getIpInfo().getDstIp(),
                        decoded.getTlsInfo().getSni()
                );
            }

            // ==================================
            // Service identification
            // ==================================
            String service = InspectionEngine.inspect(decoded);

            // ==================================
            // Flow tracking
            // ==================================
            FlowRecord flow = FlowTracker.update(decoded, service);
            AnomalyDetector.analyze(flow);
            if (flow == null) return;

            // ==================================

            // SITE resolution (DNS → TLS fallback)
            // ==================================
            String site = DnsCache.resolve(decoded.getIpInfo().getDstIp());
            if (site == null) {
                site = TlsCache.resolve(decoded.getIpInfo().getDstIp());
            }
            flow.site = site;

            // ==================================
            // Print meaningful flow summaries only
            // ==================================
            if (
                    flow.packetCount == 30 ||
                            (flow.packetCount > 20 && flow.durationSeconds() > 1.5)
            ) {
                FlowPrinter.print(flow, decoded);
            }
        });
    }
}