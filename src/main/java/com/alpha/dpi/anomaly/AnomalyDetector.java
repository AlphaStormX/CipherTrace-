package com.alpha.dpi.anomaly;

import com.alpha.dpi.flow.FlowRecord;

public class AnomalyDetector {

    public static void analyze(FlowRecord flow) {

        double duration = flow.durationSeconds();
        long packets = flow.packetCount;
        long up = flow.uploadBytes;
        long down = flow.downloadBytes;
        String site = flow.site;

        // =========================
        // STREAMING PROFILE (NEW)
        // =========================
        boolean looksLikeStreaming =
                down > up &&
                        packets > 2000 &&
                        duration < 10 &&
                        down > 1_000_000;

        if (looksLikeStreaming) {
            return; // DO NOT FLAG
        }

        // =========================
        // TRUSTED SERVICE WHITELIST
        // =========================
        if (ServiceReputation.isTrusted(site)) {
            return; // Legitimate high-volume traffic
        }

        // =========================
        // BEACONING (unchanged)
        // =========================
        if (duration > 15 &&
                packets > 20 &&
                packets < 300 &&
                (packets / duration) < 3) {

            flow.anomalies.add(AnomalyType.BEACONING);
            flow.suspicious = true;
        }

        // =========================
        // DATA EXFILTRATION (REFINED)
        // =========================
        boolean slowAndSteady =
                duration > 30 &&
                        packets < 1000;

        boolean uploadHeavy =
                up > 5 * down &&
                        up > 1_000_000; // >1MB upload

        if (slowAndSteady && uploadHeavy) {
            flow.anomalies.add(AnomalyType.DATA_EXFILTRATION);
            flow.suspicious = true;
        }

        // =========================
        // POLICY VIOLATION (SAFE)
        // =========================
        if (flow.service != null &&
                flow.service.contains("HTTPS") &&
                up > 500_000 &&
                down == 0 &&
                !ServiceReputation.isTrusted(site)) {

            flow.anomalies.add(AnomalyType.POLICY_VIOLATION);
            flow.suspicious = true;
        }
    }
}