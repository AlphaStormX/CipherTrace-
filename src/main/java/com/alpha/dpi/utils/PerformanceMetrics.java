package com.alpha.dpi.utils;

public class PerformanceMetrics {

    private static long startTime = System.currentTimeMillis();
    private static long packetCount = 0;
    private static long totalLatencyNs = 0;

    public static synchronized void record(long processingTimeNs) {
        packetCount++;
        totalLatencyNs += processingTimeNs;
    }

    public static synchronized void printStats() {
        long now = System.currentTimeMillis();
        long durationMs = now - startTime;

        if (durationMs == 0) return;

        double pps = packetCount / (durationMs / 1000.0);
        double avgLatencyMs = (totalLatencyNs / 1_000_000.0) / packetCount;

        System.out.println(
                "\n=== DPI PERFORMANCE METRICS ===" +
                        "\nPackets processed: " + packetCount +
                        "\nPackets/sec: " + String.format("%.2f", pps) +
                        "\nAvg latency: " + String.format("%.4f", avgLatencyMs) + " ms\n"
        );
    }
}