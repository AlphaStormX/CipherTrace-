package com.alpha.dpi.utils;

import java.io.FileWriter;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

public class FinalReportGenerator {

    public static void generate() {
        try (FileWriter w = new FileWriter("dpi-final-report.txt")) {

            w.write("=== DPI FINAL REPORT ===\n");
            w.write("Generated: " + LocalDateTime.now() + "\n\n");

            w.write("Total Packets: " + ReportData.totalPackets.get() + "\n");
            w.write("TCP Packets: " + ReportData.tcpPackets.get() + "\n");
            w.write("UDP Packets: " + ReportData.udpPackets.get() + "\n");
            w.write("Alerts: " + ReportData.alertsCount.get() + "\n\n");

            w.write("Protocol Distribution:\n");
            for (Map.Entry<String, AtomicLong> e : ReportData.protocolCount.entrySet()) {
                w.write(" - " + e.getKey() + ": " + e.getValue().get() + "\n");
            }

        } catch (Exception e) {
            System.err.println("Report error: " + e.getMessage());
        }
    }
}