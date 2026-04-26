package com.alpha.dpi.utils;

import java.io.FileWriter;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

public class TrafficLogger {

    private static final String LOG_FILE = "dpi-traffic-log.csv";
    private static boolean headerWritten = false;

    public static synchronized void log(
            String srcIp, int srcPort,
            String dstIp, int dstPort,
            String protocol,
            List<String> alerts
    ) {
        try (FileWriter writer = new FileWriter(LOG_FILE, true)) {

            if (!headerWritten) {
                writer.write("Timestamp,Source,Destination,Protocol,Alerts\n");
                headerWritten = true;
            }

            String timestamp = LocalDateTime.now()
                    .format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);

            writer.write(String.format(
                    "%s,%s:%d,%s:%d,%s,%s\n",
                    timestamp,
                    srcIp, srcPort,
                    dstIp, dstPort,
                    protocol,
                    alerts.isEmpty() ? "None" : alerts
            ));

        } catch (IOException e) {
            System.err.println("Logging failed: " + e.getMessage());
        }
    }
}