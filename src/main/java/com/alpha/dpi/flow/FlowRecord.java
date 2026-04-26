package com.alpha.dpi.flow;
import com.alpha.dpi.anomaly.AnomalyType;
import java.util.EnumSet;
import com.alpha.dpi.app.AppType;
public class FlowRecord {

    public EnumSet<AnomalyType> anomalies = EnumSet.noneOf(AnomalyType.class);
    public AppType application = AppType.UNKNOWN;
    // Service & attribution
    public String service;      // HTTPS, DNS, QUIC, etc.
    public String site;         // google.com, spotify.com

    // Timing
    public long startTime;
    public long lastSeen;

    // Counters
    public long packetCount;
    public long byteCount;
    public long uploadBytes;
    public long downloadBytes;

    // Flags
    public boolean suspicious;

    public FlowRecord(long now) {
        this.startTime = now;
        this.lastSeen = now;
    }

    public double durationSeconds() {
        return (lastSeen - startTime) / 1000.0;
    }

    public long bytesKb() {
        return byteCount / 1024;
    }
}