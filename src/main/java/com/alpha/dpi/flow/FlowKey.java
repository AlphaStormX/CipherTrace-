package com.alpha.dpi.flow;

import java.util.Objects;

public class FlowKey {

    public final String ipA;
    public final String ipB;
    public final int portA;
    public final int portB;
    public final String protocol;

    public FlowKey(String srcIp, String dstIp, int srcPort, int dstPort, String protocol) {

        // Normalize order (ensures bidirectional equality)
        boolean swap =
                srcIp.compareTo(dstIp) > 0 ||
                        (srcIp.equals(dstIp) && srcPort > dstPort);

        if (swap) {
            this.ipA = dstIp;
            this.ipB = srcIp;
            this.portA = dstPort;
            this.portB = srcPort;
        } else {
            this.ipA = srcIp;
            this.ipB = dstIp;
            this.portA = srcPort;
            this.portB = dstPort;
        }

        this.protocol = protocol;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FlowKey)) return false;
        FlowKey key = (FlowKey) o;
        return portA == key.portA &&
                portB == key.portB &&
                Objects.equals(ipA, key.ipA) &&
                Objects.equals(ipB, key.ipB) &&
                Objects.equals(protocol, key.protocol);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ipA, ipB, portA, portB, protocol);
    }
}