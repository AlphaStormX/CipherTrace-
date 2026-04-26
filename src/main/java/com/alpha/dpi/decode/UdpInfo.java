package com.alpha.dpi.decode;

public class UdpInfo {

    private int srcPort;
    private int dstPort;
    private int length;

    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }

    public int getDstPort() { return dstPort; }
    public void setDstPort(int dstPort) { this.dstPort = dstPort; }

    public int getLength() { return length; }
    public void setLength(int length) { this.length = length; }
}