package com.alpha.dpi.decode;

public class TcpInfo {

    private int srcPort;
    private int dstPort;

    private long sequenceNumber;
    private long acknowledgmentNumber;

    private int windowSize;

    private boolean syn;
    private boolean ack;
    private boolean fin;
    private boolean rst;
    private boolean psh;
    private boolean urg;

    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }

    public int getDstPort() { return dstPort; }
    public void setDstPort(int dstPort) { this.dstPort = dstPort; }

    public long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(long sequenceNumber) { this.sequenceNumber = sequenceNumber; }

    public long getAcknowledgmentNumber() { return acknowledgmentNumber; }
    public void setAcknowledgmentNumber(long acknowledgmentNumber) {
        this.acknowledgmentNumber = acknowledgmentNumber;
    }

    public int getWindowSize() { return windowSize; }
    public void setWindowSize(int windowSize) { this.windowSize = windowSize; }

    public boolean isSyn() { return syn; }
    public void setSyn(boolean syn) { this.syn = syn; }

    public boolean isAck() { return ack; }
    public void setAck(boolean ack) { this.ack = ack; }

    public boolean isFin() { return fin; }
    public void setFin(boolean fin) { this.fin = fin; }

    public boolean isRst() { return rst; }
    public void setRst(boolean rst) { this.rst = rst; }

    public boolean isPsh() { return psh; }
    public void setPsh(boolean psh) { this.psh = psh; }

    public boolean isUrg() { return urg; }
    public void setUrg(boolean urg) { this.urg = urg; }
}