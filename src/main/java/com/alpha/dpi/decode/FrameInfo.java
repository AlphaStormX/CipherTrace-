package com.alpha.dpi.decode;

public class FrameInfo {

    private String srcMac;
    private String dstMac;
    private String etherType;
    private int frameLength;

    public String getSrcMac() { return srcMac; }
    public void setSrcMac(String srcMac) { this.srcMac = srcMac; }

    public String getDstMac() { return dstMac; }
    public void setDstMac(String dstMac) { this.dstMac = dstMac; }

    public String getEtherType() { return etherType; }
    public void setEtherType(String etherType) { this.etherType = etherType; }

    public int getFrameLength() { return frameLength; }
    public void setFrameLength(int frameLength) { this.frameLength = frameLength; }
}