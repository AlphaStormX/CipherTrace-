package com.alpha.dpi.decode;

public class IpInfo {

    private String srcIp;
    private String dstIp;
    private int ttl;
    private int totalLength;
    private boolean ipv6;

    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }

    public String getDstIp() { return dstIp; }
    public void setDstIp(String dstIp) { this.dstIp = dstIp; }

    public int getTtl() { return ttl; }
    public void setTtl(int ttl) { this.ttl = ttl; }

    public int getTotalLength() { return totalLength; }
    public void setTotalLength(int totalLength) { this.totalLength = totalLength; }

    public boolean isIpv6() { return ipv6; }
    public void setIpv6(boolean ipv6) { this.ipv6 = ipv6; }
}