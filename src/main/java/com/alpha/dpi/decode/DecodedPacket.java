package com.alpha.dpi.decode;
import com.alpha.dpi.tls.TlsInfo;
import com.alpha.dpi.dns.DnsInfo;

public class DecodedPacket {

    private TlsInfo tlsInfo;
    private DnsInfo dnsInfo;
    private FrameInfo frameInfo;
    private IpInfo ipInfo;
    private TcpInfo tcpInfo;
    private UdpInfo udpInfo;
    private IcmpInfo icmpInfo;

    private byte[] payload;
    private long timestamp;

    public FrameInfo getFrameInfo() { return frameInfo; }
    public void setFrameInfo(FrameInfo frameInfo) { this.frameInfo = frameInfo; }

    public IpInfo getIpInfo() { return ipInfo; }
    public void setIpInfo(IpInfo ipInfo) { this.ipInfo = ipInfo; }

    public TcpInfo getTcpInfo() { return tcpInfo; }
    public void setTcpInfo(TcpInfo tcpInfo) { this.tcpInfo = tcpInfo; }

    public UdpInfo getUdpInfo() { return udpInfo; }
    public void setUdpInfo(UdpInfo udpInfo) { this.udpInfo = udpInfo; }

    public IcmpInfo getIcmpInfo() { return icmpInfo; }
    public void setIcmpInfo(IcmpInfo icmpInfo) { this.icmpInfo = icmpInfo; }

    public byte[] getPayload() { return payload; }
    public void setPayload(byte[] payload) { this.payload = payload; }

    public long getTimestamp() { return timestamp; }
    public void setTimestamp(long timestamp) { this.timestamp = timestamp; }

    public DnsInfo getDnsInfo() {
        return dnsInfo;
    }

    public void setDnsInfo(DnsInfo dnsInfo) {
        this.dnsInfo = dnsInfo;
    }
    public TlsInfo getTlsInfo() {
        return tlsInfo;
    }

    public void setTlsInfo(TlsInfo tlsInfo) {
        this.tlsInfo = tlsInfo;
    }
    // Convenience helpers
    public boolean hasTcp() { return tcpInfo != null; }
    public boolean hasUdp() { return udpInfo != null; }
    public boolean hasIp() { return ipInfo != null; }
}