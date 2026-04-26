package com.alpha.dpi.decode;

import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.DnsPacket;
import com.alpha.dpi.dns.DnsInfo;
import com.alpha.dpi.tls.TlsInfo;
import com.alpha.dpi.tls.TlsParser;

public class PacketDecoder {

    public static DecodedPacket decode(Packet packet) {

        DecodedPacket decoded = new DecodedPacket();
        decoded.setTimestamp(System.currentTimeMillis());

        // =========================
        // Layer 2 – Ethernet
        // =========================
        if (packet.contains(EthernetPacket.class)) {
            EthernetPacket eth = packet.get(EthernetPacket.class);

            FrameInfo frame = new FrameInfo();
            frame.setSrcMac(eth.getHeader().getSrcAddr().toString());
            frame.setDstMac(eth.getHeader().getDstAddr().toString());

            EtherType type = eth.getHeader().getType();
            frame.setEtherType(type != null ? type.name() : "UNKNOWN");
            frame.setFrameLength(packet.length());

            decoded.setFrameInfo(frame);
        }

        // =========================
        // Layer 3 – IPv4
        // =========================
        if (packet.contains(IpV4Packet.class)) {
            IpV4Packet ip4 = packet.get(IpV4Packet.class);

            IpInfo ip = new IpInfo();
            ip.setSrcIp(ip4.getHeader().getSrcAddr().getHostAddress());
            ip.setDstIp(ip4.getHeader().getDstAddr().getHostAddress());
            ip.setTtl(ip4.getHeader().getTtlAsInt());
            ip.setTotalLength(ip4.getHeader().getTotalLengthAsInt());
            ip.setIpv6(false);

            decoded.setIpInfo(ip);
        }

        // =========================
        // Layer 3 – IPv6
        // =========================
        if (packet.contains(IpV6Packet.class)) {
            IpV6Packet ip6 = packet.get(IpV6Packet.class);

            IpInfo ip = new IpInfo();
            ip.setSrcIp(ip6.getHeader().getSrcAddr().getHostAddress());
            ip.setDstIp(ip6.getHeader().getDstAddr().getHostAddress());
            ip.setTtl(ip6.getHeader().getHopLimitAsInt());
            ip.setIpv6(true);

            decoded.setIpInfo(ip);
        }

        // =========================
        // Layer 4 – TCP
        // =========================
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcpPkt = packet.get(TcpPacket.class);
            TcpPacket.TcpHeader h = tcpPkt.getHeader();

            TcpInfo tcp = new TcpInfo();
            tcp.setSrcPort(h.getSrcPort().valueAsInt());
            tcp.setDstPort(h.getDstPort().valueAsInt());

            tcp.setSequenceNumber(h.getSequenceNumber());
            tcp.setAcknowledgmentNumber(h.getAcknowledgmentNumber());
            tcp.setWindowSize(h.getWindow());

            tcp.setSyn(h.getSyn());
            tcp.setAck(h.getAck());
            tcp.setFin(h.getFin());
            tcp.setRst(h.getRst());
            tcp.setPsh(h.getPsh());
            tcp.setUrg(h.getUrg());

            decoded.setTcpInfo(tcp);

            if (tcpPkt.getPayload() != null) {
                decoded.setPayload(tcpPkt.getPayload().getRawData());
            }
            // =========================
// TLS inspection (ClientHello)
// =========================
            if (decoded.getPayload() != null) {
                TlsInfo tls = TlsParser.parse(decoded.getPayload());
                if (tls != null) {
                    decoded.setTlsInfo(tls);
                }
            }
        }


        // =========================
        // Layer 4 – UDP
        // =========================
        if (packet.contains(UdpPacket.class)) {
            UdpPacket udpPkt = packet.get(UdpPacket.class);
            UdpPacket.UdpHeader h = udpPkt.getHeader();

            UdpInfo udp = new UdpInfo();
            udp.setSrcPort(h.getSrcPort().valueAsInt());
            udp.setDstPort(h.getDstPort().valueAsInt());
            udp.setLength(h.getLengthAsInt());

            decoded.setUdpInfo(udp);

            if (udpPkt.getPayload() != null) {
                decoded.setPayload(udpPkt.getPayload().getRawData());
            }
        }
        // =========================
// DNS (UDP 53)
// =========================
        if (packet.contains(DnsPacket.class)) {
            DnsPacket dnsPacket = packet.get(DnsPacket.class);
            DnsPacket.DnsHeader header = dnsPacket.getHeader();

            DnsInfo dns = new DnsInfo();
            dns.setResponse(header.isResponse());
            dns.setResponseCode(header.getrCode().value());

            if (!header.getQuestions().isEmpty()) {
                var q = header.getQuestions().get(0);
                dns.setQueryName(q.getQName().getName());
                dns.setQueryType(q.getQType().name());
            }

            decoded.setDnsInfo(dns);
        }




        // =========================
        // Layer 4 – ICMPv4
        // =========================
        if (packet.contains(IcmpV4CommonPacket.class)) {
            IcmpV4CommonPacket icmpPkt =
                    packet.get(IcmpV4CommonPacket.class);

            IcmpInfo icmp = new IcmpInfo();
            icmp.setType(icmpPkt.getHeader().getType().name());
            icmp.setCode(icmpPkt.getHeader().getCode().value());

            decoded.setIcmpInfo(icmp);
        }

        return decoded;
    }
}