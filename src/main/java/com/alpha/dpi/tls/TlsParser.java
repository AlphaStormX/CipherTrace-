package com.alpha.dpi.tls;

import com.alpha.dpi.tls.Ja3Generator;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class TlsParser {

    public static TlsInfo parse(byte[] payload) {

        if (payload == null || payload.length < 5) return null;

        // TLS record type 22 = handshake
        if ((payload[0] & 0xFF) != 0x16) return null;

        ByteBuffer buf = ByteBuffer.wrap(payload);

        buf.get(); // record type
        int major = buf.get();
        int minor = buf.get();

        String version = "TLSv" + major + "." + minor;

        buf.getShort(); // record length

        int handshakeType = buf.get();
        if (handshakeType != 0x01) return null; // ClientHello

        buf.get(new byte[3]); // handshake length

        TlsInfo info = new TlsInfo();
        info.setTlsVersion(version);

        buf.getShort(); // client version
        buf.position(buf.position() + 32); // random

        // Session ID
        int sessionLen = buf.get() & 0xFF;
        buf.position(buf.position() + sessionLen);

        // Cipher suites
        int cipherLen = buf.getShort() & 0xFFFF;
        List<Integer> ciphers = new ArrayList<>();
        for (int i = 0; i < cipherLen; i += 2) {
            ciphers.add(buf.getShort() & 0xFFFF);
        }
        info.setCipherSuites(ciphers);

        // Compression
        int compLen = buf.get() & 0xFF;
        buf.position(buf.position() + compLen);

        // Extensions
        int extLen = buf.getShort() & 0xFFFF;
        int limit = buf.position() + extLen;

        while (buf.position() + 4 <= limit) {
            int type = buf.getShort() & 0xFFFF;
            int len = buf.getShort() & 0xFFFF;

            if (type == 0x0000) { // SNI
                buf.getShort(); // list length
                buf.get(); // name type
                int nameLen = buf.getShort() & 0xFFFF;
                byte[] name = new byte[nameLen];
                buf.get(name);
                info.setSni(new String(name, StandardCharsets.US_ASCII));
                break;
            } else {
                buf.position(buf.position() + len);
            }
        }
        Ja3Generator.generate(info);
        return info;
    }
}