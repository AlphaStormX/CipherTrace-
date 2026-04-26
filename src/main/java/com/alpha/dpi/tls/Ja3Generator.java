package com.alpha.dpi.tls;

import java.security.MessageDigest;
import java.util.List;
import java.util.stream.Collectors;

public class Ja3Generator {

    public static void generate(TlsInfo tls) {

        if (tls == null || tls.getCipherSuites() == null) return;

        String version = tls.getTlsVersion() != null
                ? tls.getTlsVersion().replace("TLSv", "")
                : "0";

        String ciphers = join(tls.getCipherSuites());

        // Extensions, curves, point formats not parsed yet → empty
        String extensions = "";
        String curves = "";
        String points = "";

        String ja3 = String.join(",",
                version,
                ciphers,
                extensions,
                curves,
                points
        );

        tls.setJa3(ja3);
        tls.setJa3Hash(md5(ja3));
    }

    private static String join(List<Integer> list) {
        return list.stream()
                .map(String::valueOf)
                .collect(Collectors.joining("-"));
    }

    private static String md5(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] hash = md.digest(input.getBytes());
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }
}