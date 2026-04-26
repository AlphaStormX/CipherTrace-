package com.alpha.dpi.tls;

import java.util.List;

public class TlsInfo {

    private String ja3;
    private String ja3Hash;
    private String sni;
    private String tlsVersion;
    private List<Integer> cipherSuites;

    public String getSni() {
        return sni;
    }

    public void setSni(String sni) {
        this.sni = sni;
    }

    public String getTlsVersion() {
        return tlsVersion;
    }

    public void setTlsVersion(String tlsVersion) {
        this.tlsVersion = tlsVersion;
    }

    public List<Integer> getCipherSuites() {
        return cipherSuites;
    }

    public void setCipherSuites(List<Integer> cipherSuites) {
        this.cipherSuites = cipherSuites;
    }
    public String getJa3() {
        return ja3;
    }

    public void setJa3(String ja3) {
        this.ja3 = ja3;
    }

    public String getJa3Hash() {
        return ja3Hash;
    }

    public void setJa3Hash(String ja3Hash) {
        this.ja3Hash = ja3Hash;
    }
}