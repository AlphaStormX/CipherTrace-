package com.alpha.dpi.anomaly;

import java.util.Set;

public class ServiceReputation {

    // Known legitimate high-bandwidth services
    private static final Set<String> TRUSTED_DOMAINS = Set.of(
            "spotify.com",
            "spotifycdn.com",
            "googlevideo.com",
            "youtube.com",
            "ytimg.com",
            "netflix.com",
            "nflxvideo.net",
            "jetbrains.com",
            "cloudflare.com",
            "akamaized.net",
            "cdn"
    );

    public static boolean isTrusted(String site) {
        if (site == null) return false;
        return TRUSTED_DOMAINS.stream().anyMatch(site::contains);
    }
}