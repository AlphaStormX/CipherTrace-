package com.alpha.dpi.app;

import com.alpha.dpi.flow.FlowRecord;

public class AppClassifier {

    public static AppType classify(FlowRecord flow) {

        String site = flow.site != null ? flow.site.toLowerCase() : "";

        // =========================
        // Spotify
        // =========================
        if (site.contains("spotify")) {
            return AppType.SPOTIFY;
        }

        // =========================
        // YouTube / Google Video
        // =========================
        if (site.contains("googlevideo") ||
                site.contains("youtube") ||
                site.contains("ytimg")) {
            return AppType.YOUTUBE;
        }

        // =========================
        // JetBrains
        // =========================
        if (site.contains("jetbrains")) {
            return AppType.JETBRAINS;
        }

        // =========================
        // Microsoft / Bing
        // =========================
        if (site.contains("microsoft") ||
                site.contains("bing") ||
                site.contains("msn")) {
            return AppType.MICROSOFT;
        }

        // =========================
        // Generic browser HTTPS
        // =========================
        if (flow.service != null &&
                flow.service.contains("HTTPS")) {
            return AppType.BROWSER;
        }

        return AppType.UNKNOWN;
    }
}