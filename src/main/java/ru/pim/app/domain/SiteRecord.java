package ru.pim.app.domain;

import java.util.List;
import java.util.Map;

public record SiteRecord(long id, String name, String baseUrl, List<String> startUrls, int maxDepth, String scheduleCron,
                         String authType, boolean enabled, Map<String, Object> auth) { }
