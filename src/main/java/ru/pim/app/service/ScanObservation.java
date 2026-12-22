package ru.pim.app.service;

public record ScanObservation(String kind, String url, String hash, String evidence, String metadataJson) { }
