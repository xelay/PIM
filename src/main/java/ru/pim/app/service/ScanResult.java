package ru.pim.app.service;

import java.util.List;

public record ScanResult(List<ScanObservation> observations, int pagesTotal, int pagesVerified, int errors, String message) { }
