package ru.pim.app.service;

import org.quartz.Job;
import org.quartz.JobExecutionContext;
import org.springframework.beans.factory.annotation.Autowired;

@org.quartz.DisallowConcurrentExecution
public class SiteScanJob implements Job {
    @Autowired private ScanService scanService;
    @Override public void execute(JobExecutionContext context) {
        long siteId = context.getMergedJobDataMap().getLong("siteId");
        try { scanService.run(siteId, null); }
        catch (Exception ex) { System.err.printf("Scheduled PIM scan failed for site %d: %s%n", siteId, ex.getMessage()); }
    }
}
