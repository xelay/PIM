package ru.pim.app.service;

import java.util.List;
import java.util.Map;
import org.quartz.CronScheduleBuilder;
import org.quartz.JobBuilder;
import org.quartz.JobKey;
import org.quartz.Scheduler;
import org.quartz.TriggerBuilder;
import org.quartz.TriggerKey;
import org.springframework.context.event.EventListener;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import ru.pim.app.domain.SiteRecord;

@Service
public class SiteScheduleService {
    private final Scheduler scheduler;
    private final JdbcTemplate jdbc;
    public SiteScheduleService(Scheduler scheduler, JdbcTemplate jdbc) { this.scheduler = scheduler; this.jdbc = jdbc; }

    @EventListener(ApplicationReadyEvent.class)
    public void restoreJobs() {
        for (Map<String, Object> row : jdbc.queryForList("SELECT id,schedule_cron FROM sites WHERE enabled=TRUE AND archived=FALSE")) {
            long id = ((Number) value(row, "id")).longValue();
            schedule(id, String.valueOf(value(row, "schedule_cron")));
        }
    }

    public void schedule(long siteId, String cron) {
        try {
            JobKey jobKey = JobKey.jobKey("site-" + siteId, "site-scans");
            TriggerKey triggerKey = TriggerKey.triggerKey("site-" + siteId, "site-scans");
            var detail = JobBuilder.newJob(SiteScanJob.class).withIdentity(jobKey).usingJobData("siteId", siteId).build();
            var trigger = TriggerBuilder.newTrigger().withIdentity(triggerKey).forJob(detail)
                    .withSchedule(CronScheduleBuilder.cronSchedule(cron).inTimeZone(java.util.TimeZone.getTimeZone("UTC")).withMisfireHandlingInstructionDoNothing()).build();
            if (scheduler.checkExists(jobKey)) scheduler.deleteJob(jobKey);
            scheduler.scheduleJob(detail, trigger);
        } catch (Exception ex) { throw new IllegalStateException("Unable to schedule site scan: " + ex.getMessage(), ex); }
    }

    public void remove(long siteId) {
        try { scheduler.deleteJob(JobKey.jobKey("site-" + siteId, "site-scans")); }
        catch (Exception ex) { throw new IllegalStateException("Unable to remove scan schedule", ex); }
    }

    private Object value(Map<String, Object> row, String key) {
        return row.containsKey(key) ? row.get(key) : row.get(key.toUpperCase());
    }
}
