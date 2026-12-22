package ru.pim.app.service;

import java.text.ParseException;
import java.util.Date;
import java.util.Map;
import java.util.TimeZone;
import org.quartz.CronExpression;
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

@Service
public class SiteScheduleService {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(SiteScheduleService.class);
    private final Scheduler scheduler;
    private final JdbcTemplate jdbc;
    public SiteScheduleService(Scheduler scheduler, JdbcTemplate jdbc) { this.scheduler = scheduler; this.jdbc = jdbc; }

    static void validateSchedule(String cron) {
        if (cron.isBlank() || cron.length() > 120) throw new IllegalArgumentException("Invalid schedule length");
        try {
            CronExpression expression = new CronExpression(cron);
            expression.setTimeZone(TimeZone.getTimeZone("UTC"));
            if (expression.getNextValidTimeAfter(new Date()) == null)
                throw new IllegalArgumentException("Schedule has no future runs");
        } catch (ParseException ex) {
            throw new IllegalArgumentException("Schedule must be a valid Quartz cron expression");
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void restoreJobs() {
        for (Map<String, Object> row : jdbc.queryForList("SELECT id,schedule_cron FROM sites WHERE enabled=TRUE AND archived=FALSE")) {
            long id = ((Number) value(row, "id")).longValue();
            String cron = String.valueOf(value(row, "schedule_cron"));
            try {
                validateSchedule(cron);
                schedule(id, cron);
            } catch (IllegalArgumentException ex) {
                log.warn("Skipping invalid schedule for site {}: {}", id, ex.getMessage());
            }
        }
    }

    public void schedule(long siteId, String cron) {
        try {
            JobKey jobKey = JobKey.jobKey("site-" + siteId, "site-scans");
            TriggerKey triggerKey = TriggerKey.triggerKey("site-" + siteId, "site-scans");
            var detail = JobBuilder.newJob(SiteScanJob.class).withIdentity(jobKey).usingJobData("siteId", siteId).build();
            var trigger = TriggerBuilder.newTrigger().withIdentity(triggerKey).forJob(detail)
                    .withSchedule(CronScheduleBuilder.cronSchedule(cron).inTimeZone(java.util.TimeZone.getTimeZone("UTC")).withMisfireHandlingInstructionDoNothing()).build();
            if (!scheduler.checkExists(triggerKey)) scheduler.scheduleJob(detail, trigger);
            else scheduler.rescheduleJob(triggerKey, trigger);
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
