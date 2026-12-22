package ru.pim.app;

import static com.microsoft.playwright.assertions.PlaywrightAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;

@EnabledIfSystemProperty(named = "pim.browser.tests", matches = "true")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1",
        "spring.datasource.url=jdbc:h2:mem:ui;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "pim.admin.username=testadmin", "pim.admin.password=test-password",
        "pim.analyst.username=testanalyst", "pim.analyst.password=analyst-password",
        "pim.encryption-key=" + PimApiIntegrationTest.KEY,
        "spring.mail.host=", "spring.quartz.auto-startup=false"})
class PimUiIntegrationTest {
    @LocalServerPort int port;
    @Autowired JdbcTemplate jdbc;

    @Test void operatorCanNavigateConfigureReviewAndSwitchAccounts() {
        List<String> errors = new ArrayList<>();
        try (Playwright playwright = Playwright.create();
             Browser browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setChromiumSandbox(true));
             Page page = browser.newPage()) {
            page.setDefaultTimeout(7000);
            page.onPageError(errors::add);
            page.navigate("http://127.0.0.1:" + port + "/");
            login(page, "testadmin", "test-password");
            page.click("[data-view=admin]");
            assertThat(page.locator("#webhook-form")).isVisible();
            page.fill("#webhook-endpoint", "https://express.corp/test");
            page.fill("#webhook-secret", "test-only");
            page.click("#webhook-form button[type=submit]");
            assertThat(page.locator("#webhook-state")).containsText("секрет сохранён");

            page.click("[data-view=sites]");
            page.click("#view-sites [data-action=new-site]");
            page.fill("#site-form [name=name]", "Fixture");
            page.fill("#site-form [name=url]", "https://8.8.8.8/");
            page.fill("#site-form [name=notificationEmail]", "fixture@example.com");
            page.click("#save-site");
            assertThat(page.locator("#site-table")).containsText("Fixture");
            long site = jdbc.queryForObject("SELECT id FROM sites WHERE name='Fixture'", Long.class);
            jdbc.update("INSERT INTO scans(site_id,status,started_at) VALUES(?,'UNVERIFIED',CURRENT_TIMESTAMP)", site);
            jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash,evidence) VALUES(?,'JS','app.js','version1','first code')", site);
            jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,'HEADER','index.html','head')", site);
            long script = jdbc.queryForObject("SELECT id FROM resources WHERE site_id=? AND kind='JS'", Long.class, site);
            jdbc.update("INSERT INTO events(site_id,resource_id,kind,new_hash,title) VALUES(?,?,'NEW','version1','Script event')",site,script);
            page.click("[data-view=scripts]");
            assertThat(page.locator("#resource-table tbody tr")).hasCount(1);
            page.click("#resource-table [data-resource]");
            assertThat(page.locator(".code-block")).containsText("first code");
            page.click(".modal-close");
            page.click("[data-view=headers]");
            assertThat(page.locator("#header-table")).containsText("index.html");
            page.click("[data-view=events]");
            page.click("#event-table [data-event]");
            page.click("#detail-approve");
            page.fill("#decision-rationale","Reviewed fixture");
            page.click("#save-decision");
            assertThat(page.locator("#event-table")).containsText("Все изменения уже рассмотрены");
            jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,'WASM','z.wasm','v2'),(?,'JS','b.js','v3'),(?,'JS','c.js','v4')",site,site,site);
            page.click("[data-view=scripts]");
            assertThat(page.locator("#resource-table tbody tr")).hasCount(4);
            assertThat(page.locator("#resource-table tr:has-text('app.js') input")).isDisabled();
            page.check("#resource-table tr:has-text('b.js') input");
            page.click("[data-sort=site]");
            assertThat(page.locator("#resource-table tbody tr").first()).containsText("app.js");
            page.click("[data-sort=site]");
            assertThat(page.locator("#resource-table tbody tr").first()).containsText("z.wasm");
            assertThat(page.locator("#resource-table tr:has-text('b.js') input")).isChecked();
            page.check("#select-visible");
            assertThat(page.locator("#selection-count")).containsText("3");
            page.uncheck("#resource-table tr:has-text('c.js') input");
            page.click("#approve-selected");
            page.fill("#decision-rationale","Batch approval");
            page.click("#save-decision");
            assertThat(page.locator("#resource-table tbody input:enabled")).hasCount(1);
            assertThat(page.locator("#resource-table tr:has-text('c.js') input")).isEnabled();
            page.click("[data-view=overview]");
            assertThat(page.locator("#coverage .coverage-pill")).containsText("Не проверен");
            jdbc.update("INSERT INTO scans(site_id,status,started_at,pages_total,pages_verified) VALUES(?,'COMPLETE',CURRENT_TIMESTAMP,1,1)", site);
            page.click("[data-view=sites]");
            assertThat(page.locator("#site-table .pill")).containsText("Без отклонений");
            page.click("#site-table [data-baseline]");
            page.fill("#decision-rationale","Baseline approval");
            page.click("#save-decision");
            assertThat(page.locator("#decision-rationale")).isHidden();
            page.click("[data-view=reports]");
            page.click("#show-audit");
            assertThat(page.locator("#audit-table")).containsText("APPROVE");
            assertThat(page.locator("#audit-table")).containsText("APPROVE_BASELINE");
            page.click("[data-view=admin]");
            assertThat(page.locator("#webhook-form")).isVisible();
            page.click("#new-ignore-rule");
            page.fill("#ignore-form [name=pattern]","https://8.8.8.8/script.js");
            page.fill("#ignore-form [name=rationale]","Test rule");
            page.click("#save-ignore-rule");
            assertThat(page.locator("#ignore-rule-table")).containsText("Test rule");
            page.onceDialog(dialog -> dialog.accept());
            page.click("[data-disable-rule]");
            assertThat(page.locator("#ignore-rule-table")).containsText("Отключено");
            page.click("#logout");
            login(page, "testanalyst", "analyst-password");
            assertThat(page.locator("#view-overview")).isVisible();
            assertThat(page.locator("[data-view=admin]")).isHidden();
            assertThat(page.locator("#webhook-form")).isHidden();
            assertTrue(errors.isEmpty(), errors.toString());
        }
    }

    private void login(Page page, String name, String password) {
        page.fill("#login-user", name);
        page.fill("#login-password", password);
        page.click("#login-form button[type=submit]");
        assertThat(page.locator("#user-name")).hasText(name);
    }
}
