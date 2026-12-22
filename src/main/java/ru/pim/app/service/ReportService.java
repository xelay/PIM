package ru.pim.app.service;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.options.WaitUntilState;
import java.io.ByteArrayOutputStream;
import java.time.Instant;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.FillPatternType;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.IndexedColors;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class ReportService {
    private final JdbcTemplate jdbc;
    public ReportService(JdbcTemplate jdbc) { this.jdbc=jdbc; }

    private static final List<String> FIELDS = List.of("site_name","kind","url","current_hash","approved_hash",
            "first_seen","last_seen","missing","status","rationale","ignored_rule_id");

    private List<Map<String,Object>> inventory() {
        return jdbc.queryForList("""
                SELECT s.name site_name,r.kind,r.url,r.current_hash,r.approved_hash,r.first_seen,r.last_seen,
                    r.missing,e.status,e.rationale,e.ignored_rule_id
                FROM resources r JOIN sites s ON s.id=r.site_id
                LEFT JOIN events e ON e.id=(SELECT MAX(ev.id) FROM events ev WHERE ev.resource_id=r.id)
                ORDER BY s.name,r.kind,r.url
                """);
    }

    public byte[] inventoryCsv() {
        StringBuilder csv = new StringBuilder("site,kind,url,current_sha256,approved_sha256,first_seen,last_seen,missing,status,rationale,ignored_rule_id\r\n");
        for (var item : inventory()) {
            for (int i = 0; i < FIELDS.size(); i++) {
                if (i > 0) csv.append(',');
                String text = java.util.Objects.toString(item.get(FIELDS.get(i)), "");
                if (!text.isEmpty() && "=+-@".indexOf(text.charAt(0)) >= 0) text = "'" + text;
                csv.append('"').append(text.replace("\"", "\"\"")).append('"');
            }
            csv.append("\r\n");
        }
        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    public byte[] inventoryXlsx() {
        List<Map<String,Object>> rows = inventory();
        try (XSSFWorkbook workbook=new XSSFWorkbook();ByteArrayOutputStream output=new ByteArrayOutputStream()) {
            var sheet=workbook.createSheet("Реестр ресурсов");
            CellStyle header=workbook.createCellStyle();header.setFillForegroundColor(IndexedColors.DARK_GREEN.getIndex());header.setFillPattern(FillPatternType.SOLID_FOREGROUND);
            Font font=workbook.createFont();font.setBold(true);font.setColor(IndexedColors.WHITE.getIndex());header.setFont(font);
            String[] columns={"Сайт","Тип","URL","Текущий SHA-256","Утверждённый SHA-256","Впервые обнаружен","Последнее наблюдение",
                    "Отсутствует","Статус события","Обоснование","Правило подавления email"};
            Row first=sheet.createRow(0);for(int i=0;i<columns.length;i++){var cell=first.createCell(i);cell.setCellValue(columns[i]);cell.setCellStyle(header);}
            int rowNumber = 1;
            for (var item : rows) {
                Row row = sheet.createRow(rowNumber++);
                for (int i = 0; i < FIELDS.size(); i++) {
                    Object value = item.get(FIELDS.get(i));
                    if (value == null) continue;
                    String text = value.toString();
                    if (text.length() > 32767) text = text.substring(0, 32766) + "…";
                    row.createCell(i).setCellValue(text);
                }
            }
            sheet.createFreezePane(0,1);sheet.setAutoFilter(new org.apache.poi.ss.util.CellRangeAddress(0,Math.max(0,rows.size()),0,columns.length-1));
            for(int i=0;i<columns.length;i++)sheet.setColumnWidth(i,i==2?80*256:(i==0?25*256:24*256));
            workbook.write(output);return output.toByteArray();
        }catch(Exception ex){throw new IllegalStateException("Could not build XLSX report",ex);}
    }

    public byte[] coveragePdf() {
        List<Map<String,Object>> sites=jdbc.queryForList("SELECT s.id,s.name,s.base_url,s.max_depth,s.notification_email,(SELECT status FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) last_status,(SELECT pages_total FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) pages_total,(SELECT pages_verified FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) pages_verified,(SELECT MAX(started_at) FROM scans sc WHERE sc.site_id=s.id) last_scan FROM sites s ORDER BY s.name");
        List<Map<String,Object>> events=jdbc.queryForList("SELECT e.kind,e.status,e.title,e.created_at,s.name site_name,r.url resource_url,e.rationale,e.decided_by,e.ignored_rule_id FROM events e JOIN sites s ON s.id=e.site_id LEFT JOIN resources r ON r.id=e.resource_id ORDER BY e.created_at DESC,e.id DESC LIMIT 300");
        int resources=jdbc.queryForObject("SELECT COUNT(*) FROM resources",Integer.class);
        int unverified=jdbc.queryForObject("SELECT COUNT(*) FROM scans WHERE status='UNVERIFIED'",Integer.class);
        int pending=jdbc.queryForObject("SELECT COUNT(*) FROM events WHERE status IN ('OPEN','IN_PROGRESS')",Integer.class);
        String html=html(sites,events,resources,unverified,pending);
        try(Playwright playwright=Playwright.create()){
            Browser browser=playwright.chromium().launch(new com.microsoft.playwright.BrowserType.LaunchOptions().setHeadless(true).setChromiumSandbox(true));
            try(Page page=browser.newPage()){
                page.setContent(html,new Page.SetContentOptions().setWaitUntil(WaitUntilState.LOAD));
                return page.pdf(new Page.PdfOptions().setFormat("A4").setPrintBackground(true).setPreferCSSPageSize(true));
            }finally{browser.close();}
        }catch(Exception ex){throw new IllegalStateException("Could not build PDF report; verify that Playwright Chromium is installed",ex);}
    }

    private String html(List<Map<String,Object>> sites,List<Map<String,Object>> events,int resources,int unverified,int pending){
        StringBuilder out=new StringBuilder("<!doctype html><html lang='ru'><head><meta charset='utf-8'><style>@page{size:A4;margin:16mm}body{font-family:Arial,'Liberation Sans',sans-serif;color:#173b2c;font-size:10px}h1{font-size:23px;margin:0 0 5px}h2{font-size:15px;margin:24px 0 9px}.muted{color:#718078;font-size:9px}.stats{display:flex;gap:12px;margin:18px 0}.stat{border:1px solid #dfe9e1;border-radius:6px;padding:12px;flex:1}.num{font-size:19px;font-weight:bold;margin-top:5px}table{width:100%;border-collapse:collapse;font-size:8px}th{text-align:left;background:#eaf3eb;color:#345a42;padding:7px;border-bottom:1px solid #cddbd0}td{padding:7px;border-bottom:1px solid #e8eee9;vertical-align:top;word-break:break-word}tr{page-break-inside:avoid}.footer{margin-top:20px;border-top:1px solid #dfe9e1;padding-top:8px;color:#718078;font-size:8px}</style></head><body>");
        out.append("<h1>Отчёт мониторинга PIM</h1><p class='muted'>Сформирован: ").append(esc(Instant.now().toString())).append("</p>");
        out.append("<div class='stats'><div class='stat'>Сайты<div class='num'>").append(sites.size()).append("</div></div><div class='stat'>Ресурсы<div class='num'>").append(resources).append("</div></div><div class='stat'>Открытые события<div class='num'>").append(pending).append("</div></div><div class='stat'>Непроверенные обходы<div class='num'>").append(unverified).append("</div></div></div>");
        out.append("<h2>Покрытие сайтов</h2><table><thead><tr><th>Сайт</th><th>URL</th><th>Глубина</th><th>Проверено страниц</th><th>Последняя проверка</th><th>Получатель email</th></tr></thead><tbody>");
        for(Map<String,Object> site:sites)out.append("<tr><td>").append(esc(value(site,"name"))).append("</td><td>").append(esc(value(site,"base_url"))).append("</td><td>").append(esc(value(site,"max_depth"))).append("</td><td>").append(esc(value(site,"pages_verified"))).append(" / ").append(esc(value(site,"pages_total"))).append(" · ").append(esc(value(site,"last_status"))).append("</td><td>").append(esc(value(site,"last_scan"))).append("</td><td>").append(esc(value(site,"notification_email"))).append("</td></tr>");
        out.append("</tbody></table><h2>События и решения</h2><p class='muted'>В сводке приведены последние 300 событий.</p><table><thead><tr><th>Дата</th><th>Сайт</th><th>Тип</th><th>Событие</th><th>Ресурс</th><th>Статус</th><th>Ответственный и обоснование</th></tr></thead><tbody>");
        for(Map<String,Object> event:events)out.append("<tr><td>").append(esc(value(event,"created_at"))).append("</td><td>").append(esc(value(event,"site_name"))).append("</td><td>").append(esc(value(event,"kind"))).append("</td><td>").append(esc(value(event,"title"))).append(value(event,"ignored_rule_id")==null ? "" : " · email подавлен правилом №" + esc(value(event,"ignored_rule_id"))).append("</td><td>").append(esc(value(event,"resource_url"))).append("</td><td>").append(esc(value(event,"status"))).append("</td><td>").append(esc(value(event,"decided_by"))).append(" ").append(esc(value(event,"rationale"))).append("</td></tr>");
        out.append("</tbody></table><p class='footer'>PIM сохраняет свидетельства для внутреннего разбора. Этот отчёт не является подтверждением соответствия PCI DSS.</p></body></html>");return out.toString();
    }
    private Object value(Map<String,Object> row,String key){return row.containsKey(key)?row.get(key):row.get(key.toUpperCase());}
    private String esc(Object value){if(value==null)return "—";return value.toString().replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&#39;");}
}
