package ru.pim.app.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Service
public class IgnoreRuleService {
    private final JdbcTemplate jdbc;
    private final UrlPolicy policy;
    private final AuditService audit;
    public IgnoreRuleService(JdbcTemplate jdbc,UrlPolicy policy,AuditService audit){this.jdbc=jdbc;this.policy=policy;this.audit=audit;}

    public List<Map<String,Object>> list() {
        return lower(jdbc.queryForList("""
                SELECT r.id,r.site_id,r.match_type,r.pattern,r.rationale,r.author,r.include_descendants,
                    (r.active AND r.expires_at>CURRENT_TIMESTAMP) active,r.created_at,r.expires_at,
                    r.disabled_at,r.disabled_by,s.name site_name
                FROM ignore_rules r JOIN sites s ON s.id=r.site_id ORDER BY active DESC,r.created_at DESC
                """));
    }

    public Map<String,Object> create(Map<String,Object> body,Authentication auth){
        long siteId=number(body.get("siteId"),"siteId");
        if(jdbc.queryForList("SELECT id FROM sites WHERE id=? AND archived=FALSE",siteId).isEmpty())throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Site not found");
        String type=text(body.get("matchType")).toUpperCase(Locale.ROOT);String pattern=text(body.get("pattern")).trim();
        if(!List.of("URL","SHA256","KEY").contains(type))throw new IllegalArgumentException("Match type must be URL, SHA256 or KEY");
        if(pattern.isBlank()||pattern.length()>4096)throw new IllegalArgumentException("Enter a match value no longer than 4096 characters");
        if(type.equals("SHA256")&&!pattern.matches("(?i)[a-f0-9]{64}"))throw new IllegalArgumentException("SHA256 rule must contain a 64-character hexadecimal hash");
        if(type.equals("URL")){pattern=policy.canonicalHttpUrl(pattern).toString();String base=jdbc.queryForObject("SELECT base_url FROM sites WHERE id=?",String.class,siteId);if(!policy.isSameOrigin(base,pattern))throw new IllegalArgumentException("URL rule must target the configured website origin");}
        String rationale=text(body.get("rationale")).trim();if(rationale.length()<5)throw new IllegalArgumentException("Add a rationale of at least five characters");
        int days=body.get("expiresInDays")==null?90:number(body.get("expiresInDays"),"expiresInDays");if(days<1||days>3650)throw new IllegalArgumentException("Expiry must be between 1 and 3650 days");
        boolean descendants=Boolean.parseBoolean(text(body.get("includeDescendants")));
        int count=countMatches(siteId,type,pattern,descendants);
        String finalPattern=pattern;
        org.springframework.jdbc.support.KeyHolder key=new org.springframework.jdbc.support.GeneratedKeyHolder();
        jdbc.update(connection->{var statement=connection.prepareStatement("INSERT INTO ignore_rules(site_id,match_type,pattern,rationale,author,include_descendants,expires_at) VALUES(?,?,?,?,?,?,?)",java.sql.Statement.RETURN_GENERATED_KEYS);statement.setLong(1,siteId);statement.setString(2,type);statement.setString(3,finalPattern);statement.setString(4,rationale);statement.setString(5,auth.getName());statement.setBoolean(6,descendants);statement.setTimestamp(7,Timestamp.from(Instant.now().plus(days,ChronoUnit.DAYS)));return statement;},key);
        Long id=JdbcIds.generatedId(key);
        audit.record(auth,"CREATE_IGNORE_RULE","ignore_rule",id,"type="+type+"; affected="+count+"; expires in "+days+" days");
        return Map.of("id",id,"affectedResources",count);
    }

    public void disable(long id,Authentication auth){int count=jdbc.update("UPDATE ignore_rules SET active=FALSE,disabled_at=CURRENT_TIMESTAMP,disabled_by=? WHERE id=? AND active=TRUE",auth.getName(),id);if(count==0)throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Active ignore rule not found");audit.record(auth,"DISABLE_IGNORE_RULE","ignore_rule",id,"Rule disabled");}

    public Long match(long siteId,String kind,String url,String hash){
        List<Map<String,Object>> rules=jdbc.queryForList("SELECT id,match_type,pattern,include_descendants FROM ignore_rules WHERE site_id=? AND active=TRUE AND expires_at>CURRENT_TIMESTAMP",siteId);
        for(Map<String,Object> rule:rules){String type=text(value(rule,"match_type")),pattern=text(value(rule,"pattern"));
            if(type.equals("SHA256")&&pattern.equalsIgnoreCase(hash))return ((Number)value(rule,"id")).longValue();
            if(type.equals("KEY")&&pattern.equalsIgnoreCase(kind+":"+url))return ((Number)value(rule,"id")).longValue();
            if(type.equals("URL")&&(pattern.equals(url)||(Boolean.TRUE.equals(value(rule,"include_descendants"))&&isDescendant(pattern,url))))return ((Number)value(rule,"id")).longValue();
        }return null;
    }
    private int countMatches(long siteId,String type,String pattern,boolean descendants){int count=0;for(Map<String,Object> row:jdbc.queryForList("SELECT kind,url,current_hash FROM resources WHERE site_id=?",siteId)){String url=text(value(row,"url"));String hash=text(value(row,"current_hash"));String kind=text(value(row,"kind"));if(type.equals("SHA256")&&pattern.equalsIgnoreCase(hash)||type.equals("KEY")&&pattern.equalsIgnoreCase(kind+":"+url)||type.equals("URL")&&(pattern.equals(url)||descendants&&isDescendant(pattern,url)))count++;}return count;}
    private boolean isDescendant(String parent,String candidate){try{var p=java.net.URI.create(parent);var c=java.net.URI.create(candidate);if(!policy.isSameOrigin(parent,candidate))return false;String path=p.getPath();String child=c.getPath();if(path==null||child==null)return false;if(!path.endsWith("/"))path+="/";return child.startsWith(path);}catch(RuntimeException ex){return false;}}
    private List<Map<String,Object>> lower(List<Map<String,Object>> rows){return rows.stream().map(row->{Map<String,Object> mapped=new LinkedHashMap<>();row.forEach((k,v)->mapped.put(k.toLowerCase(Locale.ROOT),v));return mapped;}).toList();}
    private Object value(Map<String,Object> row,String key){return row.containsKey(key)?row.get(key):row.get(key.toUpperCase(Locale.ROOT));}
    private int number(Object value,String field){try{return Integer.parseInt(value.toString());}catch(Exception ex){throw new IllegalArgumentException(field+" must be a number");}}
    private String text(Object value){return value==null?"":value.toString();}
}
