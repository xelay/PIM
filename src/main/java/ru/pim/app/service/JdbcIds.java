package ru.pim.app.service;

import java.util.Map;
import org.springframework.jdbc.support.KeyHolder;

public final class JdbcIds {
    private JdbcIds() { }
    public static long generatedId(KeyHolder holder) {
        for (Map<String, Object> keys : holder.getKeyList()) for (Map.Entry<String, Object> entry : keys.entrySet())
            if (entry.getKey().equalsIgnoreCase("id") && entry.getValue() instanceof Number number) return number.longValue();
        if (holder.getKey() != null) return holder.getKey().longValue();
        throw new IllegalStateException("Database did not return the generated row ID");
    }
}
