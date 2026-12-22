package ru.pim.app;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class PimApplication {
    public static void main(String[] args) throws java.io.IOException {
        String databaseUrl=System.getenv("PIM_DB_URL");
        if(databaseUrl==null||databaseUrl.isBlank())java.nio.file.Files.createDirectories(java.nio.file.Path.of("data"));
        SpringApplication.run(PimApplication.class, args);
    }
}
