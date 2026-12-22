package ru.pim.app.config;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean
    PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }

    @Bean
    InMemoryUserDetailsManager users(PasswordEncoder encoder,
            @Value("${pim.admin.username}") String adminName,
            @Value("${pim.admin.password:}") String configuredAdminPassword,
            @Value("${pim.analyst.username:analyst}") String analystName,
            @Value("${pim.analyst.password:}") String analystPassword) {
        String adminPassword = configuredAdminPassword;
        if (adminPassword == null || adminPassword.isBlank()) {
            byte[] random = new byte[24];
            new SecureRandom().nextBytes(random);
            adminPassword = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
            System.err.printf("PIM temporary admin password for %s: %s%n", adminName, adminPassword);
        }
        UserDetails admin = User.withUsername(adminName).password(encoder.encode(adminPassword)).roles("ADMIN", "ANALYST").build();
        if (analystPassword == null || analystPassword.isBlank() || analystName.equals(adminName))
            return new InMemoryUserDetailsManager(admin);
        UserDetails analyst = User.withUsername(analystName).password(encoder.encode(analystPassword)).roles("ANALYST").build();
        return new InMemoryUserDetailsManager(List.of(admin, analyst));
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http.csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/index.html", "/assets/**", "/favicon.ico", "/api/health").permitAll()
                        .anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults()).build();
    }
}
