package com.finacle.config;

import com.finacle.filter.CsrfCookieFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.security.SpringSessionBackedSessionRegistry;

@Configuration
public class SecurityConfig{

    @Bean
    SpringSessionBackedSessionRegistry<? extends org.springframework.session.Session> springSessionBackedSessionRegistry(
            FindByIndexNameSessionRepository<? extends org.springframework.session.Session> repo) {
        return new SpringSessionBackedSessionRegistry<>(repo);
    }

    @Bean
    org.springframework.security.core.session.SessionRegistry sessionRegistry(
            SpringSessionBackedSessionRegistry<? extends org.springframework.session.Session> backed) {
        return backed;
    }

    @Bean
    org.springframework.security.web.context.SecurityContextRepository securityContextRepository() {
        return new org.springframework.security.web.context.HttpSessionSecurityContextRepository();
    }

    @Bean
    org.springframework.security.web.AuthenticationEntryPoint restAuthenticationEntryPoint() {
        // Always return 401 for unauthenticated API requests (no HTML)
        return (request, response, authException) -> response.sendError(401);
    }

    @Bean
    org.springframework.security.web.access.AccessDeniedHandler restAccessDeniedHandler() {
        // Return 403 for forbidden
        return (request, response, ex) -> response.sendError(403);
    }

    @Bean
    AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }


    @Bean
    org.springframework.security.web.authentication.session.SessionAuthenticationStrategy sessionAuthenticationStrategy(
            org.springframework.security.core.session.SessionRegistry sessionRegistry) {
        var concurrent = new org.springframework.security.web.authentication.session.ConcurrentSessionControlAuthenticationStrategy(sessionRegistry);
        concurrent.setMaximumSessions(1);                 // single session per user
        concurrent.setExceptionIfMaximumExceeded(true);  // false: kick old; true: reject new

        var fixation = new org.springframework.security.web.authentication.session.SessionFixationProtectionStrategy();
        var register = new org.springframework.security.web.authentication.session.RegisterSessionAuthenticationStrategy(sessionRegistry);

        return new org.springframework.security.web.authentication.session.CompositeSessionAuthenticationStrategy(
                java.util.List.of(concurrent, fixation, register)
        );
    }

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            org.springframework.security.web.context.SecurityContextRepository repo,
            org.springframework.security.core.session.SessionRegistry sessionRegistry,
            org.springframework.security.web.AuthenticationEntryPoint restAuthenticationEntryPoint,
            org.springframework.security.web.access.AccessDeniedHandler restAccessDeniedHandler
    ) throws Exception {

        http
                // Return HTTP codes for APIs, no HTML redirects
                .exceptionHandling(h -> h
                        .authenticationEntryPoint(restAuthenticationEntryPoint)
                        .accessDeniedHandler(restAccessDeniedHandler)
                )
                .csrf(csrf -> csrf
                        .csrfTokenRepository(org.springframework.security.web.csrf.CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(new org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler())
                )
                .addFilterAfter(new com.finacle.filter.CsrfCookieFilter(), org.springframework.security.web.csrf.CsrfFilter.class)
                .securityContext(ctx -> ctx.securityContextRepository(repo))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/public/**", "/api/auth/login").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/user/**").hasAnyRole("USER","ADMIN")
                        .anyRequest().authenticated()
                )
                // Disable HTML login page and redirects
                .formLogin(form -> form.disable())
                .httpBasic(httpBasic -> httpBasic.disable())
                .exceptionHandling(h -> h
                .authenticationEntryPoint(restAuthenticationEntryPoint) // returns only 401
                .accessDeniedHandler(restAccessDeniedHandler)           // returns only 403
                 )
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .invalidateHttpSession(true)
                        .deleteCookies("SESSION")
                )
                .sessionManagement(sm -> sm
                        .maximumSessions(1)
                        .maxSessionsPreventsLogin(true)
                        .sessionRegistry(sessionRegistry)
                ).sessionManagement(mgmt->mgmt
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                );

        return http.build();
    }


    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

}