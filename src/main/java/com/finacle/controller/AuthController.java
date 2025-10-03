package com.finacle.controller;


import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.*;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

record LoginRequest(String username, String password) {}
record MeResponse(String username, java.util.Collection<?> authorities) {}

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);
    private final AuthenticationManager authManager;
    private final SecurityContextRepository contextRepository;
    private final SessionAuthenticationStrategy sessionAuthStrategy;
    private final SessionAuthenticationStrategy sessionAuthenticationStrategy;

    public AuthController(AuthenticationManager authManager,
                          SecurityContextRepository contextRepository,
                          SessionAuthenticationStrategy sessionAuthStrategy, SessionAuthenticationStrategy sessionAuthenticationStrategy) {
        this.authManager = authManager;
        this.contextRepository = contextRepository;
        this.sessionAuthStrategy = sessionAuthStrategy;
        this.sessionAuthenticationStrategy = sessionAuthenticationStrategy;
    }

    record LoginRequest(String username, String password) {}
// BEFORE (conceptual order you had):
// 1) authenticate -> 2) build SecurityContext -> 3) saveContext(...) -> 4) sessionAuthStrategy.onAuthentication(...)

    // AFTER: CHANGED ORDER to enforce block-new before any session persistence
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req,
                                   HttpServletRequest request,
                                   HttpServletResponse response) {
        try {
            var authRequest = new UsernamePasswordAuthenticationToken(req.username(), req.password()); // unchanged
            var result = authManager.authenticate(authRequest); // unchanged

            // CHANGED: invoke strategy FIRST so it can throw and block second login BEFORE saving context/session
            sessionAuthenticationStrategy.onAuthentication(result, request, response); // MOVED UP (critical)

            // build and persist SecurityContext ONLY if strategy did not throw
            var context = SecurityContextHolder.createEmptyContext(); // unchanged
            context.setAuthentication(result); // unchanged
            SecurityContextHolder.setContext(context); // unchanged

            contextRepository.saveContext(context, request, response); // unchanged (now after strategy)

            return ResponseEntity.ok().build(); // unchanged
        } catch (SessionAuthenticationException ex) {
            log.error("Session limit exceeded: {}", ex.getMessage());
            // CHANGED: ensure failure path does NOT create or keep any session/cookie
            SecurityContextHolder.clearContext(); // unchanged
            response.setHeader("Set-Cookie", ""); // ADD: defensive; avoid accidentally committing a SESSION
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build(); // unchanged 401
        }catch (AuthenticationException ex){
            log.error("Authentication failed: {}", ex.getMessage());
            SecurityContextHolder.clearContext(); // unchanged
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build(); // unchanged 401
        }
    }

    @GetMapping("/me")
    public Map<String, Object> me(Authentication auth) {
        return Map.of(
                "username", auth.getName(),
                "authorities", auth.getAuthorities().stream().map(Object::toString).toList()
        );
    }
}
