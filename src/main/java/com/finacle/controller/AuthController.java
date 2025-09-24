package com.finacle.controller;


import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.*;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.*;

record LoginRequest(String username, String password) {}
record MeResponse(String username, java.util.Collection<?> authorities) {}

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthenticationManager authManager;
    private final SecurityContextRepository ctxRepo;

    public AuthController(AuthenticationManager authManager, SecurityContextRepository ctxRepo) {
        this.authManager = authManager;
        this.ctxRepo = ctxRepo;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req, HttpServletRequest request, HttpServletResponse response) {
        Authentication auth = new UsernamePasswordAuthenticationToken(req.username(), req.password());
        Authentication result = authManager.authenticate(auth);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(result);
        SecurityContextHolder.setContext(context);
        ctxRepo.saveContext(context, request, response);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/me")
    public MeResponse me() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return new MeResponse(a.getName(), a.getAuthorities());
    }

}
