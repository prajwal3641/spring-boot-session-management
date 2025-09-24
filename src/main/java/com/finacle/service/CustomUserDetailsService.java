package com.finacle.service;


import java.util.List;

import com.finacle.repository.UserRepository;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

@Service
public class CustomUserDetailsService implements UserDetailsService {
    private final UserRepository repo;
    public CustomUserDetailsService(UserRepository repo) { this.repo = repo; }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        com.finacle.model.User u = repo.findByUsername(username).orElseThrow(() -> new UsernameNotFoundException("Not found"));
        // Map userRole -> ROLE_*
        SimpleGrantedAuthority auth = new SimpleGrantedAuthority("ROLE_" + u.getUserRole());
        return org.springframework.security.core.userdetails.User
                .withUsername(u.getUsername())
                .password(u.getPassword())
                .authorities(List.of(auth))
                .build();
    }
}
