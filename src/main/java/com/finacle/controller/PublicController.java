package com.finacle.controller;


import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/public")
public class PublicController {
    @GetMapping("/ping")
    public String ping() { return "ok"; }
}

