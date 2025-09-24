package com.finacle.controller;


import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/user")
public class UserController {
    @GetMapping("/hello")
    public String helloUser() { return "hello user"; }
}

