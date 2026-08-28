package com.ganesh.sqlsecurity.controller;

import com.ganesh.sqlsecurity.entity.SecurityEvent;
import com.ganesh.sqlsecurity.entity.User;
import com.ganesh.sqlsecurity.repository.SecurityEventRepository;
import com.ganesh.sqlsecurity.security.CapabilityCodeService;
import com.ganesh.sqlsecurity.security.SqlInjectionDetector;
import com.ganesh.sqlsecurity.service.UserService;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserService userService;
    private final SqlInjectionDetector sqlInjectionDetector;
    private final SecurityEventRepository securityEventRepository;
    private final CapabilityCodeService capabilityCodeService;

    public UserController(
            UserService userService,
            SqlInjectionDetector sqlInjectionDetector,
            SecurityEventRepository securityEventRepository,
            CapabilityCodeService capabilityCodeService) {

        this.userService = userService;
        this.sqlInjectionDetector = sqlInjectionDetector;
        this.securityEventRepository = securityEventRepository;
        this.capabilityCodeService = capabilityCodeService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody User user) {

        try {

            User registeredUser =
                    userService.registerUser(user);

            registeredUser.setPassword(null);

            return ResponseEntity.ok(registeredUser);

        } catch (RuntimeException e) {

            return ResponseEntity
                    .badRequest()
                    .body(e.getMessage());
        }
    }

    @GetMapping("/search")
    public ResponseEntity<?> searchByEmail(
            @RequestParam String email,
            @RequestHeader(
                    value = "X-Capability-Code",
                    required = false
            ) String capabilityCode,
            Authentication authentication) {

        // Layer 1: JWT authentication
        if (authentication == null ||
                !authentication.isAuthenticated()) {

            return ResponseEntity
                    .status(401)
                    .body("User is not authenticated");
        }

        String authenticatedEmail =
                authentication.getName();

        // Layer 2: Capability code
        if (!capabilityCodeService
                .validateCapabilityCode(
                        authenticatedEmail,
                        capabilityCode)) {

            return ResponseEntity
                    .status(403)
                    .body("Invalid or missing capability code");
        }

        // Layer 3: SQL injection detection
        if (sqlInjectionDetector.isSuspicious(email)) {

            SecurityEvent event =
                    new SecurityEvent(
                            "SQL_INJECTION",
                            "/api/users/search",
                            email,
                            "BLOCKED"
                    );

            securityEventRepository.save(event);

            return ResponseEntity
                    .status(400)
                    .body(
                            "Request blocked: potential SQL injection detected"
                    );
        }

        return userService
                .findByEmail(email)
                .map(user -> {

                    user.setPassword(null);

                    return ResponseEntity.ok(user);

                })
                .orElse(
                        ResponseEntity
                                .notFound()
                                .build()
                );
    }

    @GetMapping("/profile")
    public ResponseEntity<?> profile(
            Authentication authentication) {

        if (authentication == null ||
                !authentication.isAuthenticated()) {

            return ResponseEntity
                    .status(401)
                    .body("User is not authenticated");
        }

        String email =
                authentication.getName();

        User user =
                userService
                        .findByEmail(email)
                        .orElse(null);

        if (user == null) {

            return ResponseEntity
                    .status(404)
                    .body("User not found");
        }

        user.setPassword(null);

        return ResponseEntity.ok(user);
    }
}