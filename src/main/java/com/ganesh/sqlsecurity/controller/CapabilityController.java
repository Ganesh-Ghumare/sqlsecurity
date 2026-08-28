package com.ganesh.sqlsecurity.controller;

import com.ganesh.sqlsecurity.security.CapabilityCodeService;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/capability")
public class CapabilityController {

    private final CapabilityCodeService capabilityCodeService;

    public CapabilityController(
            CapabilityCodeService capabilityCodeService) {

        this.capabilityCodeService = capabilityCodeService;
    }

    @PostMapping("/generate")
    public ResponseEntity<?> generateCapabilityCode(
            Authentication authentication) {

        if (authentication == null ||
                !authentication.isAuthenticated()) {

            return ResponseEntity
                    .status(401)
                    .body("User is not authenticated");
        }

        String email = authentication.getName();

        String capabilityCode =
                capabilityCodeService
                        .generateCapabilityCode(email);

        return ResponseEntity.ok(
                Map.of(
                        "email", email,
                        "capabilityCode", capabilityCode,
                        "message",
                        "Capability code generated successfully"
                )
        );
    }
}
