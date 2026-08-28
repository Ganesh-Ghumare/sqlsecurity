package com.ganesh.sqlsecurity.security;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.ganesh.sqlsecurity.entity.User;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

    private final SecretKey secretKey;

    public JwtService(
            @Value("${app.jwt.secret}") String secret) {

        if (secret == null || secret.length() < 32) {
            throw new IllegalArgumentException(
                    "JWT secret must contain at least 32 characters"
            );
        }

        this.secretKey = Keys.hmacShaKeyFor(
                secret.getBytes(StandardCharsets.UTF_8)
        );
    }

    public String generateToken(User user) {

        Instant now = Instant.now();

        return Jwts.builder()
                .subject(user.getEmail())
                .claims(Map.of(
                        "username", user.getUsername(),
                        "role", user.getRole()
                ))
                .issuedAt(java.util.Date.from(now))
                .expiration(
                        java.util.Date.from(
                                now.plus(1, ChronoUnit.HOURS)
                        )
                )
                .signWith(secretKey, Jwts.SIG.HS256)
                .compact();
    }

    public SecretKey getSecretKey() {
        return secretKey;
    }
}

