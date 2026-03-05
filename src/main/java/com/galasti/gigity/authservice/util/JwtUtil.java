package com.galasti.gigity.authservice.util;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

public class JwtUtil {

    private JwtUtil() {}

    public static String generateToken(
            String base64Secret,
            long expirationMs,
            String subject,
            Map<String, Object> claims
    ) {
        SecretKey signingKey = Keys.hmacShaKeyFor(Base64.getDecoder().decode(base64Secret));
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(subject)
                .claims(claims)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusMillis(expirationMs)))
                .signWith(signingKey)
                .compact();
    }
}
