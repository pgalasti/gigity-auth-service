package com.galasti.gigity.authservice.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JwtUtilTest {

    private static final String SECRET = Base64.getEncoder().encodeToString(new byte[32]);
    private static final long EXPIRATION_MS = 900_000L;

    private Claims parseToken(String token) {
        SecretKey key = Keys.hmacShaKeyFor(Base64.getDecoder().decode(SECRET));
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    @Test
    void generatesTokenWithCorrectSubject() {
        String token = JwtUtil.generateToken(SECRET, EXPIRATION_MS, "user-123", Map.of());
        assertEquals("user-123", parseToken(token).getSubject());
    }

    @Test
    void generatesTokenWithClaims() {
        String token = JwtUtil.generateToken(SECRET, EXPIRATION_MS, "user-123", Map.of("role", "admin"));
        System.out.printf("generatesTokenWithClaims Token: %s\n", token);
        assertEquals("admin", parseToken(token).get("role", String.class));
    }

    @Test
    void generatesTokenWithCorrectExpiration() {
        long before = System.currentTimeMillis();
        String token = JwtUtil.generateToken(SECRET, EXPIRATION_MS, "user-123", Map.of());
        long after = System.currentTimeMillis();

        System.out.printf("generatesTokenWithCorrectExpiration Token: %s\n", token);

        long expMs = parseToken(token).getExpiration().getTime();
        // JWT timestamps have second precision, so allow up to 1s of truncation
        assertTrue(expMs >= before + EXPIRATION_MS - 1000);
        assertTrue(expMs <= after + EXPIRATION_MS);
    }

    @Test
    void tokenIsInvalidWithWrongSecret() {
        String token = JwtUtil.generateToken(SECRET, EXPIRATION_MS, "user-123", Map.of());
        String wrongSecret = Base64.getEncoder().encodeToString(new byte[32]);
        // fill with non-zero bytes so it's a different key
        byte[] wrongBytes = new byte[32];
        java.util.Arrays.fill(wrongBytes, (byte) 1);
        String differentSecret = Base64.getEncoder().encodeToString(wrongBytes);

        SecretKey wrongKey = Keys.hmacShaKeyFor(Base64.getDecoder().decode(differentSecret));
        assertThrows(Exception.class, () ->
                Jwts.parser().verifyWith(wrongKey).build().parseSignedClaims(token)
        );
    }
}
