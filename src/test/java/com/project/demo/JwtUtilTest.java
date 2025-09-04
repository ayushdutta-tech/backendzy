package com.project.demo;

import com.project.demo.security.JwtUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JwtUtilTest {
    private JwtUtil jwtUtil;
    private final String secret = "Zm9vYmFyYmF6cXV4eWZvb2JhcmJhenF1eHlmb29iYXJiYXF1eHk="; // base64 for a 32-byte key
    private final long expiration = 1000 * 60 * 60;

    @BeforeEach
    void setup() { jwtUtil = new JwtUtil(secret, expiration); }

    @Test
    void shouldGenerateAndValidateToken() {
        String token = jwtUtil.generateToken("user");
        assertNotNull(token);
        assertTrue(jwtUtil.validateToken(token));
    }

    @Test
    void shouldFailValidationForInvalidToken() {
        assertFalse(jwtUtil.validateToken("fake.token"));
    }
}
