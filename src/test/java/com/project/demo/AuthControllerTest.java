package com.project.demo;

import com.project.demo.controller.AuthController;
import com.project.demo.dto.request.LoginRequest;
import com.project.demo.dto.response.AuthResponse;
import com.project.demo.service.AuthService;
import com.project.demo.service.UserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

class AuthControllerTest {
    @Mock private AuthService authService;
    @Mock private UserService userService;
    @InjectMocks private AuthController authController;

    @BeforeEach
    void setUp() { MockitoAnnotations.openMocks(this); }

    @Test
    void shouldReturnAuthResponseWhenLoginIsSuccessful() {
        LoginRequest request = new LoginRequest("user@test.com", "password");
        when(authService.login(any())).thenReturn(new AuthResponse("token", "refresh"));

        ResponseEntity<AuthResponse> response = authController.login(request);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertNotNull(response.getBody());
        assertEquals("token", response.getBody().getAccessToken());
    }

    @Test
    void shouldThrowWhenLoginFails() {
        LoginRequest request = new LoginRequest("wrong@test.com", "bad");
        when(authService.login(any())).thenThrow(new RuntimeException("Invalid credentials"));

        assertThrows(RuntimeException.class, () -> authController.login(request));
    }
}
