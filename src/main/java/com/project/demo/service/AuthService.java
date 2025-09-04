package com.project.demo.service;

import com.project.demo.dto.request.LoginRequest;
import com.project.demo.dto.request.RegisterRequest;
import com.project.demo.dto.response.AuthResponse;
import com.project.demo.model.RefreshToken;
import com.project.demo.model.User;
import com.project.demo.security.JwtUtil;
import com.project.demo.exception.UserBlockedException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final UserService userService;
    private final JwtUtil jwtUtil;
    private final AuthenticationManager authenticationManager;
    private final RefreshTokenService refreshTokenService;
    private final LoginAttemptService loginAttemptService;

    public AuthService(UserService userService, JwtUtil jwtUtil,
                       AuthenticationManager authenticationManager,
                       RefreshTokenService refreshTokenService,
                       LoginAttemptService loginAttemptService) {
        this.userService = userService;
        this.jwtUtil = jwtUtil;
        this.authenticationManager = authenticationManager;
        this.refreshTokenService = refreshTokenService;
        this.loginAttemptService = loginAttemptService;
    }

    public String register(RegisterRequest request) {
        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(request.getPassword());
        //user.setEmail(request.getEmail());

        return userService.register(user);
    }

    public AuthResponse login(LoginRequest request) {
        final String rawUsername = request.getUsername();
        final String usernameKey = rawUsername == null ? "" : rawUsername.trim().toLowerCase();

        // Check if user is blocked (time-sliced limiter)
        if (loginAttemptService.isBlocked(usernameKey)) {
            long ms = loginAttemptService.getRemainingBlockMillis(usernameKey);
            long seconds = (ms + 999) / 1000; // ceil
            throw new UserBlockedException(
                    "User is blocked due to too many failed login attempts. Try again after " + seconds + " seconds."
            );
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            rawUsername,
                            request.getPassword()
                    )
            );

            // success → clear attempts
            loginAttemptService.loginSucceeded(usernameKey);

            String accessToken = jwtUtil.generateToken(authentication.getName());
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(authentication.getName());
            return new AuthResponse(accessToken, refreshToken.getToken());

        } catch (BadCredentialsException e) {
            // failure → record attempt
            loginAttemptService.loginFailed(usernameKey);
            throw new BadCredentialsException("Invalid username or password");
        }


}

    public AuthResponse refreshToken(String refreshToken) {
        return refreshTokenService.findByToken(refreshToken)
                .map(refreshTokenService::verifyExpiration)
                .map(rt -> {
                    String username = rt.getUsername();
                    refreshTokenService.deleteByToken(refreshToken);

                    String newAccessToken = jwtUtil.generateToken(username);
                    RefreshToken newRefreshToken = refreshTokenService.createRefreshToken(username);

                    return new AuthResponse(newAccessToken, newRefreshToken.getToken());
                })
                .orElseThrow(() -> new RuntimeException("Invalid refresh token"));
    }

    public void logout(String refreshToken) {
        if (refreshToken != null) {
            refreshTokenService.deleteByToken(refreshToken);
        }
    }
}
