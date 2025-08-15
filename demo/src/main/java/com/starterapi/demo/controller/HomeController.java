package com.starterapi.demo.controller;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

@RestController
public class HomeController {
    @Value("${keycloak.server-url}")
    private String keycloakServerUrl;

    @Value("${keycloak.realm}")
    private String keycloakRealm;

    @Value("${keycloak.admin-username}")
    private String adminUsername;

    @Value("${keycloak.admin-password}")
    private String adminPassword;

    @Value("${keycloak.client-id}")
    private String clientId;

    @Value("${keycloak.client-secret:}") // optional if public client
    private String clientSecret;

    @Value("${keycloak.authorization-grant-type:}") // optional if public client
    private String grantType;


    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> registerUser(@RequestBody Map<String, Object> userData) {
        RestTemplate restTemplate = new RestTemplate();

        try {
            // 1️⃣ Get admin token from master realm
            String tokenUrl = keycloakServerUrl + "/realms/master/protocol/openid-connect/token";

            HttpHeaders tokenHeaders = new HttpHeaders();
            tokenHeaders.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

            String tokenBody = "client_id=admin-cli" +
                    "&username=" + adminUsername +
                    "&password=" + adminPassword +
                    "&grant_type=password";

            HttpEntity<String> tokenRequest = new HttpEntity<>(tokenBody, tokenHeaders);

            ResponseEntity<Map> tokenResponse = restTemplate.exchange(
                    tokenUrl,
                    HttpMethod.POST,
                    tokenRequest,
                    Map.class
            );

            if (tokenResponse.getStatusCode() != HttpStatus.OK) {
                return ResponseEntity.status(tokenResponse.getStatusCode())
                        .body(Map.of("error", "Failed to get admin token"));
            }

            String accessToken = (String) tokenResponse.getBody().get("access_token");

            // 2️⃣ Create user in your target realm
            String createUserUrl = keycloakServerUrl + "/admin/realms/" + keycloakRealm + "/users";

            HttpHeaders authHeaders = new HttpHeaders();
            authHeaders.setBearerAuth(accessToken);
            authHeaders.setContentType(MediaType.APPLICATION_JSON);

            Map<String, Object> user = new HashMap<>();
            user.put("username", userData.get("username"));
            user.put("enabled", true);
            user.put("emailVerified", true);

            Map<String, Object> credentials = new HashMap<>();
            credentials.put("type", "password");
            credentials.put("value", userData.get("password"));
            credentials.put("temporary", false);

            user.put("credentials", Collections.singletonList(credentials));

            HttpEntity<Map<String, Object>> createUserRequest = new HttpEntity<>(user, authHeaders);

            ResponseEntity<String> createResponse = restTemplate.exchange(
                    createUserUrl,
                    HttpMethod.POST,
                    createUserRequest,
                    String.class
            );

            if (createResponse.getStatusCode() != HttpStatus.CREATED) {
                return ResponseEntity.status(createResponse.getStatusCode())
                        .body(Map.of("error", "Failed to create user: " + createResponse.getBody()));
            }

            String location = createResponse.getHeaders().getFirst("Location");
            if (location == null) {
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body(Map.of("error", "User creation failed: No Location header"));
            }

            String userId = location.substring(location.lastIndexOf('/') + 1);

            // 3️⃣ Return username and userId
            return ResponseEntity.ok(Map.of(
                    "username", userData.get("username"),
                    "userId", userId
            ));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", e.getMessage()));
        }
    }

    @PostMapping(value = "/login", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Map<String, Object>> loginUser(
            @RequestParam String username,
            @RequestParam String password) {

        String tokenUrl = "http://localhost:8080/realms/starterapirealm/protocol/openid-connect/token";
        RestTemplate restTemplate = new RestTemplate();

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        // Add Basic Auth
        String credentials = clientId + ":" + clientSecret;
        String base64Credentials = Base64.getEncoder().encodeToString(credentials.getBytes());
        headers.add("Authorization", "Basic " + base64Credentials);

        MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
        formData.add("client_id", clientId);
        formData.add("grant_type", "password");
        formData.add("client_secret", clientSecret); // Still include in body
        formData.add("username", username);
        formData.add("password", password);

        HttpEntity<MultiValueMap<String, String>> entity = new HttpEntity<>(formData, headers);

        // DEBUGGING: Print actual client ID/secret
        System.out.println("Using Client ID: " + clientId);
        System.out.println("Using Client Secret: " + clientSecret);

        try {
            ResponseEntity<Map> response = restTemplate.exchange(
                    tokenUrl,
                    HttpMethod.POST,
                    entity,
                    Map.class
            );

            return ResponseEntity.ok(Map.of(
                    "username", username,
                    "token", response.getBody()
            ));

        } catch (HttpClientErrorException e) {
            System.err.println("Keycloak error: " + e.getResponseBodyAsString());
            return ResponseEntity.status(e.getStatusCode())
                    .body(Map.of("error", e.getResponseBodyAsString()));
        }
    }    //additional methods

    // Add these methods to your existing controller

    @PostMapping("/verify-email")
    public ResponseEntity<Map<String, Object>> sendVerificationEmail(@RequestBody Map<String, String> request) {
        RestTemplate restTemplate = new RestTemplate();

        try {
            // 1. Get admin token from starterapirealm
            String adminToken = getAdminToken();
            if (adminToken == null) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Failed to get admin token"));
            }

            // 2. Prepare headers with Bearer token
            HttpHeaders headers = new HttpHeaders();
            headers.set("Authorization", "Bearer " + adminToken);  // Critical: Use this format
            headers.setContentType(MediaType.APPLICATION_JSON);

            // 3. Find user (URL-encode username)
            String encodedUsername = URLEncoder.encode(request.get("username"), StandardCharsets.UTF_8);
            String userSearchUrl = keycloakServerUrl + "/admin/realms/" + keycloakRealm + "/users?search=" + encodedUsername;

            ResponseEntity<Map[]> searchResponse = restTemplate.exchange(
                    userSearchUrl,
                    HttpMethod.GET,
                    new HttpEntity<>(headers),
                    Map[].class
            );

            if (searchResponse.getBody() == null || searchResponse.getBody().length == 0) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("error", "User not found"));
            }

            // 4. Get user ID
            String userId = (String) searchResponse.getBody()[0].get("id");

            // 5. Build verification URL
            String verifyUrl = keycloakServerUrl + "/admin/realms/" + keycloakRealm + "/users/" + userId + "/send-verify-email";
            UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(verifyUrl)
                    .queryParamIfPresent("client_id", Optional.ofNullable(clientId))
                    .queryParamIfPresent("redirect_uri", Optional.ofNullable(request.get("redirectUri")));

            // 6. Send verification email (CRITICAL: Include empty JSON body)
            HttpEntity<String> requestEntity = new HttpEntity<>("{}", headers);
            restTemplate.exchange(
                    builder.toUriString(),
                    HttpMethod.PUT,
                    requestEntity,
                    Void.class
            );

            return ResponseEntity.ok(Map.of("message", "Verification email sent successfully"));

        } catch (HttpClientErrorException e) {
            // Handle 401 specifically
            if (e.getStatusCode() == HttpStatus.UNAUTHORIZED) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Invalid admin token",
                                "details", "Token might be expired or have insufficient permissions"));
            }
            return ResponseEntity.status(e.getStatusCode())
                    .body(Map.of("error", "Keycloak API error", "details", e.getResponseBodyAsString()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Failed to send verification email: " + e.getMessage()));
        }
    }

    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, Object>> sendPasswordResetEmail(@RequestBody Map<String, String> request) {
        RestTemplate restTemplate = new RestTemplate();

        try {
            // 1. Get admin token
            String adminToken = getAdminToken();
            if (adminToken == null) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Failed to get admin token"));
            }

            // 2. Find user by username or email
            String userSearchUrl = keycloakServerUrl + "/admin/realms/" + keycloakRealm + "/users?search=" + request.get("username");

            HttpHeaders headers = new HttpHeaders();
            headers.setBearerAuth(adminToken);

            ResponseEntity<Map[]> searchResponse = restTemplate.exchange(
                    userSearchUrl,
                    HttpMethod.GET,
                    new HttpEntity<>(headers),
                    Map[].class
            );

            if (searchResponse.getBody() == null || searchResponse.getBody().length == 0) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("error", "User not found"));
            }

            String userId = (String) searchResponse.getBody()[0].get("id");

            // 3. Send password reset email
            String resetUrl = keycloakServerUrl + "/admin/realms/" + keycloakRealm + "/users/" + userId + "/execute-actions-email";

            // Set required actions
            List<String> actions = Collections.singletonList("UPDATE_PASSWORD");

            // Build URL with parameters
            UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(resetUrl)
                    .queryParam("lifespan", "43200") // 12 hours in minutes
                    .queryParamIfPresent("client_id", Optional.ofNullable(clientId))
                    .queryParamIfPresent("redirect_uri", Optional.ofNullable(request.get("redirectUri")));

            HttpEntity<List<String>> resetRequest = new HttpEntity<>(actions, headers);

            restTemplate.exchange(
                    builder.toUriString(),
                    HttpMethod.PUT,
                    resetRequest,
                    Void.class
            );

            return ResponseEntity.ok(Map.of("message", "Password reset email sent successfully"));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Failed to send password reset email: " + e.getMessage()));
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logoutUser(@RequestBody Map<String, String> request) {
        RestTemplate restTemplate = new RestTemplate();
        String logoutUrl = keycloakServerUrl + "/realms/" + keycloakRealm + "/protocol/openid-connect/logout";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        StringBuilder bodyBuilder = new StringBuilder()
                .append("client_id=").append(clientId)
                .append("&refresh_token=").append(request.get("refresh_token"));

        if (StringUtils.hasText(clientSecret)) {
            bodyBuilder.append("&client_secret=").append(clientSecret);
        }

        HttpEntity<String> logoutRequest = new HttpEntity<>(bodyBuilder.toString(), headers);

        try {
            ResponseEntity<Map> response = restTemplate.exchange(
                    logoutUrl,
                    HttpMethod.POST,
                    logoutRequest,
                    Map.class
            );

            return ResponseEntity.ok(Map.of("message", "User logged out successfully"));
        } catch (HttpClientErrorException e) {
            return ResponseEntity.status(e.getStatusCode())
                    .body(Map.of("error", e.getResponseBodyAsString()));
        }
    }

    // Helper method to get admin token (extract from your register method)
    private String getAdminToken() {
        try {
            String authUrl = "http://localhost:8080/realms/starterapirealm/protocol/openid-connect/token";

            // Use URIComponentsBuilder for safety
            UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(authUrl);

            // Use proper form encoding
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

            // Create form parameters
            MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
            body.add("client_id", "admin-cli");
            body.add("username", adminUsername);
            body.add("password", adminPassword);
            body.add("grant_type", "password");

            // Send request
            ResponseEntity<Map> response = new RestTemplate().postForEntity(
                    builder.build().toUri(),
                    new HttpEntity<>(body, headers),
                    Map.class
            );

            return (String) response.getBody().get("access_token");
        } catch (Exception e) {
            System.err.println("Token Error: " + e.getMessage());
            return null;
        }
    }
}
