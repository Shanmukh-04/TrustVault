package com.trustvault.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Errors go through the real servlet container's /error dispatch, which MockMvc skips,
 * so these tests use a running server. No error may show Spring Boot's Whitelabel page.
 */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
class ErrorPageTest {

    @LocalServerPort
    int port;

    private final HttpClient client = HttpClient.newHttpClient();

    private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder at(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Accept", "text/html");
    }

    @Test
    void staleLoginFormShowsSessionExpiredPage() throws Exception {
        // A login form submitted after the server restarted carries a token the server no longer knows.
        HttpResponse<String> res = send(at("/login")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("email=a%40example.com&password=x&_csrf=stale")));

        assertThat(res.statusCode()).isEqualTo(403);
        assertThat(res.body()).doesNotContain("Whitelabel")
                .contains("Session expired").contains("Sign in again");
    }

    @Test
    void missingPageShowsOwnNotFoundPage() throws Exception {
        HttpResponse<String> res = send(at("/css/missing.css"));
        assertThat(res.statusCode()).isEqualTo(404);
        assertThat(res.body()).doesNotContain("Whitelabel").contains("Page not found");
    }
}
