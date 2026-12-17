package com.srijan.authkit.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

final class PostGuard extends OncePerRequestFilter {
    private static final RequestMatcher LOGIN = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, "/api/auth/login");
    private final LoginRateLimiter limiter;

    PostGuard(LoginRateLimiter limiter) {
        this.limiter = limiter;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws IOException, ServletException {
        if ("POST".equals(request.getMethod())) {
            String site = request.getHeader("Sec-Fetch-Site");
            if (!"1".equals(request.getHeader("X-AuthKit"))
                    || (site != null && !"same-origin".equals(site) && !"none".equals(site))) {
                reject(response, 403, "request_blocked");
                return;
            }
            if (LOGIN.matches(request)) {
                long retryAfter = limiter.retryAfter(request.getRemoteAddr());
                if (retryAfter > 0) {
                    response.setHeader("Retry-After", Long.toString(retryAfter));
                    reject(response, 429, "too_many_attempts");
                    return;
                }
            }
        }
        chain.doFilter(request, response);
    }

    private static void reject(HttpServletResponse response, int status, String reason) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + reason + "\"}");
    }
}
