package com.logtrace.filter;

import com.logtrace.config.AppConfig;
import com.logtrace.security.CsrfTokenUtil;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

@WebFilter("/*")
public class SecurityHeadersFilter implements Filter {

    private static final String UTF_8 = StandardCharsets.UTF_8.name();
    private static final String CSP_POLICY =
            "default-src 'self'; "
                    + "script-src 'self' https://cdn.jsdelivr.net; "
                    + "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
                    + "img-src 'self' data:; "
                    + "font-src 'self'; "
                    + "connect-src 'self'; "
                    + "object-src 'none'; "
                    + "frame-ancestors 'none'; "
                    + "base-uri 'self'; "
                    + "form-action 'self'";
    private static final String PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()";

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (request.getCharacterEncoding() == null) {
            request.setCharacterEncoding(UTF_8);
        }
        response.setCharacterEncoding(UTF_8);

        if (response instanceof HttpServletResponse httpResponse) {
            httpResponse.setHeader("X-Content-Type-Options", "nosniff");
            httpResponse.setHeader("X-Frame-Options", "DENY");
            httpResponse.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
            httpResponse.setHeader("Permissions-Policy", PERMISSIONS_POLICY);
            httpResponse.setHeader("Content-Security-Policy", CSP_POLICY);

            if (request instanceof HttpServletRequest httpReq) {
                if (isStaticAsset(httpReq)) {
                    String qs = httpReq.getQueryString();
                    if (qs != null && qs.contains("v=")) {
                        httpResponse.setHeader("Cache-Control", "public, max-age=31536000, immutable");
                    }
                } else {
                    httpReq.setAttribute("assetVersion", AppConfig.getAssetVersion());
                    httpResponse.setHeader("Cache-Control", "no-store, max-age=0");
                    httpResponse.setHeader("Pragma", "no-cache");

                    if ("POST".equalsIgnoreCase(httpReq.getMethod()) && !CsrfTokenUtil.isValid(httpReq)) {
                        CsrfTokenUtil.getOrCreateToken(httpReq);
                        httpResponse.setStatus(HttpServletResponse.SC_FORBIDDEN);
                        httpReq.setAttribute("errorCode", HttpServletResponse.SC_FORBIDDEN);
                        httpReq.setAttribute(
                                "errorMessage",
                                "요청 확인 시간이 만료되었거나 올바르지 않은 요청입니다. 화면을 새로고침한 뒤 다시 시도해 주세요.");
                        httpReq.getRequestDispatcher("/WEB-INF/views/error.jsp").forward(httpReq, httpResponse);
                        return;
                    }

                    CsrfTokenUtil.getOrCreateToken(httpReq);
                }
            }
        }

        chain.doFilter(request, response);
    }

    private static boolean isStaticAsset(HttpServletRequest req) {
        String servletPath = req.getServletPath();
        if (servletPath != null && servletPath.startsWith("/assets/")) {
            return true;
        }
        String uri = req.getRequestURI();
        String ctx = req.getContextPath();
        if (uri != null) {
            String rel = (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx))
                    ? uri.substring(ctx.length())
                    : uri;
            return rel.startsWith("/assets/");
        }
        return false;
    }
}
