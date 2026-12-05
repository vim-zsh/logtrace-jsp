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
import java.util.Locale;

@WebFilter("/*")
public class SecurityHeadersFilter implements Filter {

    private static final String UTF_8 = StandardCharsets.UTF_8.name();
    private static final long MAX_MULTIPART_REQUEST_BYTES = 12_582_912L;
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

                    if ("POST".equalsIgnoreCase(httpReq.getMethod())) {
                        if (isOversizedMultipart(httpReq)) {
                            forwardError(httpReq, httpResponse, HttpServletResponse.SC_BAD_REQUEST,
                                    "업로드 가능한 최대 파일 크기(10MB)를 초과했습니다.");
                            return;
                        }
                        boolean csrfValid;
                        try {
                            csrfValid = CsrfTokenUtil.isValid(httpReq);
                        } catch (IllegalStateException ex) {
                            forwardError(httpReq, httpResponse, HttpServletResponse.SC_BAD_REQUEST,
                                    "업로드 가능한 최대 파일 크기(10MB)를 초과했습니다.");
                            return;
                        }
                        if (!csrfValid) {
                            forwardError(httpReq, httpResponse, HttpServletResponse.SC_FORBIDDEN,
                                    "요청 확인 시간이 만료되었거나 올바르지 않은 요청입니다. 화면을 새로고침한 뒤 다시 시도해 주세요.");
                            return;
                        }
                    }

                    CsrfTokenUtil.getOrCreateToken(httpReq);
                }
            }
        }

        chain.doFilter(request, response);
    }

    private static void forwardError(HttpServletRequest req, HttpServletResponse resp,
                                     int status, String message) throws ServletException, IOException {
        CsrfTokenUtil.getOrCreateToken(req);
        resp.setStatus(status);
        req.setAttribute("errorCode", status);
        req.setAttribute("errorMessage", message);
        req.getRequestDispatcher("/WEB-INF/views/error.jsp").forward(req, resp);
    }

    private static boolean isOversizedMultipart(HttpServletRequest req) {
        String ct = req.getContentType();
        return ct != null
                && ct.toLowerCase(Locale.ROOT).startsWith("multipart/")
                && req.getContentLengthLong() > MAX_MULTIPART_REQUEST_BYTES;
    }

    private static boolean isStaticAsset(HttpServletRequest req) {
        String servletPath = req.getServletPath();
        return servletPath != null && servletPath.startsWith("/assets/");
    }
}
