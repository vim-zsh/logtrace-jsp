package com.logtrace.controller;

import com.logtrace.service.CaseAnalysisService;
import com.logtrace.service.ThreatGuide;
import com.logtrace.util.StringUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.Part;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebServlet(name = "CaseCreateServlet", urlPatterns = {"/cases/new", "/cases/sample"})
@MultipartConfig(maxFileSize = 10485760, maxRequestSize = 12582912)
public class CaseCreateServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(CaseCreateServlet.class);
    private static final int SC_TOO_MANY_REQUESTS = 429;
    private static final long DEFAULT_UPLOAD_COOLDOWN_MS = 3_000L;
    private static final String UPLOAD_GUARD_ATTR = "logtrace.upload.inProgress";
    private static final String UPLOAD_LAST_TS_ATTR = "logtrace.upload.lastCompletedMs";
    private static final String CLASSPATH_SAMPLE_LOG = "/sample_access.log";

    private final transient CaseAnalysisService caseAnalysisService = new CaseAnalysisService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if ("/cases/sample".equals(req.getServletPath())) {
            serveSampleLog(resp);
            return;
        }
        req.setAttribute("attackCatalog", ThreatGuide.getAttackCatalog());
        req.getRequestDispatcher("/WEB-INF/views/case-form.jsp").forward(req, resp);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if (!"/cases/new".equals(req.getServletPath())) {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }

        String title;
        String analystMemo;
        String logText;
        Part filePart = null;
        boolean hasUploadedFile = false;
        String originalFilename = "pasted_access.log";

        try {
            title = StringUtil.trimToEmpty(req.getParameter("title"));
            analystMemo = StringUtil.trimToEmpty(req.getParameter("analystMemo"));
            logText = StringUtil.nonNull(req.getParameter("logText"));

            String contentType = req.getContentType();
            if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("multipart/")) {
                filePart = req.getPart("logFile");
            }
            if (filePart != null && filePart.getSize() > 0) {
                hasUploadedFile = true;
                String submitted = sanitizeFilename(filePart.getSubmittedFileName());
                if (!submitted.isEmpty()) {
                    originalFilename = submitted;
                }
            }
        } catch (IllegalStateException e) {
            LOG.warn("Uploaded file exceeded size limit", e);
            forwardWithError(req, resp, HttpServletResponse.SC_BAD_REQUEST,
                    "업로드 가능한 최대 파일 크기(10MB)를 초과했습니다.", "", "", "");
            return;
        }

        if (!hasUploadedFile && StringUtil.isBlank(logText)) {
            forwardWithError(req, resp, HttpServletResponse.SC_BAD_REQUEST,
                    "점검할 로그 파일을 올리거나 접속 기록 텍스트를 입력해 주세요.",
                    title, analystMemo, logText);
            return;
        }

        HttpSession session = req.getSession(true);
        AtomicBoolean inProgress = getOrCreateUploadGuard(session);
        AtomicLong lastCompletedMs = getOrCreateLastUploadTimestamp(session);
        long cooldownMs = resolveUploadCooldownMs();

        if (!inProgress.compareAndSet(false, true)) {
            forwardWithError(req, resp, SC_TOO_MANY_REQUESTS,
                    "이전 로그 점검이 아직 진행 중입니다. 잠시 후 다시 시도해 주세요.",
                    title, analystMemo, logText);
            return;
        }

        try {
            long elapsed = System.currentTimeMillis() - lastCompletedMs.get();
            if (cooldownMs > 0 && elapsed >= 0 && elapsed < cooldownMs) {
                long retryAfterSec = Math.max(1L, (cooldownMs - elapsed + 999L) / 1000L);
                resp.setHeader("Retry-After", String.valueOf(retryAfterSec));
                forwardWithError(req, resp, SC_TOO_MANY_REQUESTS,
                        "연속 점검 요청 간격이 너무 짧습니다. " + retryAfterSec + "초 뒤에 다시 시도해 주세요.",
                        title, analystMemo, logText);
                return;
            }

            if (title.isEmpty()) {
                title = originalFilename + " 보안 점검";
            }
            title = StringUtil.truncate(title, 150);

            long caseId;
            if (hasUploadedFile) {
                try (InputStream in = filePart.getInputStream()) {
                    caseId = caseAnalysisService.analyzeAndSaveCase(
                            title, "AUTO", originalFilename, analystMemo, in);
                }
            } else {
                caseId = caseAnalysisService.analyzeAndSaveCase(
                        title, "AUTO", originalFilename, analystMemo, logText);
            }

            lastCompletedMs.set(System.currentTimeMillis());
            resp.sendRedirect(req.getContextPath() + "/cases/detail?id=" + caseId + "&msg=created");
        } catch (IllegalArgumentException e) {
            forwardWithError(req, resp, HttpServletResponse.SC_BAD_REQUEST,
                    e.getMessage(), title, analystMemo, logText);
        } catch (Exception e) {
            LOG.error("Failed to analyze and save log case", e);
            forwardWithError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "로그 점검 및 저장 중 오류가 발생했습니다. 로그 형식과 DB 연결 상태를 확인해 주세요.",
                    title, analystMemo, logText);
        } finally {
            inProgress.set(false);
        }
    }

    private void serveSampleLog(HttpServletResponse resp) throws IOException {
        String sampleContent = loadSampleLog();
        if (StringUtil.isBlank(sampleContent)) {
            resp.sendError(HttpServletResponse.SC_NOT_FOUND, "예시 로그 파일을 찾을 수 없습니다.");
            return;
        }
        resp.setContentType("text/plain; charset=UTF-8");
        resp.setCharacterEncoding(StandardCharsets.UTF_8.name());
        resp.setHeader("Cache-Control", "no-store");
        resp.getWriter().write(sampleContent);
    }

    private String loadSampleLog() {
        try (InputStream in = CaseCreateServlet.class.getResourceAsStream(CLASSPATH_SAMPLE_LOG)) {
            if (in != null) {
                String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                if (!StringUtil.isBlank(content)) {
                    return content;
                }
            }
        } catch (IOException e) {
            LOG.debug("Unable to read classpath sample log {}: {}", CLASSPATH_SAMPLE_LOG, e.getMessage());
        }
        return loadSampleLogFromDisk();
    }

    private String loadSampleLogFromDisk() {
        Set<Path> candidates = new LinkedHashSet<>();
        addAncestorSamplePaths(candidates, System.getProperty("user.dir"), 4);
        addAncestorSamplePaths(candidates, getServletContext().getRealPath("/"), 5);

        for (Path candidate : candidates) {
            try {
                if (Files.isRegularFile(candidate) && Files.isReadable(candidate)) {
                    return Files.readString(candidate, StandardCharsets.UTF_8);
                }
            } catch (IOException e) {
                LOG.debug("Unable to read sample log at {}: {}", candidate, e.getMessage());
            }
        }
        return null;
    }

    private static void addAncestorSamplePaths(Set<Path> target, String startDir, int maxDepth) {
        if (StringUtil.isBlank(startDir)) {
            return;
        }
        Path dir = Path.of(startDir).toAbsolutePath().normalize();
        for (int i = 0; i < maxDepth && dir != null; i++) {
            target.add(dir.resolve("sample-logs").resolve("sample_access.log"));
            dir = dir.getParent();
        }
    }

    private static AtomicBoolean getOrCreateUploadGuard(HttpSession session) {
        synchronized (session) {
            Object existing = session.getAttribute(UPLOAD_GUARD_ATTR);
            if (existing instanceof AtomicBoolean guard) {
                return guard;
            }
            AtomicBoolean created = new AtomicBoolean(false);
            session.setAttribute(UPLOAD_GUARD_ATTR, created);
            return created;
        }
    }

    private static AtomicLong getOrCreateLastUploadTimestamp(HttpSession session) {
        synchronized (session) {
            Object existing = session.getAttribute(UPLOAD_LAST_TS_ATTR);
            if (existing instanceof AtomicLong ts) {
                return ts;
            }
            AtomicLong created = new AtomicLong(0L);
            session.setAttribute(UPLOAD_LAST_TS_ATTR, created);
            return created;
        }
    }

    private static long resolveUploadCooldownMs() {
        String configured = StringUtil.firstNonBlank(
                System.getProperty("logtrace.upload.cooldown.ms"),
                System.getenv("LOGTRACE_UPLOAD_COOLDOWN_MS"));
        if (configured != null) {
            try {
                return Math.max(0L, Long.parseLong(configured));
            } catch (NumberFormatException ignored) {
                // fall through to default
            }
        }
        return DEFAULT_UPLOAD_COOLDOWN_MS;
    }

    private void forwardWithError(HttpServletRequest req, HttpServletResponse resp, int statusCode,
                                  String errorMessage, String title, String analystMemo, String logText)
            throws ServletException, IOException {
        resp.setStatus(statusCode);
        req.setAttribute("attackCatalog", ThreatGuide.getAttackCatalog());
        req.setAttribute("errorMessage", errorMessage);
        req.setAttribute("formTitle", title);
        req.setAttribute("formAnalystMemo", analystMemo);
        req.setAttribute("formLogText", logText);
        req.getRequestDispatcher("/WEB-INF/views/case-form.jsp").forward(req, resp);
    }

    private static String sanitizeFilename(String submittedName) {
        if (submittedName == null) {
            return "";
        }
        String normalized = submittedName.replace('\\', '/');
        int idx = normalized.lastIndexOf('/');
        String base = (idx >= 0 ? normalized.substring(idx + 1) : normalized).trim();
        return StringUtil.truncate(base, 255);
    }
}
