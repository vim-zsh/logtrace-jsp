package com.logtrace.controller;

import com.logtrace.service.CaseAnalysisService;
import com.logtrace.util.StringUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebServlet(name = "CaseListServlet", urlPatterns = {"/cases", "/cases/delete"})
public class CaseListServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(CaseListServlet.class);
    private static final int DEFAULT_PAGE_SIZE = 20;

    private final transient CaseAnalysisService caseAnalysisService = new CaseAnalysisService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if ("/cases/delete".equals(req.getServletPath())) {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }

        String keyword = StringUtil.trimToNull(req.getParameter("keyword"));
        String status = StringUtil.trimToNull(req.getParameter("status"));
        String sortBy = StringUtil.defaultIfBlank(req.getParameter("sortBy"), "newest");
        int requestedPage = WebUtil.parsePositiveInt(req.getParameter("page"), 1);

        try {
            CaseAnalysisService.CasePage page = caseAnalysisService.loadCasePage(
                    keyword, status, sortBy, requestedPage, DEFAULT_PAGE_SIZE);
            WebUtil.applyPagination(req, requestedPage, DEFAULT_PAGE_SIZE, page.totalCases());

            StringBuilder query = new StringBuilder();
            WebUtil.appendQueryParam(query, "keyword", keyword);
            WebUtil.appendQueryParam(query, "status", status);
            WebUtil.appendQueryParamIfNotDefault(query, "sortBy", sortBy, "newest");

            req.setAttribute("cases", page.cases());
            req.setAttribute("totalCases", page.totalCases());
            req.setAttribute("keyword", StringUtil.nonNull(keyword));
            req.setAttribute("status", StringUtil.nonNull(status));
            req.setAttribute("sortBy", sortBy);
            req.setAttribute("casesPageBaseUrl", WebUtil.buildBaseUrl(req.getContextPath(), "/cases", query));
            req.getRequestDispatcher("/WEB-INF/views/case-list.jsp").forward(req, resp);
        } catch (Exception e) {
            LOG.error("Failed to list analysis cases", e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "점검 기록 목록을 불러오는 중 오류가 발생했습니다.");
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if (!"/cases/delete".equals(req.getServletPath())) {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }

        Long caseId = WebUtil.parsePositiveLong(req.getParameter("caseId"));
        if (caseId == null) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST, "유효한 점검 번호가 필요합니다.");
            return;
        }

        try {
            boolean deleted = caseAnalysisService.deleteCase(caseId);
            if (!deleted) {
                WebUtil.forwardError(req, resp, HttpServletResponse.SC_NOT_FOUND,
                        "삭제할 점검 기록(#" + caseId + ")을 찾을 수 없습니다.");
                return;
            }
            resp.sendRedirect(req.getContextPath() + "/cases?msg=deleted");
        } catch (Exception e) {
            LOG.error("Failed to delete case id={}", caseId, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "점검 기록을 삭제하는 중 오류가 발생했습니다.");
        }
    }
}
