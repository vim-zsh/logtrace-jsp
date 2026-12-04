<%@ tag language="java" pageEncoding="UTF-8" trimDirectiveWhitespaces="true" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fmt" uri="jakarta.tags.fmt" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ attribute name="currentPage" required="true" type="java.lang.Integer" %>
<%@ attribute name="totalPages" required="true" type="java.lang.Integer" %>
<%@ attribute name="startPage" required="true" type="java.lang.Integer" %>
<%@ attribute name="endPage" required="true" type="java.lang.Integer" %>
<%@ attribute name="totalItems" required="true" type="java.lang.Integer" %>
<%@ attribute name="baseUrl" required="true" type="java.lang.String" %>
<%@ attribute name="anchor" required="false" type="java.lang.String" %>
<%@ attribute name="ariaLabel" required="false" type="java.lang.String" %>
<c:if test="${totalPages > 1}">
    <c:set var="sep" value="${fn:contains(baseUrl, '?') ? '&' : '?'}" />
    <c:set var="hashSuffix" value="${empty anchor ? '' : anchor}" />
    <div class="p-3 border-top d-flex justify-content-between align-items-center flex-wrap gap-2">
        <div class="small text-muted lt-tabular">
            페이지 <strong class="lt-mono"><c:out value="${currentPage}" /></strong> / <span class="lt-mono"><c:out value="${totalPages}" /></span>
            (총 <fmt:formatNumber value="${totalItems}" />건)
        </div>
        <nav aria-label="<c:out value='${empty ariaLabel ? "페이지 이동" : ariaLabel}' />">
            <ul class="pagination pagination-sm mb-0">
                <c:if test="${currentPage > 1}">
                    <li class="page-item"><a class="page-link" href="<c:out value='${baseUrl}${sep}page=1${hashSuffix}' />">처음</a></li>
                    <li class="page-item"><a class="page-link" href="<c:out value='${baseUrl}${sep}page=${currentPage - 1}${hashSuffix}' />">이전</a></li>
                </c:if>
                <c:forEach var="p" begin="${startPage}" end="${endPage}">
                    <li class="page-item ${p eq currentPage ? 'active' : ''}">
                        <a class="page-link lt-tabular" href="<c:out value='${baseUrl}${sep}page=${p}${hashSuffix}' />"><c:out value="${p}" /></a>
                    </li>
                </c:forEach>
                <c:if test="${currentPage < totalPages}">
                    <li class="page-item"><a class="page-link" href="<c:out value='${baseUrl}${sep}page=${currentPage + 1}${hashSuffix}' />">다음</a></li>
                    <li class="page-item"><a class="page-link" href="<c:out value='${baseUrl}${sep}page=${totalPages}${hashSuffix}' />">마지막</a></li>
                </c:if>
            </ul>
        </nav>
    </div>
</c:if>
