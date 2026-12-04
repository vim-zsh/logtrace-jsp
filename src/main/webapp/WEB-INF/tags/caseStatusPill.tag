<%@ tag language="java" pageEncoding="UTF-8" trimDirectiveWhitespaces="true" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ attribute name="status" required="true" type="java.lang.String" %>
<c:choose>
    <c:when test="${status eq 'OPEN'}">
        <span class="lt-pill lt-pill-neutral">
            <span class="lt-dot" aria-hidden="true"></span>확인 전
        </span>
    </c:when>
    <c:when test="${status eq 'IN_REVIEW'}">
        <span class="lt-pill lt-pill-med">
            <span class="lt-dot" aria-hidden="true"></span>검토 중
        </span>
    </c:when>
    <c:when test="${status eq 'RESOLVED'}">
        <span class="lt-pill lt-pill-safe">
            <span class="lt-dot" aria-hidden="true"></span>조치 완료
        </span>
    </c:when>
    <c:otherwise>
        <span class="lt-pill lt-pill-neutral">
            <span class="lt-dot" aria-hidden="true"></span><c:out value="${status}" />
        </span>
    </c:otherwise>
</c:choose>
