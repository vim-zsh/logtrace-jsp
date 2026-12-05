<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" isErrorPage="true" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="lt" tagdir="/WEB-INF/tags" %>
<c:set var="pageTitle" value="오류 안내" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<c:set var="statusCode" value="${not empty errorCode ? errorCode : (not empty requestScope['jakarta.servlet.error.status_code'] ? requestScope['jakarta.servlet.error.status_code'] : 500)}" />
<div class="my-5 mx-auto lt-error-wrap">
    <div class="lt-card">
        <div class="lt-card-body p-4 p-md-5 text-center">
            <div class="mb-3">
                <lt:riskPill level="NEUTRAL" label="오류 코드 ${statusCode}" />
            </div>
            <h1 class="h4 fw-semibold mb-3">
                <c:choose>
                    <c:when test="${statusCode eq 400}">요청 내용을 다시 확인해 주세요</c:when>
                    <c:when test="${statusCode eq 403}">보안 확인이 필요합니다</c:when>
                    <c:when test="${statusCode eq 404}">요청하신 화면을 찾을 수 없습니다</c:when>
                    <c:when test="${statusCode eq 405}">허용되지 않는 요청 방식입니다</c:when>
                    <c:when test="${statusCode eq 429}">요청 간격이 너무 짧습니다</c:when>
                    <c:otherwise>일시적인 문제가 발생했습니다</c:otherwise>
                </c:choose>
            </h1>
            <p class="text-muted mb-4">
                <c:choose>
                    <c:when test="${not empty errorMessage}">
                        <c:out value="${errorMessage}" />
                    </c:when>
                    <c:when test="${statusCode eq 400}">입력하신 항목이나 요청 형식이 올바르지 않습니다. 내용을 확인한 뒤 다시 시도해 주세요.</c:when>
                    <c:when test="${statusCode eq 403}">오래된 화면에서 요청했거나 접근 권한이 확인되지 않았습니다. 화면을 새로고침한 뒤 다시 시도해 주세요.</c:when>
                    <c:when test="${statusCode eq 404}">주소가 잘못 입력되었거나 이미 삭제된 기록입니다. 전체 현황 화면에서 다시 이동해 주세요.</c:when>
                    <c:when test="${statusCode eq 405}">해당 주소에서 지원하지 않는 HTTP 메서드 요청입니다. 화면의 버튼이나 메뉴를 이용해 다시 접근해 주세요.</c:when>
                    <c:when test="${statusCode eq 429}">연속 요청 제한이 적용되었습니다. 잠시 기다린 뒤 다시 시도해 주세요.</c:when>
                    <c:otherwise>요청을 처리하는 도중 예상하지 못한 문제가 생겼습니다. 잠시 후 다시 시도해 주세요.</c:otherwise>
                </c:choose>
            </p>
            <div class="d-flex flex-wrap justify-content-center gap-2">
                <button type="button" class="btn lt-btn-outline" data-history-back="true" data-fallback-url="${ctx}/dashboard">이전 화면으로</button>
                <a href="${ctx}/dashboard" class="btn lt-btn-primary">전체 현황으로 이동</a>
            </div>
        </div>
    </div>
</div>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
