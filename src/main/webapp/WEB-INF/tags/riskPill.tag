<%@ tag language="java" pageEncoding="UTF-8" trimDirectiveWhitespaces="true" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ attribute name="level" required="true" type="java.lang.String" %>
<%@ attribute name="label" required="false" type="java.lang.String" %>
<%@ attribute name="score" required="false" type="java.lang.Integer" %>
<c:choose>
    <c:when test="${level eq 'HIGH'}"><c:set var="pillClass" value="lt-pill-high" /><c:set var="defaultLabel" value="위험" /></c:when>
    <c:when test="${level eq 'MEDIUM'}"><c:set var="pillClass" value="lt-pill-med" /><c:set var="defaultLabel" value="주의" /></c:when>
    <c:when test="${level eq 'LOW'}"><c:set var="pillClass" value="lt-pill-low" /><c:set var="defaultLabel" value="낮음" /></c:when>
    <c:when test="${level eq 'CLEAN'}"><c:set var="pillClass" value="lt-pill-safe" /><c:set var="defaultLabel" value="안전" /></c:when>
    <c:otherwise><c:set var="pillClass" value="lt-pill-neutral" /><c:set var="defaultLabel" value="${level}" /></c:otherwise>
</c:choose>
<span class="lt-pill ${pillClass}${not empty score ? ' lt-tabular' : ''}">
    <span class="lt-dot" aria-hidden="true"></span>
    <c:choose>
        <c:when test="${not empty label}"><c:out value="${label}" /></c:when>
        <c:when test="${not empty score}"><c:out value="${defaultLabel}" />&nbsp;<c:out value="${score}" />점</c:when>
        <c:otherwise><c:out value="${defaultLabel}" /></c:otherwise>
    </c:choose>
</span>
