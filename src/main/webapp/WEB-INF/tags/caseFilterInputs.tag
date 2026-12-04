<%@ tag language="java" pageEncoding="UTF-8" trimDirectiveWhitespaces="true" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ attribute name="findingFilter" required="false" type="com.logtrace.model.FindingFilter" %>
<%@ attribute name="eventFilter" required="false" type="com.logtrace.model.EventFilter" %>
<%@ attribute name="actionTagParamName" required="false" type="java.lang.String" %>
<%@ attribute name="page" required="false" type="java.lang.Integer" %>
<c:if test="${not empty findingFilter}">
    <c:if test="${not empty findingFilter.keyword}"><input type="hidden" name="keyword" value="<c:out value='${findingFilter.keyword}' />"></c:if>
    <c:if test="${not empty findingFilter.riskLevel}"><input type="hidden" name="riskLevel" value="<c:out value='${findingFilter.riskLevel}' />"></c:if>
    <c:if test="${not empty findingFilter.countryCode}"><input type="hidden" name="countryCode" value="<c:out value='${findingFilter.countryCode}' />"></c:if>
    <c:if test="${not empty findingFilter.actionTag}">
        <input type="hidden" name="<c:out value='${empty actionTagParamName ? "actionTag" : actionTagParamName}' />" value="<c:out value='${findingFilter.actionTag}' />">
    </c:if>
    <c:if test="${not empty findingFilter.sortBy}"><input type="hidden" name="sortBy" value="<c:out value='${findingFilter.sortBy}' />"></c:if>
    <c:if test="${not empty findingFilter.sortDir}"><input type="hidden" name="sortDir" value="<c:out value='${findingFilter.sortDir}' />"></c:if>
</c:if>
<c:if test="${not empty eventFilter}">
    <c:if test="${not empty eventFilter.keyword}"><input type="hidden" name="eventKeyword" value="<c:out value='${eventFilter.keyword}' />"></c:if>
    <c:if test="${not empty eventFilter.attackType}"><input type="hidden" name="attackType" value="<c:out value='${eventFilter.attackType}' />"></c:if>
    <c:if test="${not empty eventFilter.ipAddress}"><input type="hidden" name="eventIp" value="<c:out value='${eventFilter.ipAddress}' />"></c:if>
</c:if>
<c:if test="${not empty page and page > 1}">
    <input type="hidden" name="page" value="<c:out value='${page}' />">
</c:if>
