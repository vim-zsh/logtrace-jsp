package com.logtrace.service;

import com.logtrace.model.AnalysisCase;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.DashboardStats;
import com.logtrace.model.IpIntel;
import com.logtrace.model.RiskLevel;
import com.logtrace.util.StringUtil;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Plain-Korean security guide, 8-rule attack catalog, and executive verdict builder.
 */
public final class ThreatGuide {

    public static final String LEVEL_HIGH = RiskLevel.HIGH.name();
    public static final String LEVEL_MEDIUM = RiskLevel.MEDIUM.name();
    public static final String LEVEL_LOW = RiskLevel.LOW.name();
    public static final String LEVEL_CLEAN = "CLEAN";

    private static final Map<String, AttackMeta> ATTACK_CATALOG = createCatalog();

    private ThreatGuide() {
    }

    private static Map<String, AttackMeta> createCatalog() {
        Map<String, AttackMeta> map = new LinkedHashMap<>();
        map.put(AccessLogParser.ATTACK_SQLI, new AttackMeta(
                "DB 조회·조작 시도",
                "요청 주소에 데이터베이스 명령어를 섞어 회원 정보나 내부 데이터를 빼내려 한 흔적입니다.",
                "해당 주소의 DB 조회 코드가 파라미터 바인딩(PreparedStatement)으로 작성됐는지 확인하세요."
        ));
        map.put(AccessLogParser.ATTACK_PATH_TRAVERSAL, new AttackMeta(
                "서버 내부 파일 접근 시도",
                "상위 폴더(../) 이동 문자로 서버 설정 파일이나 비밀번호 파일 열람을 노린 요청입니다.",
                "파일 다운로드·조회 기능에서 상위 경로 입력을 막고 허용된 폴더만 읽도록 점검하세요."
        ));
        map.put(AccessLogParser.ATTACK_XSS, new AttackMeta(
                "브라우저 스크립트 삽입 시도",
                "화면 출력값에 실행 코드를 심어 방문자 브라우저의 쿠키나 세션 탈취를 노린 요청입니다.",
                "검색어나 게시글을 화면에 표시할 때 HTML 문자 이스케이프가 적용됐는지 확인하세요."
        ));
        map.put(AccessLogParser.ATTACK_CMD_RCE, new AttackMeta(
                "원격 명령·코드 실행 시도",
                "요청 주소나 접속 도구 헤더에 서버 셸 명령어(;wget, |sh)나 Log4Shell(${jndi:) 구문을 넣어 원격 실행을 노린 흔적입니다.",
                "외부 입력값을 시스템 명령어나 로그 포매터에 전달하지 않는지 확인하고 관련 라이브러리를 최신 버전으로 유지하세요."
        ));
        map.put(AccessLogParser.ATTACK_SCANNER_UA, new AttackMeta(
                "자동 취약점 스캐너 탐지",
                "sqlmap이나 Nikto 같은 자동화 점검 도구로 서버 약점을 한꺼번에 훑은 흔적입니다.",
                "반복 접속이 이어지면 해당 공인 IP를 방화벽 차단 후보로 등록해 두세요."
        ));
        map.put(AccessLogParser.ATTACK_BRUTE_FORCE_AUTH, new AttackMeta(
                "로그인 반복 대입 시도",
                "로그인이나 관리자 경로에서 10분 이내에 인증 실패(401, 403)가 5회 이상 집중된 계정 탈취 시도입니다.",
                "로그인 실패 횟수 제한(계정 잠금)과 관리자 비밀번호 강도를 점검하세요."
        ));
        map.put(AccessLogParser.ATTACK_SENSITIVE_FILE_SCAN, new AttackMeta(
                "설정·관리자 파일 탐색",
                "환경설정(.env), 소스 저장소(.git/), 관리자 페이지(/wp-admin) 노출 여부를 확인한 시도입니다.",
                "웹 공개 폴더 밖에 설정·백업 파일을 두고 관리자 경로 접근을 제한하세요."
        ));
        map.put(AccessLogParser.ATTACK_EXCESSIVE_404, new AttackMeta(
                "없는 페이지 대량 탐색",
                "10분 이내에 존재하지 않는 주소를 10회 이상 연속 요청해 숨겨진 관리 페이지를 찾은 흔적입니다.",
                "자동 탐색 IP로 의심되면 요청 속도 제한(Rate Limit) 적용을 검토하세요."
        ));
        return Collections.unmodifiableMap(map);
    }

    public static Map<String, AttackMeta> getAttackCatalog() {
        return ATTACK_CATALOG;
    }

    public static String getAttackLabel(String code) {
        if (StringUtil.isBlank(code)) {
            return "기타 이상 요청";
        }
        AttackMeta meta = ATTACK_CATALOG.get(code.trim().toUpperCase(Locale.ROOT));
        return meta != null ? meta.getLabel() : code.trim();
    }

    public static Verdict buildDashboardVerdict(DashboardStats stats) {
        if (stats == null || stats.getTotalCases() == 0) {
            return new Verdict(
                    LEVEL_CLEAN,
                    "시작 안내",
                    "아직 점검한 서버 로그가 없습니다",
                    "웹 서버 접속 로그를 올리면 공격 의심 요청을 자동 분류하고 외부 IP 위험도를 한눈에 정리해 드립니다.",
                    "오른쪽 상단의 '새 로그 점검'에서 예시 로그를 불러와 바로 결과를 확인해 보세요."
            );
        }

        int highRisk = stats.getHighRiskFindingsCount();
        long totalEvents = stats.getTotalSuspiciousEvents();
        int totalCases = stats.getTotalCases();
        String topAttacks = formatTopAttackLabels(
                stats.getAttackTypeCounts() != null ? stats.getAttackTypeCounts().keySet() : Collections.emptySet(),
                3
        );

        if (highRisk > 0) {
            String attackSuffix = topAttacks.isEmpty() ? "" : " 주요 유형은 " + topAttacks + "입니다.";
            return new Verdict(
                    LEVEL_HIGH,
                    "즉시 확인 필요",
                    "우선 확인이 필요한 고위험 외부 IP " + highRisk + "건이 있습니다",
                    "총 " + totalCases + "건의 점검 기록에서 의심 요청 " + totalEvents + "건이 탐지되었습니다." + attackSuffix,
                    "아래 최근 점검 기록을 열어 고위험 IP의 근거를 확인하고 방화벽 차단 목록을 검토하세요."
            );
        }

        if (totalEvents > 0) {
            String attackSuffix = topAttacks.isEmpty() ? "" : " (" + topAttacks + ")";
            return new Verdict(
                    LEVEL_MEDIUM,
                    "경계 관찰",
                    "고위험 IP는 없으나 비정상 탐색 시도가 감지되었습니다",
                    "총 " + totalCases + "건의 점검 기록에서 의심 요청 " + totalEvents + "건이 확인되었습니다" + attackSuffix + ".",
                    "반복적으로 접근하는 IP가 있는지 점검 상세 화면에서 경과를 살펴보세요."
            );
        }

        return new Verdict(
                LEVEL_CLEAN,
                "양호",
                "점검한 로그에서 공격 의심 흔적이 발견되지 않았습니다",
                "총 " + totalCases + "건의 로그 점검 결과 현재까지 확인된 의심 요청이 0건입니다.",
                "현재 추가 차단 조치는 필요하지 않습니다. 정기적으로 새 로그를 올려 점검하세요."
        );
    }

    public static Verdict buildCaseVerdict(AnalysisCase analysisCase, List<CaseIpFinding> allFindings) {
        if (analysisCase == null) {
            return new Verdict(
                    LEVEL_CLEAN,
                    "정보 없음",
                    "점검 기록을 찾을 수 없습니다",
                    "선택한 점검 기록 데이터가 존재하지 않습니다.",
                    "점검 기록 목록으로 돌아가 다른 항목을 선택하세요."
            );
        }

        List<CaseIpFinding> safeFindings = allFindings != null ? allFindings : Collections.emptyList();
        int publicHigh = 0;
        int privateAlerts = 0;
        int mediumCount = 0;
        Set<String> attackCodes = new LinkedHashSet<>();

        for (CaseIpFinding f : safeFindings) {
            if (f == null) {
                continue;
            }
            boolean isPrivate = f.isPrivateIp()
                    || (!f.isInvalidIp() && ThreatEnrichmentService.isPrivateOrReservedIp(f.getIpAddress()));
            if (LEVEL_HIGH.equals(f.getRiskLevel())) {
                if (isPrivate) {
                    privateAlerts++;
                } else {
                    publicHigh++;
                }
            } else if (LEVEL_MEDIUM.equals(f.getRiskLevel())) {
                mediumCount++;
                if (isPrivate && f.getSuspiciousRequests() > 0) {
                    privateAlerts++;
                }
            } else if (isPrivate && f.getSuspiciousRequests() > 0) {
                privateAlerts++;
            }
            StringUtil.collectCsvTokens(f.getMainAttackTypes(), attackCodes);
        }

        int totalHigh = Math.max(publicHigh, analysisCase.getHighRiskIpsCount());
        int totalEvents = analysisCase.getSuspiciousEventsCount();
        String topAttacks = formatTopAttackLabels(attackCodes, 3);

        if (totalHigh > 0) {
            String targetPhrase = publicHigh > 0
                    ? "차단 검토가 필요한 고위험 외부 IP " + publicHigh + "개"
                    : "고위험 IP " + totalHigh + "개";
            String attackPhrase = topAttacks.isEmpty() ? "" : topAttacks + " 등 ";
            String privateNote = privateAlerts > 0
                    ? " 내부 사설 IP(" + privateAlerts + "개)는 차단 대상이 아니므로 테스트 접속 여부를 확인하세요."
                    : "";
            return new Verdict(
                    LEVEL_HIGH,
                    "주의·차단 검토",
                    targetPhrase + "가 확인되었습니다",
                    "전체 " + analysisCase.getTotalLines() + "줄 중 " + attackPhrase
                            + "의심 요청 " + totalEvents + "건이 탐지되었습니다." + privateNote,
                    "아래 IP 표에서 고위험 항목을 '차단 후보'로 지정하거나 방화벽 차단 목록(Nginx, UFW)을 내려받으세요."
            );
        }

        if (mediumCount > 0) {
            String attackPhrase = topAttacks.isEmpty() ? "비정상 탐색" : topAttacks;
            return new Verdict(
                    LEVEL_MEDIUM,
                    "경계 관찰",
                    "중간 위험 IP " + mediumCount + "개가 감지되었습니다",
                    "고위험 공격은 없으나 " + attackPhrase + " 흔적 " + totalEvents + "건이 확인되었습니다.",
                    "의심 IP의 세부 요청 내역을 확인하고 반복 접근이 지속되면 차단을 검토하세요."
            );
        }

        if (totalEvents > 0) {
            String attackPhrase = topAttacks.isEmpty() ? "경미한 탐색" : topAttacks;
            return new Verdict(
                    LEVEL_LOW,
                    "낮은 위험",
                    "경미한 탐색 흔적만 발견되어 즉각 위협은 낮습니다",
                    "전체 " + analysisCase.getTotalLines() + "줄 중 " + attackPhrase + " 요청 " + totalEvents + "건이 기록되었습니다.",
                    "즉시 차단할 수준은 아니며 같은 IP가 반복 접속하는지 가볍게 살펴보세요."
            );
        }

        return new Verdict(
                LEVEL_CLEAN,
                "안전",
                "공격 의심 흔적이 발견되지 않았습니다",
                "전체 " + analysisCase.getTotalLines() + "줄과 고유 IP " + analysisCase.getUniqueIpsCount()
                        + "개를 점검한 결과 공격 패턴이 탐지되지 않았습니다.",
                "별도 차단 조치는 필요하지 않습니다. 점검 상태를 '조치 완료'로 정리해 두세요."
        );
    }

    public static Verdict explainIpIntel(IpIntel intel) {
        if (intel == null) {
            return new Verdict(
                    LEVEL_CLEAN,
                    "안내",
                    "조회된 IP 정보가 없습니다",
                    "IP 주소를 입력하면 소속 기관, 국가, 노출 포트와 취약점 정보를 정리해 드립니다.",
                    "위 입력창에 확인할 IPv4 또는 IPv6 주소를 입력해 보세요."
            );
        }

        String sourceApis = StringUtil.trimToEmpty(intel.getSourceApis());
        if (ThreatEnrichmentService.SOURCE_INVALID_IP.equalsIgnoreCase(sourceApis) || intel.isInvalidIp()) {
            return new Verdict(
                    LEVEL_LOW,
                    "IP 형식 아님",
                    "표준 IP 주소 형식이 아닌 호스트명 또는 잘못된 값입니다",
                    "외부 위협 조회는 표준 IPv4나 IPv6 주소에서만 동작합니다.",
                    "웹 서버 로그 설정이 IP 대신 도메인명을 기록하고 있는지 확인하세요."
            );
        }

        if (intel.isPrivateIp() || ThreatEnrichmentService.isPrivateOrReservedIp(intel.getIpAddress())) {
            return new Verdict(
                    LEVEL_CLEAN,
                    "내부 사설 IP",
                    "사내망·예약 네트워크 주소로 외부 차단 대상이 아닙니다",
                    "공유기, 사내 PC, 개발 서버, 문서용 테스트 대역 등 내부·예약 네트워크 주소입니다.",
                    "의심 로그가 찍혔다면 외부 침입이 아니라 본인이나 팀원의 테스트 요청인지 먼저 확인하세요."
            );
        }

        if (sourceApis.isEmpty()
                || ThreatEnrichmentService.SOURCE_API_UNAVAILABLE.equalsIgnoreCase(sourceApis)
                || ThreatEnrichmentService.SOURCE_SKIPPED_CAP.equalsIgnoreCase(sourceApis)) {
            return new Verdict(
                    LEVEL_LOW,
                    "조회 대기",
                    "외부 위협 정보 서버에서 아직 상세 평판을 받아오지 못했습니다",
                    "네트워크 지연, 외부 API 응답 오류 또는 일괄 조회 상한으로 최신 평판 정보를 가져오지 못했습니다.",
                    "오른쪽의 '최신 정보 다시 조회' 버튼을 눌러 다시 조회해 보세요."
            );
        }

        boolean abuseChecked = intel.isAbuseChecked();
        int abuse = intel.getAbuseConfidenceScore();
        int reports = intel.getTotalReports();
        int vulns = intel.getExposedVulnsCount();
        boolean riskyPort = RiskScoringService.hasHighRiskOpenPort(intel.getOpenPorts());
        String orgLabel = buildOrgPrefix(intel);

        if ((abuseChecked && abuse >= 50) || (vulns > 0 && riskyPort)) {
            List<String> reasons = new ArrayList<>();
            if (abuseChecked && abuse >= 50) {
                reasons.add("외부 악성 신고 신뢰도 " + abuse + "%(" + reports + "건)");
            }
            if (vulns > 0) {
                reasons.add("알려진 취약점(CVE) " + vulns + "건");
            }
            if (riskyPort) {
                reasons.add("원격·관리 포트(" + intel.getOpenPorts() + ") 노출");
            }
            String uncheckedNote = abuseChecked ? "" : " (외부 악성 신고 이력 AbuseIPDB는 API 키 미설정으로 미조회)";
            return new Verdict(
                    LEVEL_HIGH,
                    "고위험 외부 IP",
                    "주의가 필요한 고위험 외부 호스트입니다",
                    orgLabel + String.join(", ", reasons) + "이 확인되었습니다." + uncheckedNote,
                    "서버 로그에 이 IP의 공격 시도가 함께 기록됐다면 방화벽 차단을 권장합니다."
            );
        }

        if ((abuseChecked && abuse >= 20) || vulns > 0 || riskyPort) {
            List<String> reasons = new ArrayList<>();
            if (abuseChecked && abuse >= 20) {
                reasons.add("외부 악성 신고 신뢰도 " + abuse + "%");
            }
            if (vulns > 0) {
                reasons.add("알려진 취약점 " + vulns + "건");
            }
            if (riskyPort) {
                reasons.add("원격·관리 포트 노출");
            }
            String uncheckedNote = abuseChecked ? "" : " (외부 악성 신고 이력 AbuseIPDB는 미조회)";
            return new Verdict(
                    LEVEL_MEDIUM,
                    "주의 관찰 IP",
                    "일부 보안 위험 신호가 확인된 외부 IP입니다",
                    orgLabel + String.join(", ", reasons) + "이 확인되었습니다." + uncheckedNote,
                    "정상 서비스 봇이나 클라우드 서버일 수도 있으므로 실제 로그 요청 내용을 함께 확인하세요."
            );
        }

        if (abuseChecked) {
            return new Verdict(
                    LEVEL_CLEAN,
                    "특이 이력 없음",
                    "알려진 악성 신고나 노출 취약점이 없는 공인 IP입니다",
                    orgLabel + "외부 악성 신고 이력(AbuseIPDB 0%)과 공개 인프라 조회에서 위험 신호가 발견되지 않았습니다.",
                    "단독 평판만으로는 정상 IP로 보입니다. 로그에서 반복 공격이 없는 한 차단할 필요가 없습니다."
            );
        }

        return new Verdict(
                LEVEL_CLEAN,
                "특이 이력 없음",
                "노출된 고위험 포트나 알려진 취약점이 없는 공인 IP입니다",
                orgLabel + "공개 인프라(InternetDB, RDAP) 조회에서 위험 신호가 없고 외부 악성 신고 이력(AbuseIPDB)은 미조회(API 키 미설정) 상태입니다.",
                "인프라 기준 특이점이 없습니다. 로그에서 반복 공격이 없는 한 차단할 필요가 없습니다."
        );
    }

    private static String buildOrgPrefix(IpIntel intel) {
        String org = intel.getOrgName();
        String country = intel.getCountryCode();
        boolean hasOrg = !StringUtil.isBlank(org);
        boolean hasCountry = !StringUtil.isBlank(country);
        if (hasOrg && hasCountry) {
            return org + "(" + country + ") 대역으로, ";
        }
        if (hasOrg) {
            return org + " 대역으로, ";
        }
        if (hasCountry) {
            return country + " 소재 대역으로, ";
        }
        return "";
    }

    private static String formatTopAttackLabels(Set<String> codes, int maxCount) {
        if (codes == null || codes.isEmpty()) {
            return "";
        }
        List<String> labels = new ArrayList<>();
        for (String code : codes) {
            if (labels.size() >= maxCount) {
                break;
            }
            String label = getAttackLabel(code);
            if (!labels.contains(label)) {
                labels.add(label);
            }
        }
        return String.join(", ", labels);
    }

    public static final class AttackMeta {
        private final String label;
        private final String summary;
        private final String actionHint;

        public AttackMeta(String label, String summary, String actionHint) {
            this.label = label;
            this.summary = summary;
            this.actionHint = actionHint;
        }

        public String getLabel() {
            return label;
        }

        public String getSummary() {
            return summary;
        }

        public String getActionHint() {
            return actionHint;
        }
    }

    public static final class Verdict {
        private final String level;
        private final String badgeText;
        private final String headline;
        private final String summary;
        private final String nextAction;

        public Verdict(String level,
                       String badgeText,
                       String headline,
                       String summary,
                       String nextAction) {
            this.level = level;
            this.badgeText = badgeText;
            this.headline = headline;
            this.summary = summary;
            this.nextAction = nextAction;
        }

        public String getLevel() {
            return level;
        }

        public String getBadgeText() {
            return badgeText;
        }

        public String getHeadline() {
            return headline;
        }

        public String getSummary() {
            return summary;
        }

        public String getNextAction() {
            return nextAction;
        }
    }
}
