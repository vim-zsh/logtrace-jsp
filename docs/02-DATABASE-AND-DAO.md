# 02. 데이터베이스 스키마 및 DAO 계층 명세

이 문서는 `sql/schema.sql`과 `com.logtrace.dao` 패키지(`JdbcHelper`, `AnalysisCaseDao`, `IpIntelCacheDao`, `CaseIpFindingDao`, `LogEventDao`, `StatsDao`)의 구현을 기준으로 스냅숏 데이터 모델, 테이블 4 종, 인덱스 19 개, `CHECK`·외래키 제약조건, JDBC 처리 구조, SQL Injection·IDOR 방어 설계를 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md) | [AI 활용 및 검증 기록](AI_VERIFICATION.md)

---

## 1. 데이터베이스 구성 및 스냅숏 모델 설계

### 기본 실행 사양

| 항목 | 설정값 | 적용 목적 |
| :--- | :--- | :--- |
| DBMS | MySQL 8.0 (InnoDB) | 단일 트랜잭션 롤백, `ON DELETE CASCADE`, `CHECK` 제약조건 보장 |
| 데이터베이스명 / 문자셋 | `logtrace` / `utf8mb4_unicode_ci` | 다국어 기관명과 한글 점검 제목·메모 손실 방지 |
| 격리 바인딩 | `127.0.0.1:3316` (`--mysqlx=0`, `--default-time-zone='+09:00'`) | 시스템 기본 MySQL(`3306`)과 분리하고 KST 시간대를 일관되게 유지 |
| 배치 전송 설정 | HikariCP `rewriteBatchedStatements=true` | `CaseIpFindingDao`·`LogEventDao`의 500 건 단위 배치 `INSERT`를 다중 행 구문으로 묶어 왕복 횟수 절감 |

### 개체 관계도 (ERD)

```mermaid
erDiagram
    analysis_cases ||--o{ case_ip_findings : "fk_findings_case (CASCADE)"
    analysis_cases ||--o{ log_events : "fk_events_case (CASCADE)"

    analysis_cases {
        BIGINT case_id PK
        VARCHAR_150 title
        VARCHAR_30 log_format
        VARCHAR_255 original_filename
        CHAR_64 file_sha256
        INT total_lines
        INT suspicious_events_count
        INT matched_rules_count
        INT unique_ips_count
        INT high_risk_ips_count
        VARCHAR_20 status
        TEXT analyst_memo
        DATETIME created_at
        DATETIME updated_at
    }

    case_ip_findings {
        BIGINT finding_id PK
        BIGINT case_id FK
        VARCHAR_45 ip_address
        INT total_requests
        INT suspicious_requests
        INT error_status_count
        VARCHAR_200 main_attack_types
        DATETIME first_seen_at
        DATETIME last_seen_at
        INT risk_score
        INT score_log
        INT score_abuse
        INT score_infra
        VARCHAR_15 risk_level
        VARCHAR_20 action_tag
        VARCHAR_500 analyst_note
        TINYINT_1 is_private
        CHAR_2 country_code
        VARCHAR_200 org_name
        VARCHAR_100 network_range
        VARCHAR_100 usage_type
        INT abuse_confidence_score
        INT total_reports
        VARCHAR_255 open_ports
        INT exposed_vulns_count
        VARCHAR_100 source_apis
    }

    log_events {
        BIGINT event_id PK
        BIGINT case_id FK
        VARCHAR_45 ip_address
        DATETIME event_time
        VARCHAR_10 http_method
        VARCHAR_1000 request_uri
        INT status_code
        BIGINT response_bytes
        VARCHAR_500 user_agent
        VARCHAR_40 attack_type
        VARCHAR_120 matched_rule
        TEXT raw_line
    }

    ip_intel_cache {
        VARCHAR_45 ip_address PK
        TINYINT_1 is_private
        CHAR_2 country_code
        VARCHAR_200 org_name
        VARCHAR_100 network_range
        INT abuse_confidence_score
        INT total_reports
        VARCHAR_100 usage_type
        VARCHAR_255 open_ports
        INT exposed_vulns_count
        VARCHAR_255 hostnames
        VARCHAR_100 source_apis
        JSON raw_json
        DATETIME fetched_at
    }
```

### 스냅숏 분리 및 외래키 정책의 이유

1. **과거 점검 기록 불변성 보장**: `case_ip_findings`는 `ip_intel_cache`를 외래키나 `LEFT JOIN`으로 참조하지 않고 분석 당시의 국가·기관·신고 신뢰도·포트·세부 점수(`score_log`, `score_abuse`, `score_infra`)를 자체 컬럼에 스냅숏으로 저장합니다. 나중에 같은 IP를 재조회해 캐시가 바뀌더라도 과거 점검 기록의 판단 근거와 점수 합(`score_log + score_abuse + score_infra == risk_score`)은 당시 상태 그대로 보존됩니다.
2. **비IP 문자열의 캐시 오염 차단**: 외래키(`fk_findings_ip`)를 두지 않으므로 로그 첫 칸에 호스트명 같은 비IP 문자열(`INVALID_IP`)이 들어와도 `case_ip_findings`에만 기록되고 `ip_intel_cache`에는 가짜 행이 생성되지 않습니다.
3. **`ON DELETE CASCADE`와 공유 캐시 유지**: `analysis_cases`를 삭제하면 `fk_findings_case`와 `fk_events_case`를 따라 하위 판정과 로그 이벤트가 함께 정리되며 여러 점검과 단건 조회(`/ips`)가 공유하는 `ip_intel_cache`는 그대로 남아 외부 API 재호출을 줄입니다.

---

## 2. 테이블 4 종 컬럼 및 제약조건 명세

### 2.1 `analysis_cases` (점검 기록 메타데이터)

| 컬럼명 | 타입 | NULL | 기본값 | 제약조건 및 설명 |
| :--- | :--- | :--- | :--- | :--- |
| `case_id` | `BIGINT` | NOT NULL | `AUTO_INCREMENT` | `PRIMARY KEY`, 점검 번호 |
| `title` | `VARCHAR(150)` | NOT NULL | 없음 | 점검 제목 (빈 값일 때 DAO가 `Untitled Case`로 보정) |
| `log_format` | `VARCHAR(30)` | NOT NULL | `'AUTO'` | 파서 형식 표기 (`AUTO` 자동 인식) |
| `original_filename` | `VARCHAR(255)` | NULL | 없음 | 업로드 파일명 (붙여넣기 시 `pasted_access.log`) |
| `file_sha256` | `CHAR(64)` | NULL | 없음 | 원본 업로드 바이트(또는 입력 문자열)의 SHA-256 해시 |
| `total_lines` | `INT` | NOT NULL | `0` | 공백을 제외한 전체 로그 줄 수 |
| `suspicious_events_count` | `INT` | NOT NULL | `0` | 1 개 이상의 규칙에 탐지된 **고유 의심 요청 줄 수** |
| `matched_rules_count` | `INT` | NOT NULL | `0` | 규칙별로 생성된 `log_events` 전체 매치 행 수 |
| `unique_ips_count` | `INT` | NOT NULL | `0` | 점검 내 고유 클라이언트 주소 수 |
| `high_risk_ips_count` | `INT` | NOT NULL | `0` | `risk_level = 'HIGH'`로 분류된 IP 수 |
| `status` | `VARCHAR(20)` | NOT NULL | `'OPEN'` | `chk_cases_status`: `'OPEN'`, `'IN_REVIEW'`, `'RESOLVED'`만 허용 |
| `analyst_memo` | `TEXT` | NULL | 없음 | 점검 메모 |
| `created_at` / `updated_at` | `DATETIME` | NOT NULL | `CURRENT_TIMESTAMP` | 등록 시각 및 자동 갱신 수정 시각 |

### 2.2 `case_ip_findings` (점검별 IP 판정 및 분석 시점 스냅숏)

| 컬럼 그룹 | 컬럼 및 타입 | 제약조건 및 설명 |
| :--- | :--- | :--- |
| 식별·연결 | `finding_id BIGINT PK AUTO_INCREMENT`, `case_id BIGINT NOT NULL`, `ip_address VARCHAR(45) NOT NULL` | `fk_findings_case` (`ON DELETE CASCADE`), `uk_case_ip (case_id, ip_address)` 중복 방지 |
| 로그 요청 집계 | `total_requests INT`, `suspicious_requests INT`, `error_status_count INT`, `main_attack_types VARCHAR(200)`, `first_seen_at DATETIME`, `last_seen_at DATETIME` | IP별 총 요청 수, 고유 의심 요청 줄 수, 4xx/5xx 응답 수, 탐지 규칙 코드 CSV, 최초·최종 관측 시각(KST) |
| 위험도·조치 판정 | `risk_score INT`, `score_log INT`, `score_abuse INT`, `score_infra INT`, `risk_level VARCHAR(15)`, `action_tag VARCHAR(20)`, `analyst_note VARCHAR(500)` | 총점(0∼100) 및 3 요소 점수 스냅숏. `chk_findings_risk_level`(`LOW`, `MEDIUM`, `HIGH`), `chk_findings_action_tag`(`BENIGN`, `NEEDS_REVIEW`, `BLOCK_CANDIDATE`, `BLOCKED`) 적용 |
| 위협 정보 스냅숏 | `is_private TINYINT(1)`, `country_code CHAR(2)`, `org_name VARCHAR(200)`, `network_range VARCHAR(100)`, `usage_type VARCHAR(100)`, `abuse_confidence_score INT`, `total_reports INT`, `open_ports VARCHAR(255)`, `exposed_vulns_count INT`, `source_apis VARCHAR(100)` | 점검 시점의 사설 여부, 국가 코드(비IP는 `NULL`, 사설은 `LO`), 기관명, 대역, 회선 용도, 신고 신뢰도·건수, 개방 포트, 노출 CVE 수, 응답 출처 API |

### 2.3 `log_events` (규칙 매치 상세 로그 행)

| 컬럼명 | 타입 | NULL | 기본값 | 제약조건 및 설명 |
| :--- | :--- | :--- | :--- | :--- |
| `event_id` | `BIGINT` | NOT NULL | `AUTO_INCREMENT` | `PRIMARY KEY` |
| `case_id` | `BIGINT` | NOT NULL | 없음 | `fk_events_case` -> `analysis_cases(case_id) ON DELETE CASCADE` |
| `ip_address` | `VARCHAR(45)` | NOT NULL | 없음 | 요청 발신 주소 |
| `event_time` | `DATETIME` | NULL | 없음 | KST(`Asia/Seoul`)로 정규화한 요청 시각 |
| `http_method` / `request_uri` | `VARCHAR(10)` / `VARCHAR(1000)` | NULL / NOT NULL | 없음 | HTTP 메서드 및 요청 URI(최대 1000 자 절단) |
| `status_code` / `response_bytes` | `INT` / `BIGINT` | NOT NULL | 없음 / `0` | HTTP 응답 상태 코드 및 응답 크기 |
| `user_agent` | `VARCHAR(500)` | NULL | 없음 | User-Agent 문자열 |
| `attack_type` / `matched_rule` | `VARCHAR(40)` / `VARCHAR(120)` | NOT NULL / NULL | 없음 | 8 종 공격 유형 코드 및 탐지 근거 문자열(예: `URI matched: /.env`) |
| `raw_line` | `TEXT` | NOT NULL | 없음 | 원본 로그 한 줄 |

### 2.4 `ip_intel_cache` (외부 IP 위협 정보 캐시)

`ip_address VARCHAR(45)`를 기본키로 사용하며 공인·사설 IP의 국가(`country_code`), 기관(`org_name`), 대역(`network_range`), AbuseIPDB 점수·건수, 용도(`usage_type`), 개방 포트(`open_ports`), 취약점 수(`exposed_vulns_count`), 호스트명(`hostnames`), 출처(`source_apis`), 요약 JSON(`raw_json`), 조회 시각(`fetched_at`)을 보관합니다. `INVALID_IP` 항목은 저장하지 않으며 기본 보유 기한(TTL의 7 배, 최소 24 시간)이 지난 오래된 행은 `pruneExpired`로 자동 정리합니다.

---

## 3. 인덱스 19 개 구성 및 쿼리 매핑

기본키 4 개, 유니크 키 1 개, 보조·복합 인덱스 14 개를 합쳐 총 **19 개** 인덱스를 운용합니다.

| 테이블 | 인덱스명 | 종류 | 구성 컬럼 | 대상 쿼리 및 용도 |
| :--- | :--- | :--- | :--- | :--- |
| `analysis_cases` | `PRIMARY` | PK | `(case_id)` | 단건 조회(`findById`), 메타데이터 수정(`updateMeta`), 삭제(`deleteById`) |
| `analysis_cases` | `idx_cases_status_created` | 복합 | `(status, created_at)` | `AnalysisCaseDao.findAll` 상태 필터 + 최신순 페이징 |
| `analysis_cases` | `idx_cases_created_at` | 보조 | `(created_at)` | `AnalysisCaseDao.findAll` 기본 정렬, `StatsDao.queryRecentCases`(`LIMIT 5`) |
| `ip_intel_cache` | `PRIMARY` | PK | `(ip_address)` | `IpIntelCacheDao.findByIp`, `upsert` 중복 키 판별 |
| `ip_intel_cache` | `idx_ip_public_country` | 복합 | `(is_private, country_code)` | 공인 여부와 국가 코드 조건이 결합된 캐시 필터 조회 |
| `ip_intel_cache` | `idx_ip_abuse_score` | 보조 | `(abuse_confidence_score)` | `IpIntelCacheDao.findAll` 신고 신뢰도 내림차순 정렬(`abuse_desc`) |
| `ip_intel_cache` | `idx_ip_fetched_at` | 보조 | `(fetched_at)` | `IpIntelCacheDao.findAll` 최신 조회순 정렬 및 `pruneExpired` 만료 행 삭제 |
| `case_ip_findings` | `PRIMARY` | PK | `(finding_id)` | `CaseIpFindingDao.updateAction` 조치 상태·메모 갱신 |
| `case_ip_findings` | `uk_case_ip` | UNIQUE | `(case_id, ip_address)` | 동일 점검 내 IP 중복 저장 차단 |
| `case_ip_findings` | `idx_findings_case_score` | 복합 | `(case_id, risk_score DESC)` | `CaseIpFindingDao.findByCaseId` 기본 정렬(`risk_score DESC`) 파일 정렬 제거 |
| `case_ip_findings` | `idx_findings_case_risk` | 복합 | `(case_id, risk_level, risk_score DESC)` | 위험 등급 필터와 점수 내림차순 정렬 동시 처리 |
| `case_ip_findings` | `idx_findings_case_action` | 복합 | `(case_id, action_tag)` | 조치 상태(`BLOCK_CANDIDATE` 등) 필터 조회 |
| `case_ip_findings` | `idx_findings_ip` | 보조 | `(ip_address)` | `StatsDao` 전체 추적 IP `UNION` 집계 및 IP 기준 역조회 |
| `case_ip_findings` | `idx_findings_risk_level` | 커버링 | `(risk_level)` | `StatsDao` 누적 고위험 판정 수(`WHERE risk_level = 'HIGH'`) 집계 |
| `log_events` | `PRIMARY` | PK | `(event_id)` | 동일 시각 이벤트 정렬 타이브레이커(`event_id DESC`) |
| `log_events` | `idx_events_case_attack` | 복합 | `(case_id, attack_type)` | `LogEventDao` 공격 유형 필터 조회 및 건수 집계 |
| `log_events` | `idx_events_case_ip` | 복합 | `(case_id, ip_address)` | 특정 IP 드릴다운 이벤트 조회 |
| `log_events` | `idx_events_case_time` | 복합 | `(case_id, event_time)` | 시간 역순 이벤트 페이징 및 점검별 시간대(`HOUR`) 집계 |
| `log_events` | `idx_events_attack_type` | 커버링 | `(attack_type)` | `StatsDao.queryAttackTypeCounts`(`GROUP BY attack_type`) 커버링 스캔 |

---

## 4. `JdbcHelper` 및 DAO 5 종 명세

### 4.1 `JdbcHelper` 공통 유틸리티

문자열 조작은 `StringUtil`에 위임하고 자원 해제, 파라미터 바인딩, 시간 변환, 와일드카드 이스케이프만 담당합니다.
- `BATCH_SIZE = 500`, `LIKE_ESCAPE = " ESCAPE '\\\\'"` 상수를 공유합니다.
- `queryList` / `queryOne`: `try-with-resources`로 커넥션·문장·결과 집합을 자동 반납합니다.
- `toLocalDateTime` / `setTimestamp`: JDBC 4.2 `getObject(column, LocalDateTime.class)`와 `setObject(index, value)`를 사용해 JVM 기본 시간대 변환 오차를 막습니다.
- `likePattern(String keyword)`: 검색어 안의 `\`, `%`, `_`를 각각 `\\`, `\%`, `\_`로 이스케이프한 뒤 양옆에 `%`를 감쌉니다.

### 4.2 DAO 5 종 주요 동작

| DAO 클래스 | 핵심 메서드 | 구현 특징 |
| :--- | :--- | :--- |
| `AnalysisCaseDao` | `insert(conn, c)`, `findById`, `findAll(keyword, status, sortBy, page, pageSize)`, `countAll`, `updateMeta`, `deleteById` | `matched_rules_count` 저장·조회, `long offset` 기반 서버 사이드 페이징(기본 20 건, 최대 200 건), `updateMeta`·`deleteById`가 영향 행 유무(`boolean`)를 반환해 미존재 점검 요청을 404로 처리 |
| `IpIntelCacheDao` | `findByIp`, `upsert(intel)`, `upsert(conn, intel)`, `findAll(..., page, pageSize)`, `countAll`, `pruneExpired(ttlHours)` | MySQL 8.0 표준 구문인 `INSERT ... VALUES (...) AS new_row ON DUPLICATE KEY UPDATE col = new_row.col`을 사용해 비권장 `VALUES()` 경고(1287)를 제거함. `INVALID_IP`는 저장을 건너뛰며 `raw_json`은 Gson `JsonReader`(`Strictness.STRICT`)로 객체·배열 문법과 문서 끝(`END_DOCUMENT`)을 검증한 뒤 저장함 |
| `CaseIpFindingDao` | `insertBatch(conn, findings)`, `findByCaseId(caseId, filter)`, `updateAction(caseId, findingId, actionTag, analystNote)` | 25 개 스냅숏 컬럼을 500 건 단위로 배치 저장하고 조인 없이 `case_ip_findings` 단일 테이블에서 조회함. `updateAction`은 `WHERE finding_id = ? AND case_id = ?` 조건으로 다른 점검 항목 수정을 차단함 |
| `LogEventDao` | `insertBatch(conn, events)`, `findByCaseId(caseId, filter)`, `countByCaseId`, `countHourlyByCaseId` | 500 건 배치 적재, 5 개 컬럼(`ip_address`, `request_uri`, `user_agent`, `matched_rule`, `raw_line`) 키워드 검색, `long offset` 페이징(기본 25 건, 상한 500 건) 지원 |
| `StatsDao` | `getDashboardStats()` | 커넥션 1 개에서 쿼리 5 회 실행. 누적 의심 요청은 `SUM(analysis_cases.suspicious_events_count)`로 고유 줄 수를 합산하고 의심 접속 국가 분포(`queryTopCountryCounts`)는 캐시 전체가 아니라 `case_ip_findings`에서 `is_private = 0 AND suspicious_requests > 0`인 외부 의심 고유 IP(`COUNT(DISTINCT ip_address)`)만 상위 8 개국으로 집계함 |

---

## 5. SQL Injection·와일드카드·IDOR 방어 요약

- **전 구간 파라미터 바인딩**: 모든 사용자 입력값과 `LIMIT`/`OFFSET`은 `?` 바인딩으로만 전달합니다.
- **`LIKE` 메타문자 이스케이프**: 로그 검색에 자주 쓰이는 `%27`, `PATH_TRAVERSAL` 등의 `%`·`_`가 임의 문자 와일드카드로 작동하지 않도록 `JdbcHelper.likePattern`과 `ESCAPE '\\'`를 4 개 검색 DAO 전체에 적용했습니다.
- **교차 점검 IDOR 차단**: `CaseIpFindingDao.updateAction`에 `case_id` 조건을 함께 걸어 `findingId`를 변조하더라도 다른 점검 기록의 판정을 바꿀 수 없으며 `false` 반환 시 서블릿이 HTTP `404`를 응답합니다.
- **정렬 절 화이트리스트 매핑**: `?` 바인딩이 불가능한 `ORDER BY` 절은 아래 정적 화이트리스트 메서드를 통과한 상수 문자열만 사용합니다(`DaoWhitelistTest` 검증).

| 메서드 | 허용 입력 키 | 반환 SQL 조각 (미허용·`null` 입력 시 기본값) |
| :--- | :--- | :--- |
| `AnalysisCaseDao.resolveSortClause` | `newest`, `high_risk`, `events` | 기본값 `created_at DESC` |
| `IpIntelCacheDao.resolveSortClause` | `abuse_desc`, `reports_desc`, `recent` | 기본값 `fetched_at DESC` |
| `CaseIpFindingDao.resolveSortColumn` | `risk_score`, `suspicious_requests`, `total_requests`, `abuse_score`(`f.abuse_confidence_score`), `last_seen` | 기본값 `f.risk_score` |
| `CaseIpFindingDao.resolveSortDir` | `asc`, `desc` | `"asc"`(대소문자 무시)만 `ASC`, 그 외 전부 `DESC` |
