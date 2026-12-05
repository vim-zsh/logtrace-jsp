# 02. 데이터베이스 스키마 및 DAO 계층 명세

이 문서는 `sql/schema.sql`과 `com.logtrace.dao` 패키지(`JdbcHelper`, `AnalysisCaseDao`, `IpIntelCacheDao`, `CaseIpFindingDao`, `LogEventDao`, `StatsDao`)를 기준으로 스냅샷 데이터 모델, 테이블 4종, 인덱스 19개, 제약조건 및 SQL 보안 처리를 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md)

---

## 1. 데이터베이스 구성 및 스냅샷 모델 설계

| 항목 | 설정값 | 적용 목적 |
| :--- | :--- | :--- |
| DBMS | MySQL 8.0 (InnoDB) | 단일 트랜잭션 롤백, `ON DELETE CASCADE`, `CHECK` 제약조건 지원 |
| 데이터베이스명 / 문자셋 | `logtrace` / `utf8mb4_unicode_ci` | 다국어 기관명과 한글 점검 제목 및 메모 저장 |
| 격리 바인딩 | `127.0.0.1:3316` (`--default-time-zone='+09:00'`) | 시스템 기본 MySQL(`3306`)과 분리하고 KST 시간대 유지 |
| 배치 전송 설정 | `rewriteBatchedStatements=true` | `IpIntelCacheDao`, `CaseIpFindingDao`, `LogEventDao`의 500건 단위 배치 구문을 다중 행 패킷으로 전송 |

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

### 스냅샷 분리 이유

1. **과거 점검 기록 보존**: `case_ip_findings`는 `ip_intel_cache`를 외래키로 참조하지 않고 분석 당시의 국가, 기관명, 신고 신뢰도, 개방 포트, 세부 점수(`score_log`, `score_abuse`, `score_infra`)를 자체 컬럼에 스냅샷으로 저장합니다. 나중에 같은 IP를 재조회해 캐시가 바뀌더라도 과거 점검 화면의 점수와 근거는 그대로 유지됩니다.
2. **잘못된 호스트명의 캐시 유입 방지**: 로그 첫 칸에 표준 IP가 아닌 호스트명(`INVALID_IP`)이 들어오면 `case_ip_findings`에만 기록하고 `ip_intel_cache`에는 저장하지 않습니다.
3. **연쇄 삭제와 캐시 재사용**: `analysis_cases`를 삭제하면 하위 판정과 로그 이벤트만 연쇄 삭제되고 `ip_intel_cache`는 유지되어 이후 점검에서 재사용됩니다.

---

## 2. 인덱스 19개 구성

기본키 4개, 유니크 키 1개, 보조 및 복합 인덱스 14개를 합쳐 총 **19개** 인덱스를 사용합니다.

| 테이블 | 인덱스명 | 구성 컬럼 | 대상 쿼리 및 용도 |
| :--- | :--- | :--- | :--- |
| `analysis_cases` | `PRIMARY` | `(case_id)` | 단건 조회, 존재 확인, 수정, 삭제 |
| `analysis_cases` | `idx_cases_status_created` | `(status, created_at)` | 상태 필터 + 최신순 목록 페이징 |
| `analysis_cases` | `idx_cases_created_at` | `(created_at)` | 기본 최신순 정렬 및 대시보드 최근 5건 조회 |
| `ip_intel_cache` | `PRIMARY` | `(ip_address)` | 단건 조회(`findByIp`), 다중 배치 조회(`findByIps`), `upsertBatch` |
| `ip_intel_cache` | `idx_ip_country_fetched` | `(country_code, fetched_at DESC)` | 국가 코드 필터 및 최신 조회순 정렬 |
| `ip_intel_cache` | `idx_ip_abuse_score` | `(abuse_confidence_score)` | 신고 신뢰도순 정렬 |
| `ip_intel_cache` | `idx_ip_fetched_at` | `(fetched_at)` | 최신 조회순 목록 스캔 및 만료 캐시 정리 |
| `case_ip_findings` | `PRIMARY` | `(finding_id)` | 조치 상태 및 메모 수정 |
| `case_ip_findings` | `uk_case_ip` | `(case_id, ip_address)` | 동일 점검 내 IP 중복 방지 |
| `case_ip_findings` | `idx_findings_case_score` | `(case_id, risk_score DESC)` | 점검 상세 기본 정렬(위험도 높은순) |
| `case_ip_findings` | `idx_findings_case_risk` | `(case_id, risk_level, risk_score DESC)` | 위험 등급 필터 + 점수 정렬 |
| `case_ip_findings` | `idx_findings_case_action` | `(case_id, action_tag)` | 조치 상태 필터 |
| `case_ip_findings` | `idx_findings_ip` | `(ip_address)` | 전체 추적 고유 IP 집계 |
| `case_ip_findings` | `idx_findings_risk_level` | `(risk_level)` | 누적 고위험 판정 건수 집계 |
| `log_events` | `PRIMARY` | `(event_id)` | 기본키 |
| `log_events` | `idx_events_case_attack` | `(case_id, attack_type)` | 공격 유형별 상세 이벤트 필터 |
| `log_events` | `idx_events_case_ip` | `(case_id, ip_address)` | 특정 IP 상세 이벤트 필터 |
| `log_events` | `idx_events_case_time` | `(case_id, event_time DESC, event_id DESC)` | 시간 역순 이벤트 페이징 및 시간대별 집계 |
| `log_events` | `idx_events_attack_type` | `(attack_type)` | 대시보드 공격 유형별 분포 집계 |

---

## 3. `JdbcHelper` 및 DAO 5종 구현 요약

- **`JdbcHelper`**: 단일 요청 내 여러 조회가 하나의 `Connection`을 공유할 수 있는 `queryList`, `queryOne`, `queryInt` 오버로드와 공통 `executeUpdate`, 다중 컬럼 키워드 바인딩(`appendKeywordFilter`), 대문자 일치 필터(`appendUpperEqualsFilter`), 페이징(`appendLimitOffset`), 와일드카드 이스케이프(`likePattern`)를 제공합니다.
- **`AnalysisCaseDao`**: 목록용 경량 컬럼(`LIST_COLUMNS`, `analyst_memo` 제외)과 단건 상세용 컬럼(`DETAIL_COLUMNS`)을 분리해 목록 조회 시 불필요한 `TEXT` 읽기를 줄였습니다.
- **`IpIntelCacheDao`**: 목록 및 일괄 선조회(`findAll`, `findByIps`)에서는 대용량 `raw_json` 컬럼을 제외하고 단건 상세 조회(`findByIp`)에서만 읽습니다. 신규 캐시 저장은 `upsertBatch`로 일괄 처리하며 MySQL 8.0 별칭 구문(`AS new_row`)을 사용합니다.
- **`CaseIpFindingDao`**: 25개 스냅샷 컬럼을 500건 단위로 배치 저장하고, 조치 상태 수정 시 `WHERE finding_id = ? AND case_id = ?` 조건으로 다른 점검 기록 수정을 막습니다.
- **`LogEventDao`**: 500건 배치 적재와 키워드, 공격 유형, IP 기준 필터 페이징 및 시간대별 집계를 수행합니다.
- **`StatsDao`**: 단일 커넥션에서 전체 현황 지표를 조회하며, 저장된 점검 기록이나 의심 요청이 0건일 때는 불필요한 후속 집계 쿼리를 생략합니다.

---

## 4. SQL 인젝션 및 IDOR 방어

- 모든 검색어, 필터 값, `LIMIT`/`OFFSET`은 `PreparedStatement`의 `?` 파라미터로만 바인딩합니다.
- `LIKE` 검색 시 `\`, `%`, `_` 문자를 이스케이프하고 `ESCAPE '\\'` 절을 함께 사용합니다.
- `ORDER BY` 절은 `AnalysisCaseDao.resolveSortClause`, `IpIntelCacheDao.resolveSortClause`, `CaseIpFindingDao.resolveSortColumn`, `CaseIpFindingDao.resolveSortDir` 화이트리스트를 통과한 상수 문자열만 허용합니다.
