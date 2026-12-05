CREATE DATABASE IF NOT EXISTS logtrace
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE logtrace;

CREATE TABLE IF NOT EXISTS analysis_cases (
    case_id BIGINT NOT NULL AUTO_INCREMENT,
    title VARCHAR(150) NOT NULL,
    log_format VARCHAR(30) NOT NULL DEFAULT 'AUTO',
    original_filename VARCHAR(255) NULL,
    file_sha256 CHAR(64) NULL,
    total_lines INT NOT NULL DEFAULT 0,
    suspicious_events_count INT NOT NULL DEFAULT 0,
    matched_rules_count INT NOT NULL DEFAULT 0,
    unique_ips_count INT NOT NULL DEFAULT 0,
    high_risk_ips_count INT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
    analyst_memo TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (case_id),
    INDEX idx_cases_status_created (status, created_at),
    INDEX idx_cases_created_at (created_at),
    CONSTRAINT chk_cases_status CHECK (status IN ('OPEN', 'IN_REVIEW', 'RESOLVED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_intel_cache (
    ip_address VARCHAR(45) NOT NULL,
    is_private TINYINT(1) NOT NULL DEFAULT 0,
    country_code CHAR(2) NULL,
    org_name VARCHAR(200) NULL,
    network_range VARCHAR(100) NULL,
    abuse_confidence_score INT NOT NULL DEFAULT 0,
    total_reports INT NOT NULL DEFAULT 0,
    usage_type VARCHAR(100) NULL,
    open_ports VARCHAR(255) NULL,
    exposed_vulns_count INT NOT NULL DEFAULT 0,
    hostnames VARCHAR(255) NULL,
    source_apis VARCHAR(100) NOT NULL DEFAULT '',
    raw_json JSON NULL,
    fetched_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (ip_address),
    INDEX idx_ip_country_fetched (country_code, fetched_at DESC),
    INDEX idx_ip_abuse_score (abuse_confidence_score),
    INDEX idx_ip_fetched_at (fetched_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS case_ip_findings (
    finding_id BIGINT NOT NULL AUTO_INCREMENT,
    case_id BIGINT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    total_requests INT NOT NULL DEFAULT 0,
    suspicious_requests INT NOT NULL DEFAULT 0,
    error_status_count INT NOT NULL DEFAULT 0,
    main_attack_types VARCHAR(200) NULL,
    first_seen_at DATETIME NULL,
    last_seen_at DATETIME NULL,
    risk_score INT NOT NULL DEFAULT 0,
    score_log INT NOT NULL DEFAULT 0,
    score_abuse INT NOT NULL DEFAULT 0,
    score_infra INT NOT NULL DEFAULT 0,
    risk_level VARCHAR(15) NOT NULL DEFAULT 'LOW',
    action_tag VARCHAR(20) NOT NULL DEFAULT 'NEEDS_REVIEW',
    analyst_note VARCHAR(500) NULL,
    is_private TINYINT(1) NOT NULL DEFAULT 0,
    country_code CHAR(2) NULL,
    org_name VARCHAR(200) NULL,
    network_range VARCHAR(100) NULL,
    usage_type VARCHAR(100) NULL,
    abuse_confidence_score INT NOT NULL DEFAULT 0,
    total_reports INT NOT NULL DEFAULT 0,
    open_ports VARCHAR(255) NULL,
    exposed_vulns_count INT NOT NULL DEFAULT 0,
    source_apis VARCHAR(100) NOT NULL DEFAULT '',
    PRIMARY KEY (finding_id),
    UNIQUE KEY uk_case_ip (case_id, ip_address),
    INDEX idx_findings_case_score (case_id, risk_score DESC),
    INDEX idx_findings_case_risk (case_id, risk_level, risk_score DESC),
    INDEX idx_findings_case_action (case_id, action_tag),
    INDEX idx_findings_ip (ip_address),
    INDEX idx_findings_risk_level (risk_level),
    CONSTRAINT fk_findings_case FOREIGN KEY (case_id)
        REFERENCES analysis_cases (case_id) ON DELETE CASCADE,
    CONSTRAINT chk_findings_risk_level CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT chk_findings_action_tag CHECK (action_tag IN ('BENIGN', 'NEEDS_REVIEW', 'BLOCK_CANDIDATE', 'BLOCKED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS log_events (
    event_id BIGINT NOT NULL AUTO_INCREMENT,
    case_id BIGINT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    event_time DATETIME NULL,
    http_method VARCHAR(10) NULL,
    request_uri VARCHAR(1000) NOT NULL,
    status_code INT NOT NULL,
    response_bytes BIGINT NOT NULL DEFAULT 0,
    user_agent VARCHAR(500) NULL,
    attack_type VARCHAR(40) NOT NULL,
    matched_rule VARCHAR(120) NULL,
    raw_line TEXT NOT NULL,
    PRIMARY KEY (event_id),
    INDEX idx_events_case_attack (case_id, attack_type),
    INDEX idx_events_case_ip (case_id, ip_address),
    INDEX idx_events_case_time (case_id, event_time DESC, event_id DESC),
    INDEX idx_events_attack_type (attack_type),
    CONSTRAINT fk_events_case FOREIGN KEY (case_id)
        REFERENCES analysis_cases (case_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
