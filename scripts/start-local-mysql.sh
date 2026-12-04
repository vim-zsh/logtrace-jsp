#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MYSQL_HOME="$PROJECT_DIR/.local-mysql"
DATA_DIR="$MYSQL_HOME/data"
SOCK_FILE="$MYSQL_HOME/mysql.sock"
PID_FILE="$MYSQL_HOME/mysql.pid"
ERR_LOG="$MYSQL_HOME/mysql.err"
SCHEMA_FILE="$PROJECT_DIR/sql/schema.sql"
LOCAL_CONFIG_FILE="$PROJECT_DIR/src/main/resources/config.properties"
PORT="${MYSQL_PORT:-3316}"

resolve_db_password() {
    if [ -n "${LOGTRACE_DB_PASSWORD:-}" ]; then
        printf '%s' "$LOGTRACE_DB_PASSWORD"
        return 0
    fi
    if [ -f "$LOCAL_CONFIG_FILE" ]; then
        local from_cfg
        from_cfg="$(sed -n 's/^[[:space:]]*db\.password[[:space:]]*=[[:space:]]*//p' "$LOCAL_CONFIG_FILE" | tail -n 1)"
        if [ -n "$from_cfg" ]; then
            printf '%s' "$from_cfg"
            return 0
        fi
    fi
    printf '%s' "logtrace1234"
}

resolve_mysql_bin_dir() {
    if [ -n "${MYSQL_BIN_DIR:-}" ] && [ -x "$MYSQL_BIN_DIR/mysqld" ]; then
        echo "$MYSQL_BIN_DIR"
        return 0
    fi
    for candidate in \
        "/opt/homebrew/opt/mysql@8.0/bin" \
        "/usr/local/opt/mysql@8.0/bin" \
        "/opt/homebrew/opt/mysql/bin" \
        "/usr/local/opt/mysql/bin"; do
        if [ -x "$candidate/mysqld" ]; then
            echo "$candidate"
            return 0
        fi
    done
    if command -v mysqld >/dev/null 2>&1; then
        dirname "$(command -v mysqld)"
        return 0
    fi
    return 1
}

if ! MYSQL_BIN_DIR="$(resolve_mysql_bin_dir)"; then
    echo "Error: mysqld not found. Set MYSQL_BIN_DIR or install MySQL 8.0 (e.g. brew install mysql@8.0)." >&2
    exit 1
fi
MYSQL_BASE_DIR="$(cd "$MYSQL_BIN_DIR/.." && pwd)"

mkdir -p "$MYSQL_HOME"

if [ -S "$SOCK_FILE" ] && "$MYSQL_BIN_DIR/mysqladmin" --socket="$SOCK_FILE" -u root ping >/dev/null 2>&1; then
    echo "Isolated MySQL 8.0 is already running on 127.0.0.1:$PORT (socket: $SOCK_FILE)."
else
    if command -v lsof >/dev/null 2>&1; then
        EXISTING_LISTEN="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
        if [ -n "$EXISTING_LISTEN" ]; then
            echo "Error: TCP port $PORT is already in use by another process:" >&2
            echo "$EXISTING_LISTEN" >&2
            exit 1
        fi
    fi

    if [ ! -d "$DATA_DIR/mysql" ]; then
        echo "Initializing isolated MySQL 8.0 data directory at $DATA_DIR..."
        mkdir -p "$DATA_DIR"
        "$MYSQL_BIN_DIR/mysqld" \
            --initialize-insecure \
            --basedir="$MYSQL_BASE_DIR" \
            --datadir="$DATA_DIR" \
            --log-error="$ERR_LOG"
    fi

    echo "Starting isolated MySQL 8.0 daemon on 127.0.0.1:$PORT..."
    nohup "$MYSQL_BIN_DIR/mysqld" \
        --basedir="$MYSQL_BASE_DIR" \
        --datadir="$DATA_DIR" \
        --socket="$SOCK_FILE" \
        --pid-file="$PID_FILE" \
        --log-error="$ERR_LOG" \
        --port="$PORT" \
        --bind-address=127.0.0.1 \
        --mysqlx=0 \
        --default-time-zone='+09:00' \
        --character-set-server=utf8mb4 \
        --collation-server=utf8mb4_unicode_ci \
        >/dev/null 2>&1 &

    READY=0
    for _ in $(seq 1 30); do
        if [ -S "$SOCK_FILE" ] && "$MYSQL_BIN_DIR/mysqladmin" --socket="$SOCK_FILE" -u root ping >/dev/null 2>&1; then
            READY=1
            break
        fi
        sleep 1
    done

    if [ "$READY" -ne 1 ]; then
        echo "Error: MySQL failed to start within 30 seconds. See $ERR_LOG:" >&2
        tail -n 40 "$ERR_LOG" >&2 || true
        exit 1
    fi
    echo "MySQL 8.0 is ready on 127.0.0.1:$PORT."
fi

DB_PASSWORD="$(resolve_db_password)"
ESCAPED_DB_PASSWORD="${DB_PASSWORD//\'/\'\'}"

echo "Configuring database 'logtrace' and user 'logtrace'..."
"$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root <<SQL
CREATE DATABASE IF NOT EXISTS logtrace
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'logtrace'@'127.0.0.1' IDENTIFIED BY '${ESCAPED_DB_PASSWORD}';
CREATE USER IF NOT EXISTS 'logtrace'@'localhost' IDENTIFIED BY '${ESCAPED_DB_PASSWORD}';
ALTER USER 'logtrace'@'127.0.0.1' IDENTIFIED BY '${ESCAPED_DB_PASSWORD}';
ALTER USER 'logtrace'@'localhost' IDENTIFIED BY '${ESCAPED_DB_PASSWORD}';
GRANT ALL PRIVILEGES ON logtrace.* TO 'logtrace'@'127.0.0.1';
GRANT ALL PRIVILEGES ON logtrace.* TO 'logtrace'@'localhost';
FLUSH PRIVILEGES;
SQL

if [ -f "$SCHEMA_FILE" ]; then
    HAS_V2_COL="$("$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root -Nse \
        "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = 'logtrace' AND TABLE_NAME = 'analysis_cases' AND COLUMN_NAME = 'matched_rules_count';" || echo "0")"
    HAS_ANY_TABLE="$("$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root -Nse \
        "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'logtrace' AND TABLE_NAME = 'analysis_cases';" || echo "0")"

    if [ "$HAS_ANY_TABLE" = "1" ] && [ "$HAS_V2_COL" = "0" ]; then
        NON_DEMO_CASES="$("$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root -Nse \
            "SELECT COUNT(*) FROM logtrace.analysis_cases WHERE title <> 'Sample Security Incident Analysis';" || echo "0")"
        if [ "$NON_DEMO_CASES" = "0" ]; then
            echo "Upgrading legacy sample-only database to V2 snapshot schema..."
            "$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root logtrace -e \
                "DROP TABLE IF EXISTS log_events, case_ip_findings, ip_intel_cache, analysis_cases;"
        else
            echo "Migrating existing V1 tables to V2 snapshot schema..."
            "$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root logtrace <<'MIGRATE_SQL'
ALTER TABLE analysis_cases
    MODIFY COLUMN log_format VARCHAR(30) NOT NULL DEFAULT 'AUTO',
    ADD COLUMN matched_rules_count INT NOT NULL DEFAULT 0 AFTER suspicious_events_count;

ALTER TABLE case_ip_findings
    DROP FOREIGN KEY fk_findings_ip;

ALTER TABLE case_ip_findings
    ADD COLUMN score_log INT NOT NULL DEFAULT 0 AFTER risk_score,
    ADD COLUMN score_abuse INT NOT NULL DEFAULT 0 AFTER score_log,
    ADD COLUMN score_infra INT NOT NULL DEFAULT 0 AFTER score_abuse,
    ADD COLUMN is_private TINYINT(1) NOT NULL DEFAULT 0 AFTER analyst_note,
    ADD COLUMN country_code CHAR(2) NULL AFTER is_private,
    ADD COLUMN org_name VARCHAR(200) NULL AFTER country_code,
    ADD COLUMN network_range VARCHAR(100) NULL AFTER org_name,
    ADD COLUMN usage_type VARCHAR(100) NULL AFTER network_range,
    ADD COLUMN abuse_confidence_score INT NOT NULL DEFAULT 0 AFTER usage_type,
    ADD COLUMN total_reports INT NOT NULL DEFAULT 0 AFTER abuse_confidence_score,
    ADD COLUMN open_ports VARCHAR(255) NULL AFTER total_reports,
    ADD COLUMN exposed_vulns_count INT NOT NULL DEFAULT 0 AFTER open_ports,
    ADD COLUMN source_apis VARCHAR(100) NOT NULL DEFAULT '' AFTER exposed_vulns_count;

UPDATE case_ip_findings f
LEFT JOIN ip_intel_cache i ON f.ip_address = i.ip_address
SET f.is_private = COALESCE(i.is_private, 0),
    f.country_code = NULLIF(i.country_code, 'NA'),
    f.org_name = i.org_name,
    f.network_range = i.network_range,
    f.usage_type = i.usage_type,
    f.abuse_confidence_score = COALESCE(i.abuse_confidence_score, 0),
    f.total_reports = COALESCE(i.total_reports, 0),
    f.open_ports = i.open_ports,
    f.exposed_vulns_count = COALESCE(i.exposed_vulns_count, 0),
    f.source_apis = COALESCE(i.source_apis, '');

UPDATE analysis_cases c
SET c.matched_rules_count = c.suspicious_events_count,
    c.suspicious_events_count = COALESCE(
        (SELECT SUM(f.suspicious_requests) FROM case_ip_findings f WHERE f.case_id = c.case_id),
        0
    );

DELETE FROM ip_intel_cache WHERE source_apis = 'INVALID_IP';

ALTER TABLE case_ip_findings
    DROP INDEX idx_findings_case_risk,
    ADD INDEX idx_findings_case_score (case_id, risk_score DESC),
    ADD INDEX idx_findings_case_risk (case_id, risk_level, risk_score DESC),
    ADD CONSTRAINT chk_findings_risk_level CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    ADD CONSTRAINT chk_findings_action_tag CHECK (action_tag IN ('BENIGN', 'NEEDS_REVIEW', 'BLOCK_CANDIDATE', 'BLOCKED'));

ALTER TABLE analysis_cases
    ADD CONSTRAINT chk_cases_status CHECK (status IN ('OPEN', 'IN_REVIEW', 'RESOLVED'));

ALTER TABLE ip_intel_cache
    DROP INDEX idx_ip_country,
    ADD INDEX idx_ip_public_country (is_private, country_code);

ALTER TABLE log_events
    DROP INDEX idx_events_event_time;
MIGRATE_SQL
        fi
    fi

    echo "Applying schema from $SCHEMA_FILE..."
    "$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root < "$SCHEMA_FILE"
else
    echo "Warning: Schema file not found at $SCHEMA_FILE" >&2
fi

echo "Done. Isolated MySQL 8.0 is running on 127.0.0.1:$PORT."
