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
    if [ "${LOGTRACE_DB_PASSWORD+x}" = "x" ]; then
        printf '%s' "$LOGTRACE_DB_PASSWORD"
        return 0
    fi
    if [ -f "$LOCAL_CONFIG_FILE" ] && grep -Eq '^[[:space:]]*db\.password[[:space:]]*=' "$LOCAL_CONFIG_FILE"; then
        local from_cfg
        from_cfg="$(sed -n 's/^[[:space:]]*db\.password[[:space:]]*=[[:space:]]*//p' "$LOCAL_CONFIG_FILE" | tail -n 1 | tr -d '\r')"
        printf '%s' "$from_cfg"
        return 0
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
    echo "Applying schema from $SCHEMA_FILE..."
    "$MYSQL_BIN_DIR/mysql" --socket="$SOCK_FILE" -u root < "$SCHEMA_FILE"
else
    echo "Warning: Schema file not found at $SCHEMA_FILE" >&2
fi

echo "Done. Isolated MySQL 8.0 is running on 127.0.0.1:$PORT."
