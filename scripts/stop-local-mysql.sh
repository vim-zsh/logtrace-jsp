#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MYSQL_HOME="$PROJECT_DIR/.local-mysql"
SOCK_FILE="$MYSQL_HOME/mysql.sock"
PID_FILE="$MYSQL_HOME/mysql.pid"

resolve_mysql_bin_dir() {
    if [ -n "${MYSQL_BIN_DIR:-}" ] && [ -x "$MYSQL_BIN_DIR/mysqladmin" ]; then
        echo "$MYSQL_BIN_DIR"
        return 0
    fi
    for candidate in \
        "/opt/homebrew/opt/mysql@8.0/bin" \
        "/usr/local/opt/mysql@8.0/bin" \
        "/opt/homebrew/opt/mysql/bin" \
        "/usr/local/opt/mysql/bin"; do
        if [ -x "$candidate/mysqladmin" ]; then
            echo "$candidate"
            return 0
        fi
    done
    if command -v mysqladmin >/dev/null 2>&1; then
        dirname "$(command -v mysqladmin)"
        return 0
    fi
    return 1
}

MYSQL_BIN_DIR="$(resolve_mysql_bin_dir || true)"

if [ -n "$MYSQL_BIN_DIR" ] && [ -S "$SOCK_FILE" ] && "$MYSQL_BIN_DIR/mysqladmin" --socket="$SOCK_FILE" -u root ping >/dev/null 2>&1; then
    echo "Shutting down isolated MySQL 8.0..."
    "$MYSQL_BIN_DIR/mysqladmin" --socket="$SOCK_FILE" -u root shutdown || true
    for _ in $(seq 1 20); do
        if [ ! -S "$SOCK_FILE" ] && { [ ! -f "$PID_FILE" ] || ! kill -0 "$(cat "$PID_FILE" 2>/dev/null)" 2>/dev/null; }; then
            rm -f "$PID_FILE"
            echo "Isolated MySQL 8.0 stopped."
            exit 0
        fi
        sleep 1
    done
fi

if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        echo "Sending SIGTERM to MySQL PID $PID..."
        kill "$PID" 2>/dev/null || true
        for _ in $(seq 1 15); do
            if ! kill -0 "$PID" 2>/dev/null; then
                rm -f "$PID_FILE"
                echo "Isolated MySQL 8.0 stopped."
                exit 0
            fi
            sleep 1
        done
        echo "Error: MySQL PID $PID is still running after SIGTERM." >&2
        exit 1
    fi
    rm -f "$PID_FILE"
fi

echo "Isolated MySQL 8.0 is not running."
