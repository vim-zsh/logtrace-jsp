#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CATALINA_BASE="$PROJECT_ROOT/.local-tomcat"
CATALINA_PID="$CATALINA_BASE/tomcat.pid"

resolve_tomcat_home() {
    if [ -n "${TOMCAT_HOME:-}" ] && [ -x "$TOMCAT_HOME/bin/catalina.sh" ]; then
        echo "$TOMCAT_HOME"
        return 0
    fi
    if [ -n "${CATALINA_HOME:-}" ] && [ -x "$CATALINA_HOME/bin/catalina.sh" ]; then
        echo "$CATALINA_HOME"
        return 0
    fi
    for candidate in \
        "/opt/homebrew/opt/tomcat/libexec" \
        "/usr/local/opt/tomcat/libexec"; do
        if [ -x "$candidate/bin/catalina.sh" ]; then
            echo "$candidate"
            return 0
        fi
    done
    local cellar_match
    for pattern in "/opt/homebrew/Cellar/tomcat/"*"/libexec" "/usr/local/Cellar/tomcat/"*"/libexec"; do
        for cellar_match in $pattern; do
            if [ -x "$cellar_match/bin/catalina.sh" ]; then
                echo "$cellar_match"
                return 0
            fi
        done
    done
    return 1
}

if [ ! -f "$CATALINA_PID" ]; then
    echo "Isolated Tomcat is not running (no PID file)."
    exit 0
fi

PID="$(cat "$CATALINA_PID" 2>/dev/null || true)"
if [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
    echo "Removing stale Tomcat PID file ($PID)."
    rm -f "$CATALINA_PID"
    exit 0
fi

TOMCAT_HOME="$(resolve_tomcat_home || true)"
if [ -n "$TOMCAT_HOME" ]; then
    echo "Stopping isolated Tomcat (PID: $PID)..."
    CATALINA_HOME="$TOMCAT_HOME" \
    CATALINA_BASE="$CATALINA_BASE" \
    CATALINA_PID="$CATALINA_PID" \
        "$TOMCAT_HOME/bin/catalina.sh" stop 10 >/dev/null 2>&1 || true
fi

for _ in $(seq 1 10); do
    if ! kill -0 "$PID" 2>/dev/null; then
        rm -f "$CATALINA_PID"
        echo "Isolated Tomcat stopped."
        exit 0
    fi
    sleep 1
done

if kill -0 "$PID" 2>/dev/null; then
    echo "Sending SIGTERM to Tomcat PID $PID..."
    kill "$PID" 2>/dev/null || true
    for _ in $(seq 1 5); do
        if ! kill -0 "$PID" 2>/dev/null; then
            rm -f "$CATALINA_PID"
            echo "Isolated Tomcat stopped."
            exit 0
        fi
        sleep 1
    done
fi

if kill -0 "$PID" 2>/dev/null; then
    echo "Sending SIGKILL to Tomcat PID $PID..."
    kill -9 "$PID" 2>/dev/null || true
    sleep 1
fi
rm -f "$CATALINA_PID"
echo "Isolated Tomcat stopped."
