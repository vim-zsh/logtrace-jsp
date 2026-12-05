#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOMCAT_BIND_ADDRESS="${TOMCAT_BIND_ADDRESS:-127.0.0.1}"
TOMCAT_PORT="${TOMCAT_PORT:-8080}"
TOMCAT_SHUTDOWN_PORT="${TOMCAT_SHUTDOWN_PORT:-8006}"
CATALINA_BASE="$PROJECT_ROOT/.local-tomcat"
CATALINA_PID="$CATALINA_BASE/tomcat.pid"
WAR_SRC="$PROJECT_ROOT/target/logtrace.war"
LOCAL_CONFIG_SRC="$PROJECT_ROOT/src/main/resources/config.properties"

for cmd in python3 curl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: Required command '$cmd' not found in PATH." >&2
        exit 1
    fi
done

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

if ! TOMCAT_HOME="$(resolve_tomcat_home)"; then
    echo "Error: Apache Tomcat installation not found. Set TOMCAT_HOME or install via 'brew install tomcat'." >&2
    exit 1
fi

if [ ! -f "$WAR_SRC" ]; then
    echo "Error: $WAR_SRC not found. Build the project first with 'mvn clean package'." >&2
    exit 1
fi

if [ -z "${JAVA_HOME:-}" ] && [ -x "/usr/libexec/java_home" ]; then
    JAVA17_HOME="$(/usr/libexec/java_home -v 17 2>/dev/null || true)"
    if [ -n "$JAVA17_HOME" ]; then
        export JAVA_HOME="$JAVA17_HOME"
    fi
fi

TOMCAT_VERSION_OUTPUT="$("$TOMCAT_HOME/bin/version.sh" 2>/dev/null || true)"
TOMCAT_MAJOR="$(printf '%s\n' "$TOMCAT_VERSION_OUTPUT" | sed -n 's/.*Apache Tomcat\/\([0-9][0-9]*\).*/\1/p' | head -n 1)"
if [ -n "$TOMCAT_MAJOR" ] && [ "$TOMCAT_MAJOR" -lt 10 ]; then
    echo "Error: Apache Tomcat 10+ (Jakarta Servlet 6.0 / Tomcat 10.1+ or 11+) is required; found Tomcat $TOMCAT_MAJOR at $TOMCAT_HOME." >&2
    exit 1
fi

# Stop existing isolated Tomcat instance if running
if [ -f "$CATALINA_PID" ] && kill -0 "$(cat "$CATALINA_PID" 2>/dev/null)" 2>/dev/null; then
    "$PROJECT_ROOT/scripts/stop-local-tomcat.sh"
fi

if command -v lsof >/dev/null 2>&1; then
    EXISTING_LISTEN="$(lsof -nP -iTCP:"$TOMCAT_PORT" -sTCP:LISTEN 2>/dev/null || true)"
    if [ -n "$EXISTING_LISTEN" ]; then
        echo "Error: TCP port $TOMCAT_PORT is already in use by another process:" >&2
        echo "$EXISTING_LISTEN" >&2
        exit 1
    fi
fi

mkdir -p "$CATALINA_BASE/logs" "$CATALINA_BASE/temp" "$CATALINA_BASE/webapps" "$CATALINA_BASE/work"

if [ ! -f "$CATALINA_BASE/conf/server.xml" ]; then
    echo "Bootstrapping isolated Tomcat config in $CATALINA_BASE/conf..."
    rm -rf "$CATALINA_BASE/conf"
    cp -RL "$TOMCAT_HOME/conf" "$CATALINA_BASE/conf"
fi

if [ -f "$LOCAL_CONFIG_SRC" ]; then
    cp "$LOCAL_CONFIG_SRC" "$CATALINA_BASE/conf/logtrace.properties"
    chmod 600 "$CATALINA_BASE/conf/logtrace.properties"
else
    rm -f "$CATALINA_BASE/conf/logtrace.properties"
fi

rm -f "$CATALINA_BASE/conf/Catalina/localhost/logtrace.xml"

python3 - "$CATALINA_BASE/conf/server.xml" "$TOMCAT_BIND_ADDRESS" "$TOMCAT_PORT" "$TOMCAT_SHUTDOWN_PORT" <<'PY'
import re, sys

path, bind_addr, http_port, shutdown_port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
text = open(path, encoding="utf-8").read()

def patch_server(match):
    tag = match.group(0)
    tag = re.sub(r'\bport="[^"]*"', f'port="{shutdown_port}"', tag)
    if 'address=' in tag:
        tag = re.sub(r'\baddress="[^"]*"', 'address="127.0.0.1"', tag)
    else:
        tag = tag.replace('<Server ', '<Server address="127.0.0.1" ', 1)
    return tag

updated = re.sub(r'<Server\b[^>]*>', patch_server, text, count=1)

# Patch the active (uncommented) HTTP/1.1 Connector
parts = re.split(r'(<!--[\s\S]*?-->)', updated)
patched_connector = False
for idx in range(0, len(parts), 2):
    if not patched_connector and 'protocol="HTTP/1.1"' in parts[idx]:
        def patch_connector(match):
            tag = match.group(0)
            tag = re.sub(r'\bport="[^"]*"', f'port="{http_port}"', tag)
            if 'address=' in tag:
                tag = re.sub(r'\baddress="[^"]*"', f'address="{bind_addr}"', tag)
            else:
                tag = tag.replace('<Connector ', f'<Connector address="{bind_addr}" ', 1)
            return tag

        new_part, cnt = re.subn(r'<Connector\b[^>]*protocol="HTTP/1\.1"[^>]*>', patch_connector, parts[idx], count=1)
        if cnt:
            parts[idx] = new_part
            patched_connector = True

updated = "".join(parts)
if updated != text:
    open(path, "w", encoding="utf-8").write(updated)
PY

echo "Deploying $WAR_SRC to $CATALINA_BASE/webapps/logtrace.war..."
rm -rf "$CATALINA_BASE/webapps/logtrace" "$CATALINA_BASE/webapps/logtrace.war" "$CATALINA_BASE/work/Catalina"
cp "$WAR_SRC" "$CATALINA_BASE/webapps/logtrace.war"

echo "Starting isolated Tomcat from $TOMCAT_HOME (${TOMCAT_BIND_ADDRESS}:${TOMCAT_PORT})..."
CATALINA_HOME="$TOMCAT_HOME" \
CATALINA_BASE="$CATALINA_BASE" \
CATALINA_PID="$CATALINA_PID" \
    "$TOMCAT_HOME/bin/catalina.sh" start

CHECK_HOST="$TOMCAT_BIND_ADDRESS"
if [ "$CHECK_HOST" = "0.0.0.0" ] || [ "$CHECK_HOST" = "::" ]; then
    CHECK_HOST="127.0.0.1"
fi
HEALTH_URL="http://${CHECK_HOST}:${TOMCAT_PORT}/logtrace/dashboard"
READY=0
for _ in $(seq 1 20); do
    if [ -f "$CATALINA_PID" ] && kill -0 "$(cat "$CATALINA_PID" 2>/dev/null)" 2>/dev/null; then
        HTTP_CODE="$(curl -s -o /dev/null -w "%{http_code}" "$HEALTH_URL" || true)"
        if [ "$HTTP_CODE" = "200" ]; then
            READY=1
            break
        fi
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    echo "Error: Tomcat did not return HTTP 200 at $HEALTH_URL within 20 seconds." >&2
    if [ -f "$CATALINA_BASE/logs/catalina.out" ]; then
        tail -n 40 "$CATALINA_BASE/logs/catalina.out" >&2 || true
    fi
    exit 1
fi

PID_VAL="$(cat "$CATALINA_PID" 2>/dev/null || echo 'unknown')"
echo "Done. Isolated Tomcat is running (PID: $PID_VAL) at http://${CHECK_HOST}:${TOMCAT_PORT}/logtrace/dashboard"
