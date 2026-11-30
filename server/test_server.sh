#!/bin/bash
# test_server.sh — end-to-end smoke test for ac_server.py. No root, no
# kernel module: pure HTTP against a throwaway SQLite DB.
#
# Exercises: report ingestion, auth on both key tiers, client_id
# validation, the ban/unban/query loop, and the reports listing a human
# would review before banning.
set -u

cd "$(dirname "$0")" || exit 1

PORT=18799
DB="/tmp/ac_server_test_$$.db"
REPORT_KEY="test-report-key-$$"
ADMIN_KEY="test-admin-key-$$"
BASE="http://127.0.0.1:$PORT"
CID="test-client-$$"

FAIL=0
pass() { printf '  \033[1;32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[1;31mFAIL\033[0m  %s\n' "$*"; FAIL=1; }

SERVER_PID=""
RL_SERVER_PID=""
CAP_SERVER_PID=""
TERM_SERVER_PID=""
TERM_KILLER_PID=""
TP_SERVER_PID=""
NOTP_SERVER_PID=""
ROT_SERVER_PID=""
LK_SERVER_PID=""
UNIX_SERVER_PID=""
# cleanup is invoked via trap below; shellcheck cannot always see that
# shellcheck disable=SC2317,SC2329
cleanup() {
    # DB files may have been left read-only by the induced-failure test
    # above if it failed before restoring permissions -- restore before rm.
    chmod 644 "$DB" "$DB-wal" "$DB-shm" 2>/dev/null
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
    [ -n "$RL_SERVER_PID" ] && kill "$RL_SERVER_PID" 2>/dev/null
    [ -n "$CAP_SERVER_PID" ] && kill "$CAP_SERVER_PID" 2>/dev/null
    [ -n "$TERM_SERVER_PID" ] && kill "$TERM_SERVER_PID" 2>/dev/null
    [ -n "$TERM_KILLER_PID" ] && kill "$TERM_KILLER_PID" 2>/dev/null
    [ -n "$TP_SERVER_PID" ] && kill "$TP_SERVER_PID" 2>/dev/null
    [ -n "$NOTP_SERVER_PID" ] && kill "$NOTP_SERVER_PID" 2>/dev/null
    [ -n "$ROT_SERVER_PID" ] && kill "$ROT_SERVER_PID" 2>/dev/null
    [ -n "$LK_SERVER_PID" ] && kill "$LK_SERVER_PID" 2>/dev/null
    [ -n "$UNIX_SERVER_PID" ] && kill "$UNIX_SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
    wait "$RL_SERVER_PID" 2>/dev/null
    wait "$CAP_SERVER_PID" 2>/dev/null
    wait "$TERM_SERVER_PID" 2>/dev/null
    wait "$TERM_KILLER_PID" 2>/dev/null
    wait "$TP_SERVER_PID" 2>/dev/null
    wait "$NOTP_SERVER_PID" 2>/dev/null
    wait "$ROT_SERVER_PID" 2>/dev/null
    wait "$LK_SERVER_PID" 2>/dev/null
    wait "$UNIX_SERVER_PID" 2>/dev/null
    rm -f "$DB" "$DB-wal" "$DB-shm"
}
trap cleanup EXIT

# Force a permissive umask before launching the server below, so the DB
# mode check that follows actually exercises Store's own 0600 guarantee
# (both for $DB itself and its -wal/-shm siblings, all newly created by
# this launch) instead of passing by luck under whatever umask happened
# to be inherited (e.g. a caller already running under 077).
umask 022

# Explicit --rate-limit here (well above the CLI's own default of 60) so
# the sequential functional tests plus the concurrent-write test below
# (~40+ requests total against this one instance/IP) never risk tripping
# the limiter themselves -- rate-limiting behavior itself is exercised
# separately, against dedicated low-limit instances further down.
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$PORT" --db "$DB" \
    --rate-limit 500 --rate-window 60 \
    >/tmp/ac_server_test_$$.log 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 50); do
    if curl -s "$BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        READY=1
        break
    fi
    sleep 0.1
done
if [ "$READY" -ne 1 ]; then
    fail "server never became ready on $BASE (port collision with another service?)"
    exit 1
fi

# 0. DB file must be private (0600) regardless of the launching shell's
# umask (forced to 022 above) -- this is the umask-at-creation path for
# the persistent, non-ephemeral main file, exercised end-to-end against
# the real running server.
DB_MODE=$(stat -c '%a' "$DB")
if [ "$DB_MODE" = "600" ]; then
    pass "DB file created with private mode 0600"
else
    fail "DB file should be 0600 regardless of umask (got $DB_MODE)"
fi

# 0b. Both the umask-at-creation path and the chmod-existing-files path,
# for the DB *and* its -wal/-shm siblings, exercised directly against
# Store rather than the live server above: -wal/-shm only exist while
# some connection is open (SQLite deletes them once the last one closes,
# as Store's own does at the end of __init__), so this patches
# Connection.close to a no-op to keep them around long enough to stat.
if python3 - "$$" <<'PYEOF'
import gc
import os
import sqlite3
import sys

# Overriding close() (below) only suppresses *explicit* close calls --
# once Store()'s local connection variable goes out of scope, closing it
# for real is left to the cyclic GC's finalizer, which calls into the C
# extension's own teardown rather than this subclass's close(), and
# still checkpoints + deletes -wal/-shm out from under us. Since that GC
# pass isn't tied to refcount reaching zero, it can fire at any point
# (verified: allocating enough garbage between the two check() calls
# below triggers it), making a bare close() override flaky rather than
# reliably wrong. Disabling the cyclic GC for this whole short-lived,
# one-off process sidesteps it deterministically instead.
gc.disable()


# sqlite3.Connection is an immutable C type, so close() can't be patched
# on it directly -- route new connections through a subclass instead,
# via the documented `factory=` hook, to keep -wal/-shm from being
# auto-removed when Store's own connection closes.
class _NoCloseConnection(sqlite3.Connection):
    def close(self):
        pass


_real_connect = sqlite3.connect
sqlite3.connect = lambda *a, **kw: _real_connect(*a, factory=_NoCloseConnection, **kw)

sys.path.insert(0, ".")
from ac_server import Store

pid = sys.argv[1]
ok = True


def check(path, pre_create):
    for p in (path, path + "-wal", path + "-shm"):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    if pre_create:
        seed = sqlite3.connect(path)
        seed.execute("PRAGMA journal_mode=WAL")
        seed.execute("CREATE TABLE seed(x)")
        seed.commit()
        for p in (path, path + "-wal", path + "-shm"):
            if os.path.exists(p):
                os.chmod(p, 0o644)
    Store(path)
    result = True
    for p in (path, path + "-wal", path + "-shm"):
        if not os.path.exists(p):
            print(f"FAIL {p} missing")
            result = False
            continue
        mode = oct(os.stat(p).st_mode & 0o777)[2:]
        if mode != "600":
            print(f"FAIL {p} mode={mode}")
            result = False
    for p in (path, path + "-wal", path + "-shm"):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    return result


ok &= check(f"/tmp/ac_server_test_fresh_{pid}.db", pre_create=False)
ok &= check(f"/tmp/ac_server_test_existing_{pid}.db", pre_create=True)
sys.exit(0 if ok else 1)
PYEOF
then
    pass "DB and -wal/-shm private (0600) both freshly created and normalized from 0644"
else
    fail "DB/-wal/-shm permission check failed (see FAIL lines above)"
fi

# 0c. Store-as-library must not permanently mutate the process-wide umask
# (#99): set a known permissive umask, construct a Store, then confirm the
# umask is unchanged and the freshly created DB is still 0600 via the
# explicit chmod path (not via a leaked umask).
if python3 - "$$" <<'PYEOF'
import os
import sys
sys.path.insert(0, ".")
from ac_server import Store
os.umask(0o022)
def cur():
    v = os.umask(0o022)
    os.umask(v)
    return v
path = f"/tmp/ac_server_test_umask_{sys.argv[1]}.db"
for p in (path, path + "-wal", path + "-shm"):
    try:
        os.remove(p)
    except FileNotFoundError:
        pass
Store(path)
ok = cur() == 0o022
try:
    ok = ok and (os.stat(path).st_mode & 0o777) == 0o600
finally:
    for p in (path, path + "-wal", path + "-shm"):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
sys.exit(0 if ok else 1)
PYEOF
then
    pass "Store() leaves the process umask unchanged and still creates the DB 0600"
else
    fail "Store() mutated the process umask or created a non-0600 DB"
fi

# 1. report with correct key -> 201
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"CRITICAL\",\"detail\":\"syscall hook\",\"ts\":123}")
if [ "$CODE" = "201" ]; then
    pass "POST /report with valid report key -> 201"
else
    fail "POST /report with valid report key (got $CODE)"
fi

# 2. report with wrong key -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer wrong" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"CRITICAL\",\"detail\":\"x\",\"ts\":1}")
if [ "$CODE" = "401" ]; then
    pass "POST /report with wrong key -> 401"
else
    fail "POST /report with wrong key (got $CODE)"
fi

# 3. report with the admin key (wrong tier) -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"CRITICAL\",\"detail\":\"x\",\"ts\":1}")
if [ "$CODE" = "401" ]; then
    pass "admin key rejected on /report (tiers are separate)"
else
    fail "admin key on /report should be 401 (got $CODE)"
fi

# 4. invalid client_id -> 400
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d '{"client_id":"has spaces/bad","event_type":"X","detail":"x","ts":1}')
if [ "$CODE" = "400" ]; then
    pass "invalid client_id rejected -> 400"
else
    fail "invalid client_id should be 400 (got $CODE)"
fi

# 4b. client_id with a trailing newline -> 400 (regression: `$` without
# re.MULTILINE matches just before a trailing \n, so .match() alone would
# accept "foo\n" and desync it from lookups by the plain id)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"${CID}\\n\",\"event_type\":\"X\",\"detail\":\"x\",\"ts\":1}")
if [ "$CODE" = "400" ]; then
    pass "client_id with trailing newline rejected -> 400"
else
    fail "client_id with trailing newline should be 400 (got $CODE)"
fi

# 5. oversized body (> MAX_BODY_BYTES) -> 413, not a generic 400
BIG_DETAIL=$(python3 -c "print('x' * 5000)")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"X\",\"detail\":\"$BIG_DETAIL\",\"ts\":1}")
if [ "$CODE" = "413" ]; then
    pass "oversized body rejected -> 413"
else
    fail "oversized body should be 413 (got $CODE)"
fi

# 6. malformed JSON -> 400
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d '{not valid json')
if [ "$CODE" = "400" ]; then
    pass "malformed JSON rejected -> 400"
else
    fail "malformed JSON should be 400 (got $CODE)"
fi

# 7. garbage Content-Length -> 400, not a hang/crash
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -H 'Content-Length: not-a-number' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"X\",\"detail\":\"x\",\"ts\":1}")
if [ "$CODE" = "400" ]; then
    pass "garbage Content-Length rejected -> 400"
else
    fail "garbage Content-Length should be 400 (got $CODE)"
fi

# 8. missing required field (event_type) -> 400
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\"}")
if [ "$CODE" = "400" ]; then
    pass "missing required field rejected -> 400"
else
    fail "missing required field should be 400 (got $CODE)"
fi
# 8b. empty event_type / empty detail -> 400 (upper bound alone let "" through)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"\",\"detail\":\"x\",\"ts\":1}")
if [ "$CODE" = "400" ]; then
    pass "empty event_type rejected -> 400"
else
    fail "empty event_type should be 400 (got $CODE)"
fi
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"event_type\":\"X\",\"detail\":\"\",\"ts\":1}")
if [ "$CODE" = "400" ]; then
    pass "empty detail rejected -> 400"
else
    fail "empty detail should be 400 (got $CODE)"
fi


# 9. non-UTF-8 bytes in detail -> still accepted (errors="replace", not a
# rejection -- a process could otherwise suppress its own report just by
# having invalid-UTF8 bytes in its comm/path).
CODE=$(printf '{"client_id":"%s","event_type":"X","detail":"bad-\xff\xfe-byte","ts":1}' "$CID" | \
    curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    --data-binary @-)
if [ "$CODE" = "201" ]; then
    pass "non-UTF-8 bytes in detail accepted, not rejected -> 201"
else
    fail "non-UTF-8 detail should still be accepted (got $CODE)"
fi

# 10. unsupported HTTP method -> 501 (stock BaseHTTPRequestHandler
# behavior, just previously untested)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$BASE/report")
if [ "$CODE" = "501" ]; then
    pass "unsupported HTTP method -> 501"
else
    fail "DELETE should be 501 (got $CODE)"
fi

# 11. banned lookup before any ban -> banned:false
OUT=$(curl -s "$BASE/banned/$CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q '"banned": false'; then
    pass "banned lookup false before any ban"
else
    fail "expected banned:false (got: $OUT)"
fi

# 12. banned lookup requires admin key, not report key -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/banned/$CID" \
    -H "Authorization: Bearer $REPORT_KEY")
if [ "$CODE" = "401" ]; then
    pass "report key rejected on /banned (tiers are separate)"
else
    fail "report key on /banned should be 401 (got $CODE)"
fi

# 12a. /healthz is the one deliberately public route: readiness probes
# carry no credentials and touch no state. Every other route 401s without
# a key, so this is an explicit exception, not a hole in the auth model.
HEALTH_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/healthz")
HEALTH_OUT=$(curl -s "$BASE/healthz")
if [ "$HEALTH_CODE" = "200" ] &&
   printf '%s' "$HEALTH_OUT" | grep -q '"status": "ok"'; then
    pass 'GET /healthz with no key -> 200 {"status": "ok"}'
else
    fail 'GET /healthz with no key should be 200 {"status": "ok"} (got '"$HEALTH_CODE: $HEALTH_OUT"')'
fi

# 13. reports listing shows the earlier report
OUT=$(curl -s "$BASE/reports/$CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q "syscall hook"; then
    pass "reports listing includes the earlier report"
else
    fail "expected 'syscall hook' in reports listing (got: $OUT)"
fi

# 13a. the client id comes from the parsed URL path, not the raw request
# target: a query string is ignored and percent-escapes are decoded
# before the allowlist runs ($CID contains "-", so %2D spells the same id)
OUT=$(curl -s "$BASE/reports/$CID?limit=50" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q "syscall hook"; then
    pass "GET /reports/<id>?query ignores the query string"
else
    fail "GET /reports/<id>?query should list reports (got: $OUT)"
fi
OUT=$(curl -s "$BASE/banned/$CID?_=1" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q '"banned": false'; then
    pass "GET /banned/<id>?query ignores the query string"
else
    fail "GET /banned/<id>?query should be banned:false (got: $OUT)"
fi
ENC_CID=$(printf '%s' "$CID" | sed 's/-/%2D/g')
OUT=$(curl -s "$BASE/reports/$ENC_CID" -H "Authorization: Bearer $ADMIN_KEY")
if [ "$ENC_CID" != "$CID" ] && printf '%s' "$OUT" | grep -q "syscall hook"; then
    pass "GET /reports/<percent-encoded id> is decoded to the same id"
else
    fail "percent-encoded id should list reports (got: $OUT)"
fi
# Decoding must not widen what reaches the store: an escaped "/", NUL or
# invalid UTF-8 still fails the allowlist after unquote().
for _enc in 'a%2Fb' 'a%00b' 'a%FFb' '%2E%2E%2Fx'; do
    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/banned/$_enc" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if [ "$CODE" = "400" ]; then
        pass "GET /banned/$_enc -> 400 (allowlist runs after decoding)"
    else
        fail "GET /banned/$_enc should be 400 (got $CODE)"
    fi
done
# A query string must not turn an unauthenticated request into anything
# but 401, nor make an unknown route match.
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/banned/$CID?x=1")
if [ "$CODE" = "401" ]; then
    pass "GET /banned/<id>?query without credential -> 401"
else
    fail "GET /banned/<id>?query without credential should be 401 (got $CODE)"
fi
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/nope?x=/banned/$CID" \
    -H "Authorization: Bearer $ADMIN_KEY")
if [ "$CODE" = "404" ]; then
    pass "route prefix inside a query string does not match -> 404"
else
    fail "/nope?x=/banned/<id> should be 404 (got $CODE)"
fi

# 13b. non-finite / bool ts is normalized to null, not persisted --
# json.loads accepts bare NaN/Infinity (stdlib default) and
# isinstance(True, int) is True, so a bare isinstance gate lets all three
# through to SQLite. Infinity round-trips as a float and json.dumps later
# emits it as a bare Infinity token (invalid strict JSON) on GET /reports,
# breaking strict consumers (Go encoding/json, jq) reviewing reports
# before banning; True is silently stored as 1. (NaN happens to come back
# from SQLite as NULL today, but still goes through the same gate so the
# stored value never depends on that driver quirk.)
INF_CID="test-inf-ts-$$"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$INF_CID\",\"event_type\":\"X\",\"detail\":\"inf-ts\",\"ts\":Infinity}")
if [ "$CODE" = "201" ]; then
    pass "POST /report with Infinity ts accepted -> 201 (normalized, not rejected)"
else
    fail "POST /report with Infinity ts should be 201 (got $CODE)"
fi
OUT=$(curl -s "$BASE/reports/$INF_CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -qE 'NaN|Infinity'; then
    fail "reports listing must not contain bare NaN/Infinity tokens (got: $OUT)"
else
    pass "reports listing contains no bare NaN/Infinity tokens"
fi
if printf '%s' "$OUT" | python3 -c 'import json,sys
def _reject(x):
    raise ValueError(x)
obj = json.loads(sys.stdin.read(), parse_constant=_reject)
rows = obj.get("reports", [])
sys.exit(0 if rows and rows[0].get("client_ts") is None else 1)'; then
    pass "Infinity ts normalized to null and listing parses as strict JSON"
else
    fail "Infinity ts should be null with strict-JSON listing (got: $OUT)"
fi
BOOL_CID="test-bool-ts-$$"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$BOOL_CID\",\"event_type\":\"X\",\"detail\":\"bool-ts\",\"ts\":true}")
if [ "$CODE" = "201" ]; then
    pass "POST /report with bool ts accepted -> 201 (normalized, not rejected)"
else
    fail "POST /report with bool ts should be 201 (got $CODE)"
fi
OUT=$(curl -s "$BASE/reports/$BOOL_CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | python3 -c 'import json,sys
obj = json.loads(sys.stdin.read())
rows = obj.get("reports", [])
sys.exit(0 if rows and rows[0].get("client_ts") is None else 1)'; then
    pass "bool ts normalized to null"
else
    fail "bool ts should be null (got: $OUT)"
fi

# 13c. out-of-range integer ts is normalized to null, not a 500 -- two
# distinct ways an int gets there, both previously unhandled exceptions:
# json.loads builds arbitrary-size ints, so math.isfinite() raises
# OverflowError on one too big for a C double, and an int that clears
# isfinite() can still be too big for SQLite's signed-64-bit INTEGER and
# raise OverflowError at bind time. Either reached _dispatch's blanket
# handler as a 500 plus a logged traceback (which also trips
# stress_test.sh's "no unhandled exceptions" check) for what should just
# be another unusable ts normalized to null. Both bounds are exercised;
# a normal ts must still round-trip intact rather than being swept up.
for CASE in "huge:$(python3 -c 'print(10**400)')" \
            "over64:$(python3 -c 'print(10**30)')" \
            "min64:$(python3 -c 'print(-(2**63) - 1)')"; do
    BIG_CID="test-bigts-${CASE%%:*}-$$"
    BIG_TS="${CASE#*:}"
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$BIG_CID\",\"event_type\":\"X\",\"detail\":\"big-ts\",\"ts\":$BIG_TS}")
    if [ "$CODE" = "201" ]; then
        pass "POST /report with out-of-range ts (${CASE%%:*}) accepted -> 201 (normalized, not 500)"
    else
        fail "POST /report with out-of-range ts (${CASE%%:*}) should be 201 (got $CODE)"
    fi
    OUT=$(curl -s "$BASE/reports/$BIG_CID" -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$OUT" | python3 -c 'import json,sys
obj = json.loads(sys.stdin.read())
rows = obj.get("reports", [])
sys.exit(0 if rows and rows[0].get("client_ts") is None else 1)'; then
        pass "out-of-range ts (${CASE%%:*}) normalized to null"
    else
        fail "out-of-range ts (${CASE%%:*}) should be null (got: $OUT)"
    fi
done
# The gate must not swallow timestamps it has no business touching --
# including the exact 64-bit boundary values, which are storable.
EDGE_CID="test-edgets-$$"
EDGE_TS=$(python3 -c 'print(2**63 - 1)')
curl -s -o /dev/null -X POST "$BASE/report" \
    -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$EDGE_CID\",\"event_type\":\"X\",\"detail\":\"edge-ts\",\"ts\":$EDGE_TS}"
OUT=$(curl -s "$BASE/reports/$EDGE_CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | EXPECT="$EDGE_TS" python3 -c 'import json,os,sys
obj = json.loads(sys.stdin.read())
rows = obj.get("reports", [])
sys.exit(0 if rows and rows[0].get("client_ts") == int(os.environ["EXPECT"]) else 1)'; then
    pass "largest storable ts (2^63-1) preserved, not normalized away"
else
    fail "ts 2^63-1 should round-trip intact (got: $OUT)"
fi

# 14. ban, then confirm banned lookup flips to true
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/ban" \
    -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"reason\":\"syscall table hooked\"}")
if [ "$CODE" = "200" ]; then
    pass "POST /ban -> 200"
else
    fail "POST /ban (got $CODE)"
fi

OUT=$(curl -s "$BASE/banned/$CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q '"banned": true'; then
    pass "banned lookup true after ban"
else
    fail "expected banned:true (got: $OUT)"
fi

# 15. unban, confirm it flips back
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/unban" \
    -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\"}")
if [ "$CODE" = "200" ]; then
    pass "POST /unban -> 200"
else
    fail "POST /unban (got $CODE)"
fi

OUT=$(curl -s "$BASE/banned/$CID" -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$OUT" | grep -q '"banned": false'; then
    pass "banned lookup false after unban"
else
    fail "expected banned:false after unban (got: $OUT)"
fi

# 16. /ban with empty reason -> 400
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/ban" \
    -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"reason\":\"\"}")
if [ "$CODE" = "400" ]; then
    pass "empty ban reason rejected -> 400"
else
    fail "empty ban reason should be 400 (got $CODE)"
fi

# 17. /ban with oversized reason (> 500 chars) -> 400
BIG_REASON=$(python3 -c "print('r' * 501)")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/ban" \
    -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
    -d "{\"client_id\":\"$CID\",\"reason\":\"$BIG_REASON\"}")
if [ "$CODE" = "400" ]; then
    pass "oversized ban reason rejected -> 400"
else
    fail "oversized ban reason should be 400 (got $CODE)"
fi

# 17b. default-deny auth: every tiered endpoint rejects a missing
# credential and the wrong tier's key -- the dispatch table checks the
# key tier centrally before any handler runs, so a route can never be
# left unauthenticated by forgetting a per-handler decorator.
for _probe in "ban:POST:$BASE/ban" "unban:POST:$BASE/unban"; do
    _name="${_probe%%:*}"; _rest="${_probe#*:}"; _method="${_rest%%:*}"; _url="${_rest#*:}"
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X "$_method" "$_url" \
        -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$CID\",\"reason\":\"x\"}")
    if [ "$CODE" = "401" ]; then
        pass "POST /$_name without credential -> 401"
    else
        fail "POST /$_name without credential should be 401 (got $CODE)"
    fi
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X "$_method" "$_url" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$CID\",\"reason\":\"x\"}")
    if [ "$CODE" = "401" ]; then
        pass "POST /$_name with report key (wrong tier) -> 401"
    else
        fail "POST /$_name with report key should be 401 (got $CODE)"
    fi
done
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/banned/$CID")
if [ "$CODE" = "401" ]; then
    pass "GET /banned without credential -> 401"
else
    fail "GET /banned without credential should be 401 (got $CODE)"
fi
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/reports/$CID" \
    -H "Authorization: Bearer $REPORT_KEY")
if [ "$CODE" = "401" ]; then
    pass "GET /reports with report key (wrong tier) -> 401"
else
    fail "GET /reports with report key should be 401 (got $CODE)"
fi
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/reports/$CID")
if [ "$CODE" = "401" ]; then
    pass "GET /reports without credential -> 401"
else
    fail "GET /reports without credential should be 401 (got $CODE)"
fi

# 18. concurrent report writes -- exercises Store's per-call-fresh-
# connection design under real ThreadingHTTPServer concurrency, not
# simulated.
CONC_CID="test-concurrent-$$"
CONC_PIDS=""
for i in $(seq 1 20); do
    curl -s -o /dev/null -X POST "$BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$CONC_CID\",\"event_type\":\"X\",\"detail\":\"concurrent-$i\",\"ts\":$i}" &
    CONC_PIDS="$CONC_PIDS $!"
done
# shellcheck disable=SC2086  # intentional word-splitting: a list of pids
wait $CONC_PIDS
CONC_OUT=$(curl -s "$BASE/reports/$CONC_CID" -H "Authorization: Bearer $ADMIN_KEY")
CONC_COUNT=$(printf '%s' "$CONC_OUT" | grep -o '"detail": "concurrent-[0-9]*"' | sort -u | wc -l | tr -d ' ')
if [ "$CONC_COUNT" = "20" ]; then
    pass "20 concurrent report writes all landed distinctly"
else
    fail "expected 20 distinct concurrent reports, got $CONC_COUNT (out: $CONC_OUT)"
fi

# 19. a real induced sqlite3.OperationalError -> clean 500, not a hang or
# broken connection -- forced for real, not mocked, per this project's
# testing philosophy. Store._connect() opens a fresh connection per call
# rather than pooling one, so chmod-ing the db files read-only after
# startup reliably forces the next write to hit a real permission error
# (no already-open writable fd survives from before the chmod). Skipped
# under root: chmod'ing a file read-only has no effect on root's own
# ability to write to it (a fundamental Unix property, not a bug in this
# test), so this specific check can't force a real failure that way when
# the whole script happens to be run as root.
if [ "$(id -u)" -eq 0 ]; then
    echo "  (skipping induced-DB-failure test: chmod is a no-op for root)"
else
    chmod 444 "$DB" "$DB-wal" "$DB-shm" 2>/dev/null
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$CID\",\"event_type\":\"X\",\"detail\":\"forced-failure\",\"ts\":1}")
    chmod 644 "$DB" "$DB-wal" "$DB-shm" 2>/dev/null
    if [ "$CODE" = "500" ]; then
        pass "induced DB write failure -> clean 500, not a hang/broken connection"
    else
        fail "induced DB write failure should be 500 (got $CODE)"
    fi
    # Confirm the server is still healthy after surviving that failure --
    # not just that one request got a 500, but that nothing else broke.
    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/banned/$CID" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if [ "$CODE" = "200" ]; then
        pass "server still healthy after the induced DB failure"
    else
        fail "server should still answer normally after a recovered DB failure (got $CODE)"
    fi
    if grep -q "Traceback" "/tmp/ac_server_test_$$.log"; then
        pass "internal error was logged with a traceback for debugging"
    else
        fail "expected a traceback logged for the induced DB failure"
    fi
fi

rm -f "/tmp/ac_server_test_$$.log"

# Rate limiting: a separate low-limit server instance, so this doesn't
# interfere with (or get interfered with by) the ~11 requests the
# functional tests above already made against the default 60/60 limit.
RL_PORT=18800
RL_LIMIT=3
RL_WINDOW=2
RL_DB="/tmp/ac_server_rl_test_$$.db"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$RL_PORT" --db "$RL_DB" \
    --rate-limit "$RL_LIMIT" --rate-window "$RL_WINDOW" \
    >/tmp/ac_server_rl_test_$$.log 2>&1 &
RL_SERVER_PID=$!
RL_BASE="http://127.0.0.1:$RL_PORT"

RL_READY=0
for _ in $(seq 1 50); do
    if curl -s "$RL_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        RL_READY=1
        break
    fi
    sleep 0.1
done

if [ "$RL_READY" -eq 1 ]; then
    # The readiness poll above already consumed some of the budget it's
    # about to test against -- let the window roll over to a clean state
    # before asserting on exact counts.
    sleep "$((RL_WINDOW + 1))"

    # First $RL_LIMIT requests in the window should succeed (200/404, not
    # 429); this endpoint doesn't need auth to hit the limiter, since the
    # limiter runs before auth is even checked.
    RL_TRIPPED=0
    for _ in $(seq 1 "$RL_LIMIT"); do
        CODE=$(curl -s -o /dev/null -w '%{http_code}' "$RL_BASE/banned/x" \
            -H "Authorization: Bearer $ADMIN_KEY")
        [ "$CODE" = "429" ] && RL_TRIPPED=1
    done
    if [ "$RL_TRIPPED" -eq 0 ]; then
        pass "requests within the limit are not rate limited"
    else
        fail "a request within the limit ($RL_LIMIT per ${RL_WINDOW}s) got 429"
    fi

    # One more request, still inside the window, should now be limited.
    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$RL_BASE/banned/x" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if [ "$CODE" = "429" ]; then
        pass "request beyond the limit -> 429"
    else
        fail "request beyond the limit should be 429 (got $CODE)"
    fi

    # Confirm the 429 carries a Retry-After header.
    HEADERS=$(curl -s -D - -o /dev/null "$RL_BASE/banned/x" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$HEADERS" | grep -qi '^Retry-After:'; then
        pass "429 response includes Retry-After"
    else
        fail "429 response missing Retry-After header"
    fi

    sleep "$RL_WINDOW"
    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$RL_BASE/banned/x" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if [ "$CODE" != "429" ]; then
        pass "limit resets after the window passes"
    else
        fail "still rate limited after the window passed"
    fi
else
    fail "rate-limit test server never became ready on port $RL_PORT"
fi

kill "$RL_SERVER_PID" 2>/dev/null
wait "$RL_SERVER_PID" 2>/dev/null
rm -f "$RL_DB" "$RL_DB-wal" "$RL_DB-shm" "/tmp/ac_server_rl_test_$$.log"

# Graceful SIGTERM: a dedicated instance, confirm it exits on its own
# within a few seconds (not needing a -9), with no traceback logged.
TERM_PORT=18801
TERM_DB="/tmp/ac_server_term_test_$$.db"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$TERM_PORT" --db "$TERM_DB" \
    >/tmp/ac_server_term_test_$$.log 2>&1 &
TERM_SERVER_PID=$!
TERM_BASE="http://127.0.0.1:$TERM_PORT"

TERM_READY=0
for _ in $(seq 1 50); do
    if curl -s "$TERM_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        TERM_READY=1
        break
    fi
    sleep 0.1
done

if [ "$TERM_READY" -eq 1 ]; then
    kill -TERM "$TERM_SERVER_PID"
    # `wait` is deterministic (blocks until the process is actually
    # reaped) and yields its real exit status -- unlike polling
    # `kill -0`, which only tests PID existence and would report success
    # even for a zombie the shell hasn't reaped yet. A backgrounded
    # killer provides the timeout: if serve_forever()'s ~0.5s poll
    # interval somehow didn't notice the signal, this bounds the wait
    # instead of hanging the whole test suite.
    ( sleep 2; kill -9 "$TERM_SERVER_PID" 2>/dev/null ) &
    TERM_KILLER_PID=$!
    if wait "$TERM_SERVER_PID" 2>/dev/null; then
        TERM_EXITED=1
    else
        TERM_EXITED=0
    fi
    kill "$TERM_KILLER_PID" 2>/dev/null
    wait "$TERM_KILLER_PID" 2>/dev/null
    TERM_KILLER_PID=""
    if [ "$TERM_EXITED" -eq 1 ]; then
        pass "SIGTERM shuts the server down cleanly, no -9 needed"
    else
        fail "server did not exit cleanly within 2s of SIGTERM"
    fi
    if grep -q "Traceback" "/tmp/ac_server_term_test_$$.log"; then
        fail "SIGTERM shutdown logged an unexpected traceback"
    else
        pass "SIGTERM shutdown logged no traceback"
    fi
else
    fail "SIGTERM test server never became ready on port $TERM_PORT"
fi
TERM_SERVER_PID=""
rm -f "$TERM_DB" "$TERM_DB-wal" "$TERM_DB-shm" "/tmp/ac_server_term_test_$$.log"

# --trust-proxy: a dedicated instance started with the flag, at the
# default (high) rate limit so these functional IP-handling checks don't
# collide with each other's budget -- rate-limit-key behavior specifically
# gets its own low-limit instance below, mirroring how the main suite
# above already separates functional tests from rate-limit-specific ones.
TP_PORT=18802
TP_DB="/tmp/ac_server_tp_test_$$.db"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$TP_PORT" --db "$TP_DB" \
    --trust-proxy \
    >/tmp/ac_server_tp_test_$$.log 2>&1 &
TP_SERVER_PID=$!
TP_BASE="http://127.0.0.1:$TP_PORT"
TP_CID="test-tp-$$"

TP_READY=0
for _ in $(seq 1 50); do
    if curl -s "$TP_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        TP_READY=1
        break
    fi
    sleep 0.1
done

if [ "$TP_READY" -eq 1 ]; then
    # last hop of X-Forwarded-For is trusted, not the attacker-controlled
    # first hop(s)
    curl -s -o /dev/null -X POST "$TP_BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: 9.9.9.9, 10.0.0.5" \
        -d "{\"client_id\":\"$TP_CID\",\"event_type\":\"X\",\"detail\":\"hop-a\",\"ts\":1}"
    curl -s -o /dev/null -X POST "$TP_BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: 8.8.8.8, 10.0.0.5" \
        -d "{\"client_id\":\"$TP_CID\",\"event_type\":\"X\",\"detail\":\"hop-b\",\"ts\":1}"
    TP_OUT=$(curl -s "$TP_BASE/reports/$TP_CID" -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$TP_OUT" | grep -q '"source_addr": "10.0.0.5"' \
        && ! printf '%s' "$TP_OUT" | grep -qE '"source_addr": "(9\.9\.9\.9|8\.8\.8\.8)"'; then
        pass "--trust-proxy uses the last (proxy-authored) X-Forwarded-For hop"
    else
        fail "--trust-proxy did not use the last hop correctly (out: $TP_OUT)"
    fi

    # missing header with the flag on falls back to the raw peer
    TP_CID2="test-tp2-$$"
    curl -s -o /dev/null -X POST "$TP_BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$TP_CID2\",\"event_type\":\"X\",\"detail\":\"no-header\",\"ts\":1}"
    TP_OUT2=$(curl -s "$TP_BASE/reports/$TP_CID2" -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$TP_OUT2" | grep -q '"source_addr": "127.0.0.1"'; then
        pass "--trust-proxy with no X-Forwarded-For falls back to the raw peer"
    else
        fail "missing-header fallback did not use the raw peer (out: $TP_OUT2)"
    fi

    # malformed header value falls back to the raw peer, not the literal
    # garbage string
    TP_CID3="test-tp3-$$"
    curl -s -o /dev/null -X POST "$TP_BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: not-an-ip" \
        -d "{\"client_id\":\"$TP_CID3\",\"event_type\":\"X\",\"detail\":\"bad-header\",\"ts\":1}"
    TP_OUT3=$(curl -s "$TP_BASE/reports/$TP_CID3" -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$TP_OUT3" | grep -q '"source_addr": "127.0.0.1"'; then
        pass "--trust-proxy with a malformed header falls back to the raw peer"
    else
        fail "malformed-header fallback did not use the raw peer (out: $TP_OUT3)"
    fi
else
    fail "--trust-proxy test server never became ready on port $TP_PORT"
fi
kill "$TP_SERVER_PID" 2>/dev/null
wait "$TP_SERVER_PID" 2>/dev/null
TP_SERVER_PID=""
rm -f "$TP_DB" "$TP_DB-wal" "$TP_DB-shm" "/tmp/ac_server_tp_test_$$.log"

# rate-limit key follows the trusted IP: a separate, dedicated low-limit
# --trust-proxy instance (own budget, doesn't collide with the functional
# checks above). TP_LIMIT requests sharing the same trusted last hop but
# different bogus first hops should still trip 429 on the next one --
# proves the limiter key isn't varying per attacker-controlled prefix,
# which would let a client evade rate limiting entirely.
TPRL_PORT=18807
TPRL_DB="/tmp/ac_server_tprl_test_$$.db"
# Window wider than the main rate-limit block's 2s (this test issues
# real HTTP round-trips sequentially, not against a mock clock -- a
# slower/loaded CI runner could plausibly let a tight window roll over
# mid-test, silently turning a real trip into a false pass), but the
# limit itself stays low: fewer requests needed to exhaust the budget
# means less cumulative request time consumed before the assertion
# request, which is *more* margin against that same boundary risk, not
# less -- widening both proportionally would have given back some of
# the margin the wider window was meant to add.
TPRL_LIMIT=3
TPRL_WINDOW=5
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$TPRL_PORT" --db "$TPRL_DB" \
    --trust-proxy --rate-limit "$TPRL_LIMIT" --rate-window "$TPRL_WINDOW" \
    >/tmp/ac_server_tprl_test_$$.log 2>&1 &
TP_SERVER_PID=$!
TPRL_BASE="http://127.0.0.1:$TPRL_PORT"

TPRL_READY=0
for _ in $(seq 1 50); do
    if curl -s "$TPRL_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        TPRL_READY=1
        break
    fi
    sleep 0.1
done

if [ "$TPRL_READY" -eq 1 ]; then
    sleep "$((TPRL_WINDOW + 1))"   # let the readiness poll's own budget roll over
    for i in $(seq 1 "$TPRL_LIMIT"); do
        curl -s -o /dev/null "$TPRL_BASE/banned/x" \
            -H "Authorization: Bearer $ADMIN_KEY" \
            -H "X-Forwarded-For: 1.2.3.$i, 10.0.0.9"
    done
    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$TPRL_BASE/banned/x" \
        -H "Authorization: Bearer $ADMIN_KEY" \
        -H "X-Forwarded-For: 1.2.3.99, 10.0.0.9")
    if [ "$CODE" = "429" ]; then
        pass "rate-limit key under --trust-proxy follows the trusted IP, not the spoofed prefix"
    else
        fail "expected 429 once the trusted IP's shared budget is exhausted (got $CODE)"
    fi
else
    fail "--trust-proxy rate-limit test server never became ready on port $TPRL_PORT"
fi
kill "$TP_SERVER_PID" 2>/dev/null
wait "$TP_SERVER_PID" 2>/dev/null
TP_SERVER_PID=""
rm -f "$TPRL_DB" "$TPRL_DB-wal" "$TPRL_DB-shm" "/tmp/ac_server_tprl_test_$$.log"

# default instance (flag off, from the very top of this script) must
# ignore X-Forwarded-For entirely -- negative control against a future
# regression that starts trusting it unconditionally. The main instance
# was already killed by this point in the script, so start a fresh
# throwaway one rather than reordering everything above.
NOTP_PORT=18803
NOTP_DB="/tmp/ac_server_notp_test_$$.db"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$NOTP_PORT" --db "$NOTP_DB" \
    >/tmp/ac_server_notp_test_$$.log 2>&1 &
NOTP_SERVER_PID=$!
NOTP_BASE="http://127.0.0.1:$NOTP_PORT"
NOTP_CID="test-notp-$$"

NOTP_READY=0
for _ in $(seq 1 50); do
    if curl -s "$NOTP_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        NOTP_READY=1
        break
    fi
    sleep 0.1
done
if [ "$NOTP_READY" -eq 1 ]; then
    curl -s -o /dev/null -X POST "$NOTP_BASE/report" \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -H "X-Forwarded-For: 9.9.9.9" \
        -d "{\"client_id\":\"$NOTP_CID\",\"event_type\":\"X\",\"detail\":\"no-trust\",\"ts\":1}"
    NOTP_OUT=$(curl -s "$NOTP_BASE/reports/$NOTP_CID" -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$NOTP_OUT" | grep -q '"source_addr": "127.0.0.1"'; then
        pass "without --trust-proxy, X-Forwarded-For is ignored (raw peer used)"
    else
        fail "default instance should ignore X-Forwarded-For (out: $NOTP_OUT)"
    fi
else
    fail "no-trust-proxy control server never became ready on port $NOTP_PORT"
fi
kill "$NOTP_SERVER_PID" 2>/dev/null
wait "$NOTP_SERVER_PID" 2>/dev/null
rm -f "$NOTP_DB" "$NOTP_DB-wal" "$NOTP_DB-shm" "/tmp/ac_server_notp_test_$$.log"

# Key rotation: a dedicated instance started with both a current and an
# "-old" key per tier, proving both are accepted during the rotation
# window and that tiers still stay separate (the old report key doesn't
# work on admin endpoints, and vice versa).
ROT_PORT=18808
# mktemp -d, not a $$-derived name directly under /tmp: a predictable
# path there is pre-creatable/symlinkable by another local user ahead of
# this test (CWE-377) -- same reasoning as TESTDIR up in the mock/live
# test scripts elsewhere in this repo.
ROT_TESTDIR="$(mktemp -d /tmp/ac_server_rot_test.XXXXXXXX)"
ROT_DB="$ROT_TESTDIR/ac_server.db"
ROT_REPORT_KEY="rot-report-new-$$"
ROT_REPORT_KEY_OLD="rot-report-old-$$"
ROT_ADMIN_KEY="rot-admin-new-$$"
ROT_ADMIN_KEY_OLD="rot-admin-old-$$"
AC_SERVER_REPORT_KEY="$ROT_REPORT_KEY" AC_SERVER_ADMIN_KEY="$ROT_ADMIN_KEY" \
    AC_SERVER_REPORT_KEY_OLD="$ROT_REPORT_KEY_OLD" \
    AC_SERVER_ADMIN_KEY_OLD="$ROT_ADMIN_KEY_OLD" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$ROT_PORT" --db "$ROT_DB" \
    --rate-limit 500 --rate-window 60 \
    >"$ROT_TESTDIR/server.log" 2>&1 &
ROT_SERVER_PID=$!
ROT_BASE="http://127.0.0.1:$ROT_PORT"
ROT_CID="test-rot-$$"

ROT_READY=0
for _ in $(seq 1 50); do
    if curl -s "$ROT_BASE/banned/x" -H "Authorization: Bearer $ROT_ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        ROT_READY=1
        break
    fi
    sleep 0.1
done

if [ "$ROT_READY" -eq 1 ]; then
    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$ROT_BASE/report" \
        -H "Authorization: Bearer $ROT_REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$ROT_CID\",\"event_type\":\"X\",\"detail\":\"new-key\",\"ts\":1}")
    if [ "$CODE" = "201" ]; then
        pass "rotation: current report key still accepted -> 201"
    else
        fail "rotation: current report key should be 201 (got $CODE)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$ROT_BASE/report" \
        -H "Authorization: Bearer $ROT_REPORT_KEY_OLD" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$ROT_CID\",\"event_type\":\"X\",\"detail\":\"old-key\",\"ts\":1}")
    if [ "$CODE" = "201" ]; then
        pass "rotation: old report key accepted during rotation window -> 201"
    else
        fail "rotation: old report key should be 201 during rotation (got $CODE)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$ROT_BASE/banned/$ROT_CID" \
        -H "Authorization: Bearer $ROT_ADMIN_KEY_OLD")
    if [ "$CODE" = "200" ]; then
        pass "rotation: old admin key accepted during rotation window -> 200"
    else
        fail "rotation: old admin key should be 200 during rotation (got $CODE)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$ROT_BASE/banned/$ROT_CID" \
        -H "Authorization: Bearer $ROT_REPORT_KEY_OLD")
    if [ "$CODE" = "401" ]; then
        pass "rotation: old report key still rejected on admin endpoints -> 401"
    else
        fail "rotation: old report key on admin endpoint should be 401 (got $CODE)"
    fi
else
    fail "key-rotation test server never became ready on port $ROT_PORT"
fi
kill "$ROT_SERVER_PID" 2>/dev/null
wait "$ROT_SERVER_PID" 2>/dev/null
ROT_SERVER_PID=""
rm -rf "$ROT_TESTDIR"

# Read-only lookup tier (#117): a dedicated instance started with a
# lookup key (plus an "-old" one), proving it reaches GET /banned/<id>
# and nothing else -- a game server holding it can't ban, unban, read
# raw reports or file reports -- and that the admin key still works for
# the lookup.
LK_PORT=18812
LK_TESTDIR="$(mktemp -d /tmp/ac_server_lookup_test.XXXXXXXX)"
LK_DB="$LK_TESTDIR/ac_server.db"
LK_KEY="lookup-new-$$"
LK_KEY_OLD="lookup-old-$$"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    AC_SERVER_LOOKUP_KEY="$LK_KEY" AC_SERVER_LOOKUP_KEY_OLD="$LK_KEY_OLD" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$LK_PORT" --db "$LK_DB" \
    --rate-limit 500 --rate-window 60 \
    >"$LK_TESTDIR/server.log" 2>&1 &
LK_SERVER_PID=$!
LK_BASE="http://127.0.0.1:$LK_PORT"
LK_CID="test-lookup-$$"

LK_READY=0
for _ in $(seq 1 50); do
    if curl -s "$LK_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        LK_READY=1
        break
    fi
    sleep 0.1
done

if [ "$LK_READY" -eq 1 ]; then
    OUT=$(curl -s "$LK_BASE/banned/$LK_CID" -H "Authorization: Bearer $LK_KEY")
    if echo "$OUT" | grep -q '"banned": *false'; then
        pass "lookup: lookup key reads GET /banned/<id> (not banned)"
    else
        fail "lookup: lookup key should read GET /banned/<id> (got: $OUT)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LK_BASE/ban" \
        -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$LK_CID\",\"reason\":\"lookup-test\"}")
    OUT=$(curl -s "$LK_BASE/banned/$LK_CID" -H "Authorization: Bearer $LK_KEY")
    if [ "$CODE" = "200" ] && echo "$OUT" | grep -q '"banned": *true'; then
        pass "lookup: lookup key sees a ban made with the admin key"
    else
        fail "lookup: lookup key should see the ban (ban -> $CODE, got: $OUT)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$LK_BASE/banned/$LK_CID" \
        -H "Authorization: Bearer $LK_KEY_OLD")
    if [ "$CODE" = "200" ]; then
        pass "lookup: old lookup key accepted during rotation window -> 200"
    else
        fail "lookup: old lookup key should be 200 during rotation (got $CODE)"
    fi

    CODE=$(curl -s -o /dev/null -w '%{http_code}' "$LK_BASE/banned/$LK_CID" \
        -H "Authorization: Bearer $REPORT_KEY")
    if [ "$CODE" = "401" ]; then
        pass "lookup: report key still rejected on GET /banned/<id> -> 401"
    else
        fail "lookup: report key on GET /banned/<id> should be 401 (got $CODE)"
    fi

    # Both the current and the -old lookup key, on every other route.
    for LK_TRY in "$LK_KEY" "$LK_KEY_OLD"; do
        LK_CODES=""
        LK_CODES="$LK_CODES $(curl -s -o /dev/null -w '%{http_code}' -X POST "$LK_BASE/ban" \
            -H "Authorization: Bearer $LK_TRY" -H 'Content-Type: application/json' \
            -d "{\"client_id\":\"$LK_CID-2\",\"reason\":\"x\"}")"
        LK_CODES="$LK_CODES $(curl -s -o /dev/null -w '%{http_code}' -X POST "$LK_BASE/unban" \
            -H "Authorization: Bearer $LK_TRY" -H 'Content-Type: application/json' \
            -d "{\"client_id\":\"$LK_CID\"}")"
        LK_CODES="$LK_CODES $(curl -s -o /dev/null -w '%{http_code}' "$LK_BASE/reports/$LK_CID" \
            -H "Authorization: Bearer $LK_TRY")"
        LK_CODES="$LK_CODES $(curl -s -o /dev/null -w '%{http_code}' -X POST "$LK_BASE/report" \
            -H "Authorization: Bearer $LK_TRY" -H 'Content-Type: application/json' \
            -d "{\"client_id\":\"$LK_CID\",\"event_type\":\"X\",\"detail\":\"d\",\"ts\":1}")"
        if [ "$LK_CODES" = " 401 401 401 401" ]; then
            pass "lookup: key ${LK_TRY%-"$$"} rejected on /ban, /unban, /reports/<id>, /report -> 401"
        else
            fail "lookup: key ${LK_TRY%-"$$"} should be 401 on /ban, /unban, /reports/<id>, /report (got$LK_CODES)"
        fi
    done

    # The rejected /unban and /ban above must not have changed anything.
    OUT=$(curl -s "$LK_BASE/banned/$LK_CID" -H "Authorization: Bearer $ADMIN_KEY")
    OUT2=$(curl -s "$LK_BASE/banned/$LK_CID-2" -H "Authorization: Bearer $ADMIN_KEY")
    if echo "$OUT" | grep -q '"banned": *true' && echo "$OUT2" | grep -q '"banned": *false'; then
        pass "lookup: rejected ban/unban left the ban list unchanged"
    else
        fail "lookup: ban list changed after rejected requests (got: $OUT / $OUT2)"
    fi
else
    fail "lookup-key test server never became ready on port $LK_PORT"
fi
kill "$LK_SERVER_PID" 2>/dev/null
wait "$LK_SERVER_PID" 2>/dev/null
LK_SERVER_PID=""
rm -rf "$LK_TESTDIR"

# --unix-socket transport (#67): a dedicated instance listening on an
# AF_UNIX socket instead of TCP -- the alternative to plain-HTTP-over-TCP
# this test exercises end to end (report ingestion, auth, the fixed
# "unix" source_addr placeholder, and the socket's own file permissions),
# the same way the daemon side is covered by test/ac_report_url_test.c's
# AC_REPORT_URL=unix://... parsing checks.
UNIX_TESTDIR="$(mktemp -d /tmp/ac_server_unix_test.XXXXXXXX)"
UNIX_SOCK="$UNIX_TESTDIR/ac_server.sock"
UNIX_DB="$UNIX_TESTDIR/ac_server.db"
UNIX_CID="test-unix-$$"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --unix-socket "$UNIX_SOCK" --db "$UNIX_DB" \
    --rate-limit 500 --rate-window 60 \
    >"$UNIX_TESTDIR/server.log" 2>&1 &
UNIX_SERVER_PID=$!

UNIX_READY=0
for _ in $(seq 1 50); do
    if curl -s --unix-socket "$UNIX_SOCK" http://localhost/banned/x \
        -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        UNIX_READY=1
        break
    fi
    sleep 0.1
done

if [ "$UNIX_READY" -ne 1 ]; then
    fail "--unix-socket server never became ready at $UNIX_SOCK"
else
    # socket file must be private (0600), same trust-boundary reasoning
    # as the DB file's own 0600 check at the top of this script.
    UNIX_SOCK_MODE=$(stat -c '%a' "$UNIX_SOCK")
    if [ "$UNIX_SOCK_MODE" = "600" ]; then
        pass "unix socket created with private mode 0600"
    else
        fail "unix socket should be 0600 (got $UNIX_SOCK_MODE)"
    fi

    # report ingestion works the same as over TCP
    CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$UNIX_SOCK" \
        -X POST http://localhost/report \
        -H "Authorization: Bearer $REPORT_KEY" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$UNIX_CID\",\"event_type\":\"CRITICAL\",\"detail\":\"syscall hook\",\"ts\":123}")
    if [ "$CODE" = "201" ]; then
        pass "POST /report over --unix-socket with valid report key -> 201"
    else
        fail "POST /report over --unix-socket (got $CODE)"
    fi

    # auth tiers stay separate over this transport too
    CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$UNIX_SOCK" \
        -X POST http://localhost/report \
        -H "Authorization: Bearer wrong" -H 'Content-Type: application/json' \
        -d "{\"client_id\":\"$UNIX_CID\",\"event_type\":\"X\",\"detail\":\"x\",\"ts\":1}")
    if [ "$CODE" = "401" ]; then
        pass "POST /report over --unix-socket with wrong key -> 401"
    else
        fail "POST /report over --unix-socket with wrong key (got $CODE)"
    fi

    # every connection over this transport is identified by the same
    # fixed "unix" placeholder (see ThreadingUnixHTTPServer.get_request)
    # instead of a per-peer network address -- there is no meaningful
    # per-client IP to report on a local socket.
    OUT=$(curl -s --unix-socket "$UNIX_SOCK" "http://localhost/reports/$UNIX_CID" \
        -H "Authorization: Bearer $ADMIN_KEY")
    if printf '%s' "$OUT" | grep -q '"source_addr": "unix"'; then
        pass "report over --unix-socket records source_addr \"unix\""
    else
        fail "expected source_addr \"unix\" (out: $OUT)"
    fi

    # A second instance must not be able to steal the path out from under
    # the first, still-running one -- server_bind() probes for an active
    # listener before unlinking anything.
    if AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
        python3 ./ac_server.py --unix-socket "$UNIX_SOCK" \
        --db "$UNIX_TESTDIR/steal.db" \
        >"$UNIX_TESTDIR/steal.log" 2>&1; then
        fail "a second --unix-socket instance should not steal an active listener's path"
    else
        pass "a second --unix-socket instance refuses to steal an active listener's path"
    fi
    # ...and the first instance must still be alive and serving after that.
    if curl -s --unix-socket "$UNIX_SOCK" http://localhost/banned/x \
        -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null | grep -q '"banned"'; then
        pass "original --unix-socket instance still serving after a steal attempt"
    else
        fail "original --unix-socket instance stopped responding after a steal attempt"
    fi
fi
kill "$UNIX_SERVER_PID" 2>/dev/null
wait "$UNIX_SERVER_PID" 2>/dev/null
UNIX_SERVER_PID=""
# A clean shutdown should have unlinked the socket file itself (see
# main()'s finally: block) -- confirm it, then remove whatever's left.
if [ -e "$UNIX_SOCK" ]; then
    fail "unix socket file was not cleaned up after a clean shutdown"
else
    pass "unix socket file removed on clean shutdown"
fi

# A regular file sitting at the --unix-socket path (e.g. a misconfigured
# PATH) must never be silently unlinked and replaced.
: >"$UNIX_SOCK"
if AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --unix-socket "$UNIX_SOCK" \
    --db "$UNIX_TESTDIR/regfile.db" \
    >"$UNIX_TESTDIR/regfile.log" 2>&1; then
    fail "server should refuse to start with a regular file at --unix-socket's path"
else
    pass "server refuses to start with a regular file at --unix-socket's path"
fi
if [ -e "$UNIX_SOCK" ] && [ ! -L "$UNIX_SOCK" ]; then
    pass "regular file at --unix-socket's path was left untouched"
else
    fail "regular file at --unix-socket's path was removed"
fi

rm -rf "$UNIX_TESTDIR"

# --trust-proxy over --unix-socket would let any client on the socket
# forge its own source_addr via X-Forwarded-For -- rejected at startup.
TPUS_TESTDIR="$(mktemp -d /tmp/ac_server_tpus_test.XXXXXXXX)"
if AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --unix-socket "$TPUS_TESTDIR/ac_server.sock" \
    --db "$TPUS_TESTDIR/ac_server.db" --trust-proxy \
    >"$TPUS_TESTDIR/server.log" 2>&1; then
    fail "server should refuse to start with --trust-proxy and --unix-socket together"
else
    pass "server refuses to start with --trust-proxy and --unix-socket together"
fi
rm -rf "$TPUS_TESTDIR"

# Concurrent-connection cap (#100): a dedicated low-limit instance. Two
# held-open partial-header connections occupy every slot; a third complete
# request must be refused fast with 503 (not parked behind the slow ones),
# and the server must serve normally again once the holders go away.
CAP_PORT=18810
CAP_DB="/tmp/ac_server_cap_test_$$.db"
rm -f "$CAP_DB" "$CAP_DB-wal" "$CAP_DB-shm"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 ./ac_server.py --host 127.0.0.1 --port "$CAP_PORT" --db "$CAP_DB" \
    --rate-limit 1000 --rate-window 60 --max-connections 2 \
    >/tmp/ac_server_cap_test_$$.log 2>&1 &
CAP_SERVER_PID=$!
CAP_BASE="http://127.0.0.1:$CAP_PORT"

CAP_READY=0
for _ in $(seq 1 50); do
    if curl -s "$CAP_BASE/banned/x" -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null \
        | grep -q '"banned"'; then
        CAP_READY=1
        break
    fi
    sleep 0.1
done

if [ "$CAP_READY" -eq 1 ]; then
    if python3 - "$CAP_PORT" "$ADMIN_KEY" <<'PYEOF'
import socket
import sys
import time
port = int(sys.argv[1])
admin_key = sys.argv[2]
holds = []
for _ in range(2):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    # Partial headers, no terminating blank line: the handler thread blocks
    # waiting for the rest (up to its per-read timeout), holding the slot.
    s.sendall(
        b"GET /banned/x HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "
        + admin_key.encode() + b"\r\n"
    )
    holds.append(s)
time.sleep(0.5)
probe = socket.create_connection(("127.0.0.1", port), timeout=5)
probe.settimeout(5)
probe.sendall(
    b"GET /banned/x HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "
    + admin_key.encode() + b"\r\nConnection: close\r\n\r\n"
)
t0 = time.time()
try:
    data = probe.recv(4096)
except Exception:
    data = b""
dt = time.time() - t0
probe.close()
for s in holds:
    s.close()
# Refused fast (well under the handler's own 10s per-read timeout) with a
# retryable 503 carrying Retry-After -- not a hang behind the holders.
ok = b"503" in data and b"Retry-After" in data and dt < 8
if not ok:
    sys.stderr.write(f"cap probe: {len(data)} bytes in {dt:.1f}s: {data[:120]!r}\n")
    sys.exit(1)
# Slots must be released once the holders go away: poll briefly rather
# than asserting on a single immediate request, so a slow CI scheduler
# can't turn a just-freed slot into a false failure.
import http.client
ok2 = False
for _ in range(20):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/banned/x", headers={"Authorization": f"Bearer {admin_key}"})
        r = c.getresponse()
        body = r.read()
        c.close()
        if r.status == 200 and b"banned" in body:
            ok2 = True
            break
    except Exception:
        pass
    time.sleep(0.25)
if not ok2:
    sys.stderr.write("cap probe: server did not recover after holders closed\n")
    sys.exit(1)
PYEOF
    then
        pass "over-cap connection refused fast with 503+Retry-After, server recovers after"
    else
        fail "concurrent-connection cap probe failed (see details above)"
    fi
else
    fail "connection-cap test server never became ready on port $CAP_PORT"
fi
kill "$CAP_SERVER_PID" 2>/dev/null
wait "$CAP_SERVER_PID" 2>/dev/null
CAP_SERVER_PID=""
rm -f "$CAP_DB" "$CAP_DB-wal" "$CAP_DB-shm" "/tmp/ac_server_cap_test_$$.log"

# Startup-failure paths: no server needed, just exit code + stderr.
if AC_SERVER_REPORT_KEY='' AC_SERVER_ADMIN_KEY='' python3 ./ac_server.py \
    --port 18804 --db "/tmp/ac_server_nokeys_$$.db" >/tmp/ac_nokeys_$$.log 2>&1; then
    fail "server should refuse to start with no auth configured"
else
    pass "server refuses to start with no auth configured"
fi
rm -f "/tmp/ac_nokeys_$$.log"

if AC_SERVER_REPORT_KEY=same AC_SERVER_ADMIN_KEY=same python3 ./ac_server.py \
    --port 18805 --db "/tmp/ac_server_samekeys_$$.db" >/tmp/ac_samekeys_$$.log 2>&1; then
    fail "server should refuse to start with equal report/admin keys"
else
    pass "server refuses to start with equal report/admin keys"
fi
rm -f "/tmp/ac_samekeys_$$.log"

if AC_SERVER_REPORT_KEY=r AC_SERVER_ADMIN_KEY=a python3 ./ac_server.py \
    --port 18806 --db "/tmp/ac_server_badrl_$$.db" --rate-limit 0 \
    >/tmp/ac_badrl_$$.log 2>&1; then
    fail "server should refuse to start with --rate-limit 0"
else
    pass "server refuses to start with --rate-limit 0"
fi
rm -f "/tmp/ac_badrl_$$.log"

if AC_SERVER_REPORT_KEY=r AC_SERVER_ADMIN_KEY=a python3 ./ac_server.py \
    --port 18811 --db "/tmp/ac_server_badcap_$$.db" --max-connections 0 \
    >/tmp/ac_badcap_$$.log 2>&1; then
    fail "server should refuse to start with --max-connections 0"
else
    pass "server refuses to start with --max-connections 0"
fi
rm -f "/tmp/ac_badcap_$$.log"

# an -old key that overlaps the other tier's current key is just as much
# a tier-separation break as report-key == admin-key -- must be rejected
# at startup too, not just the non-rotation case.
BADROT_TESTDIR="$(mktemp -d /tmp/ac_server_badrot_test.XXXXXXXX)"
if AC_SERVER_REPORT_KEY=r AC_SERVER_ADMIN_KEY=a AC_SERVER_REPORT_KEY_OLD=a \
    python3 ./ac_server.py --port 18809 --db "$BADROT_TESTDIR/ac_server.db" \
    >"$BADROT_TESTDIR/server.log" 2>&1; then
    fail "server should refuse to start when an old report key equals the admin key"
else
    pass "server refuses to start when an old report key equals the admin key"
fi
rm -rf "$BADROT_TESTDIR"

# Lookup tier (#117): it must not overlap either other tier, -old
# included, and an -old lookup key needs a current one. Each case names
# what the refusal should say, so an unrelated startup failure can't pass.
BADLK_TESTDIR="$(mktemp -d /tmp/ac_server_badlookup_test.XXXXXXXX)"
badlk_case() {
    # $1 = description, $2 = expected stderr substring, rest = env assignments
    badlk_desc=$1
    badlk_want=$2
    shift 2
    # bounded: a server that wrongly accepts the config would otherwise
    # serve forever in the foreground and hang the suite here.
    badlk_rc=0
    env AC_SERVER_REPORT_KEY=r AC_SERVER_ADMIN_KEY=a "$@" \
        timeout -k 2 10 \
        python3 ./ac_server.py --port 18813 --db "$BADLK_TESTDIR/ac_server.db" \
        >"$BADLK_TESTDIR/server.log" 2>&1 || badlk_rc=$?
    if [ "$badlk_rc" -eq 0 ] || [ "$badlk_rc" -eq 124 ] || [ "$badlk_rc" -eq 137 ]; then
        fail "server should refuse to start when $badlk_desc (exit $badlk_rc)"
    elif grep -q "$badlk_want" "$BADLK_TESTDIR/server.log"; then
        pass "server refuses to start when $badlk_desc"
    else
        fail "wrong refusal when $badlk_desc: $(cat "$BADLK_TESTDIR/server.log")"
    fi
}
badlk_case "the lookup key equals the admin key" \
    "admin and lookup tiers must not overlap" AC_SERVER_LOOKUP_KEY=a
badlk_case "the lookup key equals the report key" \
    "report and lookup tiers must not overlap" AC_SERVER_LOOKUP_KEY=r
badlk_case "an old lookup key equals the admin key" \
    "admin and lookup tiers must not overlap" \
    AC_SERVER_LOOKUP_KEY=l AC_SERVER_LOOKUP_KEY_OLD=a
badlk_case "the lookup key equals an old admin key" \
    "admin and lookup tiers must not overlap" \
    AC_SERVER_LOOKUP_KEY=l AC_SERVER_ADMIN_KEY_OLD=l
badlk_case "an old lookup key is set without a current one" \
    "set without --lookup-key" AC_SERVER_LOOKUP_KEY_OLD=l
rm -rf "$BADLK_TESTDIR"

# DB-hygiene startup refusals: a symlinked --db path would redirect every
# report/ban read+write (and the 0600 chmod) through the link, and an
# unknown future schema version is not something this server understands.
# Both must refuse to start fail-closed. Timeout bounds a wrongly accepted
# config so the suite cannot hang here.
DBHYG_TESTDIR=$(mktemp -d /tmp/ac_dbhygiene_test.XXXXXX) || exit 1
ln -sf "$DBHYG_TESTDIR/ac_server.db" "$DBHYG_TESTDIR/link.db"
dbhyg_rc=0
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    timeout -k 2 10 python3 ./ac_server.py --port 18816 \
    --db "$DBHYG_TESTDIR/link.db" >"$DBHYG_TESTDIR/link.log" 2>&1 || dbhyg_rc=$?
if [ "$dbhyg_rc" -ne 1 ]; then
    fail "server should refuse to start with a symlinked --db path (exit $dbhyg_rc)"
elif grep -q 'Traceback' "$DBHYG_TESTDIR/link.log"; then
    fail "server leaked a traceback for a symlinked --db path: $(cat "$DBHYG_TESTDIR/link.log")"
elif grep -q 'is a symlink' "$DBHYG_TESTDIR/link.log"; then
    pass "server refuses to start with a symlinked --db path"
else
    fail "wrong refusal with a symlinked --db path: $(cat "$DBHYG_TESTDIR/link.log")"
fi

python3 -c "import sqlite3; c=sqlite3.connect('$DBHYG_TESTDIR/future.db'); c.execute('PRAGMA user_version=99'); c.commit(); c.close()"
dbhyg_rc=0
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    timeout -k 2 10 python3 ./ac_server.py --port 18817 \
    --db "$DBHYG_TESTDIR/future.db" >"$DBHYG_TESTDIR/future.log" 2>&1 || dbhyg_rc=$?
if [ "$dbhyg_rc" -ne 1 ]; then
    fail "server should refuse to start with an unknown --db schema version (exit $dbhyg_rc)"
elif grep -q 'Traceback' "$DBHYG_TESTDIR/future.log"; then
    fail "server leaked a traceback for an unknown --db schema version: $(cat "$DBHYG_TESTDIR/future.log")"
elif grep -q 'schema version 99 unsupported' "$DBHYG_TESTDIR/future.log"; then
    pass "server refuses to start with an unknown --db schema version"
else
    fail "wrong refusal with an unknown schema: $(cat "$DBHYG_TESTDIR/future.log")"
fi
rm -rf "$DBHYG_TESTDIR"

echo
if [ "$FAIL" -eq 0 ]; then
    printf '\033[1;32mALL SERVER TESTS PASSED\033[0m\n'
else
    printf '\033[1;31mSOME SERVER TESTS FAILED\033[0m\n'
fi
exit "$FAIL"
