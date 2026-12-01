#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""test_store_retention_unit.py -- fast, deterministic test of
Store.add_report()'s per-client_id row cap.

Store.add_report() previously had no retention logic at all: every report
inserted a row with nothing to ever remove it, so a single spammy or
misbehaving client could grow the reports table (and the SQLite file)
without bound (see the "ac_server.py reports table has no retention"
issue). This isolates that trimming behavior against a real on-disk
SQLite file, without a running server/network -- matches this project's
existing unit-test style (see test_ratelimiter_unit.py).
"""
import importlib.util
import pathlib
import shutil
import sqlite3
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ac_server", HERE / "ac_server.py")
ac_server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ac_server)

FAIL = 0


def check(name, cond):
    global FAIL
    status = "\033[1;32mPASS\033[0m" if cond else "\033[1;31mFAIL\033[0m"
    print(f"  {status}  {name}")
    if not cond:
        FAIL = 1


def row_count(db_path, client_id):
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.execute(
            "SELECT COUNT(*) FROM reports WHERE client_id = ?", (client_id,)
        )
        return cur.fetchone()[0]
    finally:
        conn.close()


print("=== Store unit test: per-client_id report retention ===")
print()

with tempfile.TemporaryDirectory() as tmp:
    db_path = str(pathlib.Path(tmp) / "cap.db")
    store = ac_server.Store(db_path, max_reports_per_client=5)

    for i in range(20):
        store.add_report("capped-client", "AC_EV_PTRACE", f"detail {i}", None, "127.0.0.1")

    check(
        "rows trimmed to the configured cap (20 inserted, cap=5)",
        row_count(db_path, "capped-client") == 5,
    )

    latest = store.list_reports("capped-client", limit=10)
    check(
        "the rows kept are the most recent ones, not the oldest",
        [r["detail"] for r in latest] == [f"detail {i}" for i in range(19, 14, -1)],
    )

    other_db = str(pathlib.Path(tmp) / "other-client.db")
    other_client_store = ac_server.Store(other_db, max_reports_per_client=5)
    other_client_store.add_report("client-a", "AC_EV_PTRACE", "a", None, "127.0.0.1")
    for i in range(20):
        other_client_store.add_report("client-b", "AC_EV_PTRACE", f"b{i}", None, "127.0.0.1")
    check(
        "the cap is per-client_id, not global",
        row_count(other_db, "client-a") == 1 and row_count(other_db, "client-b") == 5,
    )

    uncapped_db = str(pathlib.Path(tmp) / "uncapped.db")
    uncapped = ac_server.Store(uncapped_db, max_reports_per_client=0)
    for i in range(20):
        uncapped.add_report("no-cap-client", "AC_EV_PTRACE", f"detail {i}", None, "127.0.0.1")
    check(
        "max_reports_per_client=0 disables the cap",
        row_count(uncapped_db, "no-cap-client") == 20,
    )

print()
print("=== Store unit test: per-client trim query plan ===")
print()

with tempfile.TemporaryDirectory() as tmp:
    # The cap trim runs on every insert, so its plan must stay an index
    # lookup rather than a full-table scan or a temp sort. The old
    # `id NOT IN (... LIMIT ?)` shape read the whole table per insert.
    ROWS = 100000
    cap = 1000
    plan_db = str(pathlib.Path(tmp) / "plan.db")
    ac_server.Store(plan_db, max_reports_per_client=cap)
    conn = sqlite3.connect(plan_db)
    try:
        # Seed straight into the table: 500 clients x 200 rows keeps every
        # client under its cap while the table sits at a realistic size.
        conn.executemany(
            "INSERT INTO reports (client_id, event_type, detail, client_ts, "
            "received_at, source_addr) VALUES (?,?,?,?,?,?)",
            (
                (f"client-{i % 500}", "AC_EV_PTRACE", f"seed {i}", None, 0,
                 "127.0.0.1")
                for i in range(ROWS)
            ),
        )
        conn.commit()

        def has_bad_plan(sql, params):
            plan = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
            # A SCAN at any depth, including the cutoff subquery, visits
            # every row. A temp B-tree sorts the whole candidate set.
            return any(
                row[3].startswith("SCAN")
                or row[3].startswith("USE TEMP B-TREE")
                for row in plan
            )

        check(
            "per-client trim neither full-scans nor temp-sorts the reports table",
            not has_bad_plan(
                ac_server.Store._TRIM_CLIENT_SQL, ("client-0", "client-0", cap)
            ),
        )

        # Negative control: force a full scan in the cutoff subquery and make
        # sure the (corrected) guard catches it rather than passing silently.
        not_indexed_sql = ac_server.Store._TRIM_CLIENT_SQL.replace(
            "SELECT id FROM reports WHERE client_id = ?",
            "SELECT id FROM reports NOT INDEXED WHERE client_id = ?",
            1,
        )
        check(
            "per-client trim guard flags a full scan in the cutoff subquery",
            has_bad_plan(not_indexed_sql, ("client-0", "client-0", cap)),
        )
    finally:
        conn.close()

print()
print("=== Store unit test: invalid cap values ===")
print()

_bad_tmp = tempfile.mkdtemp()
try:
    ac_server.Store(str(pathlib.Path(_bad_tmp) / "bad.db"), max_reports_per_client=-1)
    check("negative max_reports_per_client is rejected", False)
except ValueError:
    check("negative max_reports_per_client is rejected", True)
finally:
    shutil.rmtree(_bad_tmp, ignore_errors=True)

print()
if FAIL:
    print("\033[1;31mSOME STORE RETENTION UNIT TESTS FAILED\033[0m")
else:
    print("\033[1;32mALL STORE RETENTION UNIT TESTS PASSED\033[0m")
sys.exit(FAIL)
