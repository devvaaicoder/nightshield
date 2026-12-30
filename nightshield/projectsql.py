"""Execute reviewed D1 statements against disposable local fixtures only."""
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from . import sqlcheck, storage

CASES = json.loads(Path(__file__).with_name("query_cases.json").read_text(encoding="utf-8"))
CHOICES = ("all", "clubsnight", "swink", "demo")


def source_drift(case, root):
    """Compare literal SQL and bind expressions. Never execute checkout contents."""
    path = Path(root) / case["path"]
    if any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError("Symbolic link source input refused.")
    if not path.is_file(): raise ValueError("Missing source file.")
    source = storage.read_regular(path,2_000_000).decode("utf-8")
    changed = []
    for name, (_, sql, args) in case["calls"].items():
        pattern = (r'env\.DB\.prepare\(\s*(["`])' + re.escape(sql)
                   + r'\1\s*\)\s*\.bind\(' + re.escape(args) + r'\)')
        if not re.search(pattern, source):
            changed.append(name)
    return changed


def clubsnight(db, run, expect):
    db.executescript("""
        CREATE TABLE live_push_dispatches(room_id TEXT PRIMARY KEY, host_subject TEXT,
            sent_count INTEGER, created_at TEXT);
        CREATE TABLE push_device_tokens(token TEXT PRIMARY KEY, subject TEXT,
            enabled INTEGER, updated_at TEXT);
        INSERT INTO push_device_tokens VALUES
            ('t1','A',1,'old'), ('t2','A',0,'old'), ('t3','B',1,'old');
    """)
    expect("claim", run("claim", "room", "A", "first").rowcount, 1)
    expect("duplicate", run("claim", "room", "B", "later").rowcount, 0)
    expect("unknown room", run("sent", 5, "other").rowcount, 0)
    expect("sent", run("sent", 2, "room").rowcount, 1)
    expect("dispatch", db.execute("SELECT * FROM live_push_dispatches").fetchall(),
           [("room", "A", 2, "first")])
    expect("owner", run("owner", "t1").fetchall(), [("A",)])
    expect("initial", run("counts", "A").fetchall(), [(2, 1)])
    expect("toggle", run("toggle", 0, "new", "A").rowcount, 2)
    expect("disabled", run("counts", "A").fetchall(), [(2, 0)])
    expect("different owner", run("remove", "t3", "A").rowcount, 0)
    expect("one device", run("remove", "t1", "A").rowcount, 1)
    expect("remaining", run("owner", "t2").fetchall(), [("A",)])
    expect("clear", run("clear", "A").rowcount, 1)
    expect("other account unchanged", db.execute("SELECT * FROM push_device_tokens").fetchall(),
           [("t3", "B", 1, "old")])


def swink(db, run, expect):
    db.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, google_sub TEXT UNIQUE,
            plan TEXT, plan_expires_at TEXT, status TEXT DEFAULT 'active', role TEXT DEFAULT 'user');
        CREATE TABLE pages(slug TEXT PRIMARY KEY, user_id INTEGER, doc TEXT);
        CREATE TABLE ai_request_budget(day TEXT, user_id INTEGER, calls INTEGER,
            PRIMARY KEY(day,user_id));
        INSERT INTO pages VALUES ('studio',1,'{}'), ('other',2,'[]');
        INSERT INTO users(email,status) VALUES ('b@example.invalid','active'),
            ('c@example.invalid','disabled');
    """)
    email = "o'connor@example.invalid"
    expect("signup", run("signup", email, "a").rowcount, 1)
    expect("duplicate signup", run("signup", email, "a").rowcount, 0)
    expect("identity", run("lookup", email, "a").fetchall(),
           [(3, email, "free", None, "a", "active", "user")])
    expect("different identity", run("lookup", email, "b").fetchall(), [])
    expect("existing identity", run("link", "a", "b@example.invalid", "a").rowcount, 0)
    expect("inactive", run("link", "c", "c@example.invalid", "c").rowcount, 0)
    expect("link", run("link", "b", "b@example.invalid", "b").rowcount, 1)
    expect("linked account", db.execute("SELECT google_sub FROM users ORDER BY id").fetchall(),
           [("b",), (None,), ("a",)])
    expect("page", run("page", "studio").fetchall(), [(1, "{}")])
    expect("missing page", run("page", "empty").fetchall(), [])
    # Keep the day stable even when CI spans UTC midnight.
    day = ["2026-01-01"]
    db.create_function("date", 1, lambda value: day[0] if value == "now" else None)
    expect("user cap", [run("budget", 1).rowcount for _ in range(4)], [1, 1, 1, 0])
    expect("other users", sum(run("budget", uid).rowcount
                               for uid in range(2, 11) for _ in range(3)), 27)
    expect("global cap", run("budget", 11).rowcount, 0)
    day[0] = "2026-01-02"
    expect("new day", run("budget", 1).rowcount, 1)
    expect("totals", db.execute("SELECT day,SUM(calls) FROM ai_request_budget "
                                "GROUP BY day ORDER BY day").fetchall(),
           [("2026-01-01", 30), ("2026-01-02", 1)])


def project_check(name, root):
    case = CASES[name]
    report = {k: case[k] for k in ("repo", "ref", "path")}
    report.update(checks=0, failures=[], queries=0, source="snapshot")
    used = set()

    def expect(label, actual, expected):
        report["checks"] += 1
        if actual != expected:
            report["failures"].append(label)

    def run(key, *args):
        cursor = db.execute(case["calls"][key][1], args)
        used.add(key)
        return cursor

    if root is not None:
        drift = source_drift(case, root)
        report["source"] = "drift" if drift else "matched"
        report["failures"].extend("source: " + key for key in drift)
    if not report["failures"]:
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA temp_store=MEMORY")
            try:
                {"clubsnight": clubsnight, "swink": swink}[name](db, run, expect)
                expect("all statements exercised", used, set(case["calls"]))
            except sqlite3.Error as exc:
                report["failures"].append(type(exc).__name__)
    report.update(queries=len(used), failed=len(report["failures"]))
    return report


def check(project="all", clubsnight_root=None, swink_root=None):
    roots = {"clubsnight": clubsnight_root, "swink": swink_root}
    if project not in CHOICES or any(root is not None and project not in ("all", name)
                                     for name, root in roots.items()):
        raise ValueError("Select the project matching the source root")
    suites = {name: project_check(name, root) for name, root in roots.items()
              if project in ("all", name)}
    if project in ("all", "demo"):
        suites["demo"] = sqlcheck.check()
    failed = sum(s["failed"] for s in suites.values())
    return {"kind": "sql-check", "scope": "in-memory SQLite, synthetic rows",
            "checks": sum(s["checks"] for s in suites.values()),
            "queries": sum(s.get("queries", 0) for s in suites.values()),
            "failed": failed, "status": "FAIL" if failed else "PASS", "suites": suites}

