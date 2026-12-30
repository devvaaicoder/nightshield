"""SQL boundary regression tests against synthetic in-memory rows."""
import sqlite3
from contextlib import closing

VALUES = ("O'Connor", 'Toko "A"', "50%_off", "Jakarta 日本", "", "line\nbreak",
          "a\x00b", "x" * 4096, "001", "🎧", "  spasi  ")


def lookup(db, owner, title):
    return db.execute(
        "SELECT id FROM records WHERE owner = ? AND title = ? ORDER BY id",
        (owner, title)
    ).fetchall()


def check():
    failures = []
    checks = 0
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE records(id INTEGER PRIMARY KEY, owner TEXT, title TEXT)")
        rows = [(i * 2 + j, owner, title) for i, title in enumerate(VALUES)
                for j, owner in enumerate(("A", "B"))]
        db.executemany("INSERT INTO records VALUES (?, ?, ?)", rows)
        db.commit()
        db.execute("PRAGMA query_only = ON")
        for i, title in enumerate(VALUES):
            for j, owner in enumerate(("A", "B", "C")):
                checks += 1
                expected = [(2*i+j,)] if j < 2 else []
                if lookup(db, owner, title) != expected:
                    failures.append({"case": i, "owner": owner})
        checks += 1
        if db.execute("SELECT * FROM records ORDER BY id").fetchall() != rows:
            failures.append({"case": "integrity"})
    return {"kind": "sql-check", "scope": "synthetic SQLite in memory only",
            "checks": checks, "failed": len(failures), "failures": failures,
            "status": "FAIL" if failures else "PASS",
            "note": "Checks this sample lookup only. No website or project database evaluated."}
