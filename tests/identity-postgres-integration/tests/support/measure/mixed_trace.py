"""Classify actual PG lock waits and client lock-statement completion to settlement."""
import json
import re
import subprocess
import sys
from locks import ACQUIRED, DURATION, records


def scope(query):
    if "rss_ledger.prepare_append" in query:
        return "ledger"
    if "identity_authority.lock_session(" in query:
        return "session_guard"
    if "for " in query:
        for kind, needle in (("receipt_clock", "kind='receipt_clock'"),
                             ("tenant", "identity_authority.tenants"),
                             ("account", "identity_authority.accounts"),
                             ("session", "identity_authority.sessions")):
            if needle in query:
                return kind
    return None


def emit(db, ts, kind, *values):
    print("MIX_PG", json.dumps([db, ts, kind, *values], separators=(",", ":")))


def scan(lines):
    transactions = {}
    seen_ledger = False
    for clock, pid, db, level, message in records(lines):
        key = (db, pid)
        ts = round(float(clock) * 1_000_000)
        tx = transactions.get(key)
        if level == "CONTEXT" and tx and tx["waits"]:
            relation = re.search(r'(?:locking|updating) tuple .*?in relation "(\w+)"', message)
            if relation:
                tx["waits"][-1][2] = relation[1]
        if level != "LOG":
            continue
        # These diagnostic server markers are emitted after a positive guard result,
        # or from the output row of a materialized locking query. A completed execute
        # or a wait on another transaction is insufficient to establish a held row.
        if message.startswith("RSS_MIX_HELD ") and tx:
            name = message.removeprefix("RSS_MIX_HELD ").strip()
            if name not in {"ledger", "tenant", "account", "session_guard"}:
                raise ValueError("unknown lock marker")
            tx["locks"].setdefault(name, ts)
            seen_ledger |= name == "ledger"
            continue
        acquired = ACQUIRED.match(message)
        if acquired and tx:
            tx["waits"].append([ts, round(float(acquired[1]) * 1000), None])
            continue
        match = DURATION.match(" ".join(message.split()))
        if not match:
            continue
        query = match[2].lower().strip()
        if query.startswith("begin"):
            transactions[key] = {"waits": [], "locks": {}}
            continue
        if not tx:
            continue
        kind = scope(query)
        for at, wait, relation in tx["waits"]:
            emit(db, at, "wait_us", wait, kind or "other_statement", relation)
        tx["waits"].clear()
        if query.startswith(("commit", "rollback")):
            for name, stamp in tx["locks"].items():
                emit(db, ts, "hold_to_settlement_us", name, ts-stamp)
            del transactions[key]
    if not seen_ledger:
        raise ValueError("missing Ledger head-lock SQL in mixed trace")


if __name__ == "__main__":
    ids = subprocess.check_output(["docker", "ps", "-q", "--filter", "network="+sys.argv[1]], text=True).split()
    if len(ids) != 1:
        raise RuntimeError("expected one isolated PG container")
    with subprocess.Popen(["docker", "logs", ids[0]], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as child:
        scan(child.stdout)
        if child.wait():
            raise RuntimeError("could not read PG logs")
