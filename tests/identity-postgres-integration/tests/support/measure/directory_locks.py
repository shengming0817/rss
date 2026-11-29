"""Read actual list transaction holds and activity waits in the isolated mixed lane."""
import json
import subprocess
import sys

from locks import ACQUIRED, DURATION, records


def extract(lines, database):
    transactions = {}
    for clock, pid, db, level, message in records(lines):
        if db != database or level != "LOG":
            continue
        now = round(float(clock) * 1_000_000)
        tx = transactions.get(pid)
        acquired = ACQUIRED.match(message)
        if acquired and tx:
            tx["waits"].append(round(float(acquired[1]) * 1000))
        completed = DURATION.match(" ".join(message.split()))
        if not completed:
            continue
        query = completed[2].lower()
        if query.startswith("begin"):
            transactions[pid] = {"waits": [], "activity": False, "page": False}
        elif tx:
            if query.startswith("select tenant_id from identity_authority.tenants") and query.endswith("for update"):
                tx["locked_by"] = now
                tx["lock_start"] = now - round(float(completed[1]) * 1000)
            if "account_base as" in query:
                tx["page"] = True
            if "identity_authority.lock_session(" in query:
                tx["activity"] = True
            if query.startswith(("commit", "rollback")):
                if query.startswith("commit") and tx["page"]:
                    yield {"kind": "list", "end": now, "hold_min_us": max(0, now - round(float(completed[1]) * 1000) - tx["locked_by"] - 1000),
                           "hold_max_us": now - tx["lock_start"] + 1000}
                elif query.startswith("commit") and tx["activity"]:
                    yield {"kind": "auth", "end": now, "waits_above_1ms": tx["waits"]}
                del transactions[pid]


if __name__ == "__main__":
    network, database, start, end = sys.argv[1:]
    counts = {"list": 0, "auth": 0}
    container, = subprocess.check_output(["docker", "ps", "-q", "--filter", "network=" + network], text=True).split()
    with subprocess.Popen(["docker", "logs", container], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as child:
        for sample in extract(child.stdout, database):
            if int(start) - 1000 <= sample["end"] <= int(end) + 1000:
                counts[sample["kind"]] += 1
                print("DIRECTORY_LOCK", json.dumps(sample))
        if child.wait():
            raise RuntimeError("PG log read failed")
    if counts != {"list": 48, "auth": 160}:
        raise ValueError(f"incomplete mixed workload {counts}")
