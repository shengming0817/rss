"""Project isolated PG logs to timing/counter samples; never emit SQL or parameters."""
import json
import re
import subprocess
import sys
from locks import ACQUIRED, DURATION, records

def scope(sql):
    for name, needle in (("receipt_clock", "kind='receipt_clock'"), ("session_guard", "identity_authority.lock_session("),
            ("ledger", "rss_ledger.lock"), ("tenant", "identity_authority.tenants"),
            ("account", "identity_authority.accounts"), ("session", "identity_authority.sessions")):
        if needle in sql and ("for " in sql or name in ("ledger","session_guard")):
            return name
    return None

def emit(db, ts, kind, *values):
    print("MIX_PG", json.dumps([db,ts,kind,*values],separators=(",",":")))

def scan(lines):
    locks={}
    for clock,pid,db,level,msg in records(lines):
        if level!="LOG":
            continue
        ts=round(float(clock)*1_000_000)
        key=(db,pid)
        acquired=ACQUIRED.match(msg)
        if acquired:
            emit(db,ts,"wait_us",round(float(acquired[1])*1000))
        match=DURATION.match(" ".join(msg.split()))
        if not match:
            continue
        sql=match[2].lower().strip()
        emit(db,ts,"client_statement",1)
        if sql.startswith("begin"):
            locks[key]={}
        elif sql.startswith(("commit","rollback")):
            for kind,stamp in locks.pop(key,{}).items():
                emit(db,ts,"hold_to_settlement_us",kind,ts-stamp)
        elif key in locks:
            kind=scope(sql)
            if kind:
                locks[key].setdefault(kind,ts)

if __name__=="__main__":
    ids=subprocess.check_output(["docker","ps","-q","--filter","network="+sys.argv[1]],text=True).split()
    if len(ids)!=1:
        raise RuntimeError("expected one isolated PG container")
    with subprocess.Popen(["docker","logs",ids[0]],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as child:
        scan(child.stdout)
        if child.wait():
            raise RuntimeError("could not read PG logs")
