"""
Persistence for Warden: agents, runs, the audit log, and the approvals queue.
SQLite on disk. On a platform with an ephemeral filesystem (Render) this resets on
redeploy unless WARDEN_DATA_DIR points at a persistent disk (see paths.py). Either way,
every agent action and every approval is durably recorded and queryable.
"""
import os
import json
import hashlib
import hmac
import threading
import sqlite3
import datetime
import uuid

import paths
DATA_ROOT = paths.DATA_ROOT
DB = os.path.join(DATA_ROOT, "warden.db")

def _conn():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=8000")
    except Exception:
        pass
    return c

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def _id(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"

def init():
    c = _conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS agents(
      id TEXT PRIMARY KEY, name TEXT, instructions TEXT, model TEXT,
      skills TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS runs(
      id TEXT PRIMARY KEY, agent_id TEXT, input TEXT, status TEXT,
      transcript TEXT, created_at TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS audit(
      id TEXT PRIMARY KEY, run_id TEXT, agent_id TEXT, ts TEXT,
      kind TEXT, skill TEXT, risk TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS approvals(
      id TEXT PRIMARY KEY, run_id TEXT, agent_id TEXT, skill TEXT, risk TEXT,
      arguments TEXT, status TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT);
    CREATE TABLE IF NOT EXISTS connections(
      id TEXT PRIMARY KEY, transport TEXT, command TEXT, url TEXT, token TEXT,
      enabled INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS tool_overrides(
      model_key TEXT PRIMARY KEY, risk TEXT);
    CREATE TABLE IF NOT EXISTS policies(
      id TEXT PRIMARY KEY, name TEXT, priority INTEGER, agent_id TEXT, tool TEXT,
      field TEXT, op TEXT, value TEXT, effect TEXT, enabled INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS custom_servers(
      id TEXT PRIMARY KEY, name TEXT, category TEXT, transport TEXT,
      url TEXT, command TEXT, description TEXT, repo TEXT, created_at TEXT);
    """)
    # migrate older databases: add the audit hash-chain columns if they are missing
    cols = [r["name"] for r in c.execute("PRAGMA table_info(audit)").fetchall()]
    if "prev_hash" not in cols:
        c.execute("ALTER TABLE audit ADD COLUMN prev_hash TEXT")
    if "hash" not in cols:
        c.execute("ALTER TABLE audit ADD COLUMN hash TEXT")
    acols = [r["name"] for r in c.execute("PRAGMA table_info(agents)").fetchall()]
    if "icon" not in acols:
        c.execute("ALTER TABLE agents ADD COLUMN icon TEXT")
    if "budget_usd" not in acols:
        c.execute("ALTER TABLE agents ADD COLUMN budget_usd REAL")
    if "owner" not in acols:
        c.execute("ALTER TABLE agents ADD COLUMN owner TEXT")
    if "members" not in acols:
        c.execute("ALTER TABLE agents ADD COLUMN members TEXT")
    # v0.30: a person's quick-chat assistant is a hidden agent (scratch=1), one per owner
    if "scratch" not in acols:
        c.execute("ALTER TABLE agents ADD COLUMN scratch INTEGER DEFAULT 0")
    rcols = [r["name"] for r in c.execute("PRAGMA table_info(runs)").fetchall()]
    if "owner" not in rcols:
        c.execute("ALTER TABLE runs ADD COLUMN owner TEXT")
    # team runs: a lead's run delegates to member runs, linked back to the parent
    if "parent_run_id" not in rcols:
        c.execute("ALTER TABLE runs ADD COLUMN parent_run_id TEXT")
    if "parent_tool_use_id" not in rcols:
        c.execute("ALTER TABLE runs ADD COLUMN parent_tool_use_id TEXT")
    if "depth" not in rcols:
        c.execute("ALTER TABLE runs ADD COLUMN depth INTEGER DEFAULT 0")
    # evals: a run created by an eval suite carries the eval run id; gated actions are held, not executed
    if "eval_run_id" not in rcols:
        c.execute("ALTER TABLE runs ADD COLUMN eval_run_id TEXT")
    # personal connections: owner is set for a connection one person made for themselves
    ccols = [r["name"] for r in c.execute("PRAGMA table_info(connections)").fetchall()]
    if "owner" not in ccols:
        c.execute("ALTER TABLE connections ADD COLUMN owner TEXT")
    if "catalog_id" not in ccols:
        c.execute("ALTER TABLE connections ADD COLUMN catalog_id TEXT")
    if "connected_by" not in ccols:
        c.execute("ALTER TABLE connections ADD COLUMN connected_by TEXT")
    if "credential" not in ccols:
        c.execute("ALTER TABLE connections ADD COLUMN credential TEXT")     # none | api_key | signin
    if "identity" not in ccols:
        c.execute("ALTER TABLE connections ADD COLUMN identity TEXT")       # who the credential acts as, when known
    c.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS schedules(id TEXT PRIMARY KEY, agent_id TEXT, owner TEXT, task TEXT, "
              "time_hm TEXT, days TEXT, tz TEXT, enabled INTEGER, next_run_at TEXT, last_run_at TEXT, "
              "last_run_id TEXT, last_note TEXT, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS errors(id TEXT PRIMARY KEY, ts TEXT, area TEXT, level TEXT, message TEXT, "
              "owner TEXT, run_id TEXT, context TEXT, trace TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS errors_ts ON errors(ts)")
    c.execute("CREATE INDEX IF NOT EXISTS errors_owner_ts ON errors(owner, ts)")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS eval_suites(
      id TEXT PRIMARY KEY, agent_id TEXT, owner TEXT, name TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS eval_cases(
      id TEXT PRIMARY KEY, suite_id TEXT, input TEXT, expected TEXT, source_run_id TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS eval_checks(
      id TEXT PRIMARY KEY, suite_id TEXT, kind TEXT, name TEXT, config TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS eval_runs(
      id TEXT PRIMARY KEY, suite_id TEXT, label TEXT, snapshot TEXT, status TEXT,
      summary TEXT, created_at TEXT, finished_at TEXT);
    CREATE TABLE IF NOT EXISTS eval_results(
      id TEXT PRIMARY KEY, eval_run_id TEXT, case_id TEXT, run_id TEXT, check_id TEXT,
      passed INTEGER, detail TEXT, human_label TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS annotations(
      id TEXT PRIMARY KEY, run_id TEXT, agent_id TEXT, owner TEXT, verdict TEXT,
      category TEXT, note TEXT, created_at TEXT);
    """)
    c.commit(); c.close()

def _agent_row(r):
    d = dict(r)
    d["skills"] = json.loads(d["skills"] or "[]")
    d["members"] = json.loads(d.get("members") or "[]")
    return d

# ---- agents ----
def create_agent(name, instructions, model, skills, icon="", budget_usd=0, owner="", members=None, scratch=0):
    c = _conn(); aid = _id("ag")
    c.execute("INSERT INTO agents(id,name,instructions,model,skills,created_at,icon,budget_usd,owner,members,scratch) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (aid, name, instructions, model, json.dumps(skills), now(), icon or "",
               float(budget_usd or 0), owner or "", json.dumps(list(members or [])), 1 if scratch else 0))
    c.commit(); c.close(); return aid

def ensure_assistant(owner, name, instructions, model, skills):
    """The owner's quick-chat assistant: created on first use, then kept in step with what the
    owner has connected (its tool grants) and with the current instructions. Never listed with
    the owner's agents. Returns the agent id."""
    c = _conn()
    r = c.execute("SELECT id, skills, instructions, name FROM agents WHERE owner=? AND scratch=1 ORDER BY created_at LIMIT 1",
                  (owner or "",)).fetchone()
    c.close()
    if not r:
        return create_agent(name, instructions, model, skills, owner=owner or "", scratch=1)
    if json.loads(r["skills"] or "[]") != list(skills) or r["instructions"] != instructions or r["name"] != name:
        c = _conn()
        c.execute("UPDATE agents SET skills=?, instructions=?, name=? WHERE id=?", (json.dumps(list(skills)), instructions, name, r["id"]))
        c.commit(); c.close()
    return r["id"]

def update_agent(aid, name, instructions, model, skills, icon=None, budget_usd=None, members=None):
    c = _conn()
    sets = ["name=?", "instructions=?", "model=?", "skills=?"]
    vals = [name, instructions, model, json.dumps(skills)]
    if icon is not None:
        sets.append("icon=?"); vals.append(icon or "")
    if budget_usd is not None:
        sets.append("budget_usd=?"); vals.append(float(budget_usd or 0))
    if members is not None:
        sets.append("members=?"); vals.append(json.dumps(list(members)))
    vals.append(aid)
    c.execute("UPDATE agents SET " + ", ".join(sets) + " WHERE id=?", vals)
    c.commit(); c.close()

def delete_agent(aid):
    """Remove the agent, its runs, and any pending approvals. The append-only, hash-chained
    audit log is deliberately left intact: erasing what an agent did would break the chain
    and defeat the tamper-evidence. History outlives the agent."""
    c = _conn()
    suites = [r["id"] for r in c.execute("SELECT id FROM eval_suites WHERE agent_id=?", (aid,)).fetchall()]
    c.close()
    for sid in suites:                      # its eval suites go with it: a clean slate is a clean slate
        delete_suite(sid)
    c = _conn(); c.execute("DELETE FROM schedules WHERE agent_id=?", (aid,)); c.commit(); c.close()   # and its schedules
    c = _conn()
    c.execute("DELETE FROM approvals WHERE agent_id=? AND status='pending'", (aid,))
    c.execute("DELETE FROM annotations WHERE run_id IN (SELECT id FROM runs WHERE agent_id=?)", (aid,))
    c.execute("DELETE FROM runs WHERE agent_id=?", (aid,))
    c.execute("DELETE FROM agents WHERE id=?", (aid,))
    c.commit(); c.close()

def get_agent(aid):
    c = _conn(); r = c.execute("SELECT * FROM agents WHERE id=?", (aid,)).fetchone(); c.close()
    if not r: return None
    return _agent_row(r)

def list_agents(owner=None, include_scratch=False):
    """Agents newest first. A person's quick-chat assistant (scratch) is left out unless asked for:
    it is not something they built, so it never shows up in their lists, pickers or counts."""
    c = _conn()
    where, args = [], []
    if owner is not None:
        where.append("owner=?"); args.append(owner)
    if not include_scratch:
        where.append("COALESCE(scratch,0)=0")
    rows = c.execute("SELECT * FROM agents" + ((" WHERE " + " AND ".join(where)) if where else "") +
                     " ORDER BY created_at DESC", tuple(args)).fetchall()
    c.close()
    return [_agent_row(r) for r in rows]

def leads_of(agent_id):
    """Agents that list this agent as a team member."""
    c = _conn(); rows = c.execute("SELECT * FROM agents WHERE members LIKE ?", ('%"' + agent_id + '"%',)).fetchall(); c.close()
    return [_agent_row(r) for r in rows if agent_id in (json.loads(r["members"] or "[]"))]

# ---- runs ----
def create_run(agent_id, user_input, parent_run_id=None, parent_tool_use_id=None, depth=0, eval_run_id=None):
    c = _conn(); rid = _id("run")
    ag = c.execute("SELECT owner FROM agents WHERE id=?", (agent_id,)).fetchone()
    owner = ag["owner"] if ag else ""
    c.execute("INSERT INTO runs(id,agent_id,input,status,transcript,created_at,updated_at,owner,"
              "parent_run_id,parent_tool_use_id,depth,eval_run_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              (rid, agent_id, user_input, "running", json.dumps([]), now(), now(), owner or "",
               parent_run_id, parent_tool_use_id, int(depth or 0), eval_run_id))
    c.commit(); c.close(); return rid

def child_runs(rid):
    """Member runs delegated from this run, oldest first."""
    c = _conn(); rows = c.execute("SELECT * FROM runs WHERE parent_run_id=? ORDER BY created_at", (rid,)).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r); d["transcript"] = json.loads(d["transcript"] or "[]"); out.append(d)
    return out

def run_tree_ids(rid, _acc=None):
    """This run plus every descendant run id."""
    acc = _acc if _acc is not None else [rid]
    for ch in child_runs(rid):
        acc.append(ch["id"]); run_tree_ids(ch["id"], acc)
    return acc

def root_run(run):
    """Walk up to the top-level run of a team tree."""
    seen = set()
    while run and run.get("parent_run_id") and run["id"] not in seen:
        seen.add(run["id"])
        p = get_run(run["parent_run_id"])
        if not p: break
        run = p
    return run

def runs_with_status(status):
    """Runs in one status, oldest first (a lead before the members it started)."""
    c = _conn(); rows = c.execute("SELECT id FROM runs WHERE status=? ORDER BY created_at", (status,)).fetchall(); c.close()
    return [get_run(r["id"]) for r in rows]

def update_run(rid, status=None, transcript=None):
    c = _conn()
    if status is not None:
        c.execute("UPDATE runs SET status=?, updated_at=? WHERE id=?", (status, now(), rid))
    if transcript is not None:
        c.execute("UPDATE runs SET transcript=?, updated_at=? WHERE id=?",
                  (json.dumps(transcript), now(), rid))
    c.commit(); c.close()

def get_run(rid):
    c = _conn(); r = c.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone(); c.close()
    if not r: return None
    d = dict(r); d["transcript"] = json.loads(d["transcript"] or "[]"); return d

def list_runs(limit=50, owner=None, top_level=True):
    """Runs newest first. Member runs (delegated by a lead) are hidden by default; they
    are reached through the lead's conversation."""
    c = _conn()
    where = ["(parent_run_id IS NULL OR parent_run_id='')", "(eval_run_id IS NULL OR eval_run_id='')"] if top_level else []
    args = []
    if owner is not None:
        where.append("owner=?"); args.append(owner)
    q = "SELECT * FROM runs" + ((" WHERE " + " AND ".join(where)) if where else "") + \
        " ORDER BY created_at DESC LIMIT ?"
    rows = c.execute(q, (*args, limit)).fetchall()
    c.close()
    return [dict(r) for r in rows]

def owned_agent_ids(owner):
    c = _conn(); rows = c.execute("SELECT id FROM agents WHERE owner=?", (owner,)).fetchall(); c.close()
    return {r["id"] for r in rows}

def audit_for_owner(owner, limit=300):
    ids = owned_agent_ids(owner)
    if not ids:
        return []
    c = _conn()
    q = "SELECT * FROM audit WHERE agent_id IN (%s) ORDER BY ts DESC LIMIT ?" % ",".join("?" * len(ids))
    rows = c.execute(q, (*ids, limit)).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r); d["detail"] = json.loads(d["detail"]) if d["detail"] else None; out.append(d)
    return out

# ---- audit (hash-chained, tamper-evident) ----
def _audit_payload(eid, run_id, agent_id, ts, kind, skill, risk, detail_s):
    return "|".join([eid, run_id or "", agent_id or "", ts, kind or "",
                     skill or "", risk or "", detail_s or ""])

_AUDIT_LOCK = threading.Lock()

def _audit_key():
    import vault
    return vault.derive("audit")

def _link(prev_hash, payload, keyed=True):
    msg = (prev_hash + "\n" + payload).encode()
    if keyed:
        return hmac.new(_audit_key(), msg, hashlib.sha256).hexdigest()
    return hashlib.sha256(msg).hexdigest()

def _head_sig(last_hash, count):
    return hmac.new(_audit_key(), ("%s|%d" % (last_hash, count)).encode(), hashlib.sha256).hexdigest()

def audit(run_id, agent_id, kind, skill=None, risk=None, detail=None, exc=None):
    """Append one event to the hash chain. The append is serialized (one writer at a time,
    in one IMMEDIATE transaction) so concurrent runs cannot fork the chain, each link is an
    HMAC with the studio secret so a database editor without the key cannot recompute it,
    and the chain head (last hash, row count, signature) is stored so a deleted tail shows."""
    eid = _id("ev"); ts = now()
    detail_s = json.dumps(detail) if detail is not None else None
    payload = _audit_payload(eid, run_id, agent_id, ts, kind, skill, risk, detail_s)
    with _AUDIT_LOCK:
        c = _conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            prev = c.execute("SELECT hash FROM audit ORDER BY rowid DESC LIMIT 1").fetchone()
            prev_hash = prev["hash"] if (prev and prev["hash"]) else ""
            h = _link(prev_hash, payload)
            c.execute("INSERT INTO audit(id,run_id,agent_id,ts,kind,skill,risk,detail,prev_hash,hash) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (eid, run_id, agent_id, ts, kind, skill, risk, detail_s, prev_hash, h))
            n = c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('audit_head',?)",
                      (json.dumps({"hash": h, "count": n, "sig": _head_sig(h, n), "ts": ts}),))
            c.commit()
        finally:
            c.close()
    if kind in _MIRRORED:
        _mirror(run_id, agent_id, kind, detail, exc)

# Audit entries that are also failures go to the error log too, so the admin sees every
# failure in one place (the audit log stays the record of what each conversation did).
_MIRRORED = {"error": "error", "refused": "warning", "web_unavailable": "warning"}

def _mirror(run_id, agent_id, kind, detail, exc):
    try:
        import errlog
        r = get_run(run_id) if run_id else None
        text = (detail or {}).get("text") if isinstance(detail, dict) else None
        errlog.record("conversation", text or kind.replace("_", " "), owner=(r or {}).get("owner") or "",
                      run_id=run_id, context={"agent": agent_id, "kind": kind}, exc=exc, level=_MIRRORED[kind])
    except Exception:
        pass

# ---- schedules (see scheduler.py) ----
def create_schedule(agent_id, owner, task, time_hm, days, tz, next_run_at):
    sid = _id("sch"); c = _conn()
    c.execute("INSERT INTO schedules(id,agent_id,owner,task,time_hm,days,tz,enabled,next_run_at,created_at) "
              "VALUES(?,?,?,?,?,?,?,1,?,?)", (sid, agent_id, owner or "", task, time_hm, days, tz, next_run_at, now()))
    c.commit(); c.close(); return sid

def get_schedule(sid):
    c = _conn(); r = c.execute("SELECT * FROM schedules WHERE id=?", (sid,)).fetchone(); c.close()
    return dict(r) if r else None

def list_schedules(agent_id=None, owner=None):
    q, args = "SELECT * FROM schedules WHERE 1=1", []
    if agent_id is not None:
        q += " AND agent_id=?"; args.append(agent_id)
    if owner is not None:
        q += " AND owner=?"; args.append(owner)
    c = _conn(); rows = c.execute(q + " ORDER BY created_at", args).fetchall(); c.close()
    return [dict(r) for r in rows]

def due_schedules(at):
    c = _conn()
    rows = c.execute("SELECT * FROM schedules WHERE enabled=1 AND next_run_at<=? ORDER BY next_run_at", (at,)).fetchall()
    c.close(); return [dict(r) for r in rows]

def claim_schedule(sid, expected_next, new_next):
    """Move a schedule's next run forward, only if nobody else did first. True when this caller
    owns the firing, so a firing is never run twice (two threads, two workers, a restart)."""
    c = _conn()
    n = c.execute("UPDATE schedules SET next_run_at=? WHERE id=? AND enabled=1 AND next_run_at=?",
                  (new_next, sid, expected_next)).rowcount
    c.commit(); c.close(); return n == 1

def update_schedule(sid, **fields):
    allowed = {"enabled", "next_run_at", "last_run_at", "last_run_id", "last_note"}
    sets = [(k, v) for k, v in fields.items() if k in allowed]
    if not sets:
        return
    c = _conn()
    c.execute("UPDATE schedules SET %s WHERE id=?" % ",".join("%s=?" % k for k, _ in sets), [v for _, v in sets] + [sid])
    c.commit(); c.close()

def delete_schedule(sid):
    c = _conn(); c.execute("DELETE FROM schedules WHERE id=?", (sid,)); c.commit(); c.close()

# ---- error log (see errlog.py) ----
def record_error(area, level, message, owner="", run_id="", context=None, trace=None):
    eid = _id("err"); c = _conn()
    try:
        c.execute("INSERT INTO errors(id,ts,area,level,message,owner,run_id,context,trace) VALUES(?,?,?,?,?,?,?,?,?)",
                  (eid, now(), area, level, message, owner or "", run_id or "",
                   json.dumps(context or {}, default=str), trace))
        c.execute("DELETE FROM errors WHERE rowid <= (SELECT MAX(rowid) FROM errors) - ?", (_errlog_keep(),))
        c.commit()
    finally:
        c.close()
    return eid

def _errlog_keep():
    import errlog
    return errlog.KEEP

def _error_row(r):
    d = dict(r)
    try:
        d["context"] = json.loads(d.get("context") or "{}")
    except Exception:
        d["context"] = {}
    return d

def list_errors(owner=None, limit=300, area=None, since=None):
    """Newest first. owner=None is every entry (the admin's view); a string is that user's own."""
    q, args = "SELECT * FROM errors WHERE 1=1", []
    if owner is not None:
        q += " AND owner=?"; args.append(owner)
    if area:
        q += " AND area=?"; args.append(area)
    if since:
        q += " AND ts>=?"; args.append(since)
    q += " ORDER BY ts DESC, rowid DESC LIMIT ?"; args.append(limit)
    c = _conn(); rows = c.execute(q, args).fetchall(); c.close()
    return [_error_row(r) for r in rows]

def error_counts(since, owner=None):
    """{area: count} of entries at or after since (an ISO timestamp)."""
    q, args = "SELECT area, COUNT(*) n FROM errors WHERE ts>=?", [since]
    if owner is not None:
        q += " AND owner=?"; args.append(owner)
    c = _conn(); rows = c.execute(q + " GROUP BY area", args).fetchall(); c.close()
    return {r["area"]: r["n"] for r in rows}

def audit_head():
    v = get_setting("audit_head")
    return json.loads(v) if v else None

def verify_audit():
    """Walk the audit log in insertion order and recompute the hash chain. Any edit,
    deletion, or reorder breaks a link and is reported. Rows written before chaining was
    added (no hash) are counted as 'legacy' and reset the chain rather than fail it; rows
    written before links were keyed (plain SHA-256) are accepted only until the first keyed
    row, never after it, so a tamperer cannot fall back to the unkeyed form. Finally the
    stored head must match the last row, so a trimmed tail is reported too."""
    c = _conn(); rows = c.execute("SELECT * FROM audit ORDER BY rowid").fetchall(); c.close()
    prev_hash = ""; checked = 0; legacy = 0; unkeyed = 0; keyed_seen = False
    for r in rows:
        d = dict(r)
        if not d.get("hash"):
            legacy += 1; prev_hash = ""; continue
        payload = _audit_payload(d["id"], d["run_id"], d["agent_id"], d["ts"], d["kind"], d["skill"], d["risk"], d["detail"])
        pv = d.get("prev_hash") or ""
        ok = hmac.compare_digest(_link(pv, payload, keyed=True), d["hash"])
        if ok:
            keyed_seen = True
        elif not keyed_seen and _link(pv, payload, keyed=False) == d["hash"]:
            ok = True; unkeyed += 1
        if not ok or pv != prev_hash:
            return {"ok": False, "checked": checked, "legacy": legacy, "unkeyed": unkeyed,
                    "broken_at": d["id"], "broken_ts": d["ts"], "total": len(rows), "reason": "link"}
        prev_hash = d["hash"]; checked += 1
    head = audit_head()
    if head:
        if head.get("hash") != prev_hash or head.get("count") != len(rows) \
                or not hmac.compare_digest(_head_sig(head.get("hash") or "", int(head.get("count") or 0)), head.get("sig") or ""):
            return {"ok": False, "checked": checked, "legacy": legacy, "unkeyed": unkeyed,
                    "broken_at": "head", "broken_ts": head.get("ts"), "total": len(rows), "reason": "head",
                    "head": head}
    return {"ok": True, "checked": checked, "legacy": legacy, "unkeyed": unkeyed, "broken_at": None,
            "total": len(rows), "head": head}

def audit_for_run(run_id):
    c = _conn(); rows = c.execute("SELECT * FROM audit WHERE run_id=? ORDER BY ts", (run_id,)).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r); d["detail"] = json.loads(d["detail"]) if d["detail"] else None; out.append(d)
    return out

def audit_all(limit=200):
    c = _conn(); rows = c.execute("SELECT * FROM audit ORDER BY ts DESC LIMIT ?", (limit,)).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r); d["detail"] = json.loads(d["detail"]) if d["detail"] else None; out.append(d)
    return out

def cost_by_agent(iso_prefix=None):
    """Model spend per agent id, all time or for audit rows whose ts starts with iso_prefix."""
    c = _conn()
    if iso_prefix:
        rows = c.execute("SELECT agent_id, detail FROM audit WHERE kind='model_call' AND ts LIKE ?", (iso_prefix + "%",)).fetchall()
    else:
        rows = c.execute("SELECT agent_id, detail FROM audit WHERE kind='model_call'").fetchall()
    c.close()
    out = {}
    for r in rows:
        try:
            out[r["agent_id"]] = out.get(r["agent_id"], 0.0) + ((json.loads(r["detail"]) or {}).get("cost", 0) or 0)
        except Exception:
            pass
    return {k: round(v, 6) for k, v in out.items()}

def runs_per_day(days=14, owner=None):
    """Top-level conversations started per UTC day for the last `days` days, oldest first,
    as [(YYYY-MM-DD, n)]; days with none are included as 0."""
    import datetime as _dt
    today = _dt.datetime.now(_dt.timezone.utc).date()
    start = (today - _dt.timedelta(days=days - 1)).isoformat()
    c = _conn()
    q = ("SELECT substr(created_at,1,10) AS d, COUNT(*) AS n FROM runs WHERE created_at >= ? "
         "AND (parent_run_id IS NULL OR parent_run_id='') AND (eval_run_id IS NULL OR eval_run_id='')")
    args = [start]
    if owner is not None:
        q += " AND owner=?"; args.append(owner)
    rows = c.execute(q + " GROUP BY d", args).fetchall(); c.close()
    got = {r["d"]: r["n"] for r in rows}
    return [((today - _dt.timedelta(days=i)).isoformat(), got.get((today - _dt.timedelta(days=i)).isoformat(), 0))
            for i in range(days - 1, -1, -1)]

def recent_runs_by_agent(agent_ids, per_agent=5):
    """The latest top-level conversations of each agent, newest first."""
    if not agent_ids: return {}
    c = _conn()
    q = ("SELECT * FROM runs WHERE agent_id IN (%s) AND (parent_run_id IS NULL OR parent_run_id='') "
         "AND (eval_run_id IS NULL OR eval_run_id='') ORDER BY created_at DESC" % ",".join("?" * len(agent_ids)))
    rows = c.execute(q, tuple(agent_ids)).fetchall(); c.close()
    out = {}
    for r in rows:
        lst = out.setdefault(r["agent_id"], [])
        if len(lst) < per_agent:
            lst.append(dict(r))
    return out

def run_counts_by_agent(since=None):
    """(runs, last activity, running-or-waiting) per agent id, top-level runs only."""
    c = _conn()
    q = """SELECT agent_id, COUNT(*) AS n, MAX(updated_at) AS last,
                  SUM(CASE WHEN status IN ('running','awaiting_approval') THEN 1 ELSE 0 END) AS active
           FROM runs WHERE (parent_run_id IS NULL OR parent_run_id='') AND (eval_run_id IS NULL OR eval_run_id='')"""
    args = []
    if since:
        q += " AND created_at >= ?"; args.append(since)
    rows = c.execute(q + " GROUP BY agent_id", args).fetchall()
    c.close()
    return {r["agent_id"]: {"runs": r["n"], "last": r["last"], "active": r["active"] or 0} for r in rows}

def cost_since(iso_prefix):
    """Total model-call cost across ALL runs whose audit ts starts with iso_prefix
    (e.g. '2026-08-31' for today, UTC). Powers the global daily spend cap."""
    c = _conn()
    rows = c.execute("SELECT detail FROM audit WHERE kind='model_call' AND ts LIKE ?",
                     (iso_prefix + "%",)).fetchall()
    c.close()
    total = 0.0
    for r in rows:
        try:
            total += (json.loads(r["detail"]) or {}).get("cost", 0) or 0
        except Exception:
            pass
    return round(total, 6)

# ---- approvals ----
def create_approval(run_id, agent_id, skill, risk, arguments):
    c = _conn(); apid = _id("ap")
    c.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?)",
              (apid, run_id, agent_id, skill, risk, json.dumps(arguments),
               "pending", now(), None, None))
    c.commit(); c.close(); return apid

def get_approval(apid):
    c = _conn(); r = c.execute("SELECT * FROM approvals WHERE id=?", (apid,)).fetchone(); c.close()
    if not r: return None
    d = dict(r); d["arguments"] = json.loads(d["arguments"] or "{}"); return d

def decide_approval(apid, status, by="operator"):
    """Record a human decision. Only a pending approval can be decided, and exactly once;
    the decision itself goes on the hash-chained audit log. Returns the approval row, or
    None if it was not pending (already decided, or unknown)."""
    c = _conn()
    cur = c.execute("UPDATE approvals SET status=?, decided_at=?, decided_by=? WHERE id=? AND status='pending'",
                    (status, now(), by, apid))
    c.commit(); c.close()
    if cur.rowcount != 1:
        return None
    ap = get_approval(apid)
    audit(ap["run_id"], ap["agent_id"], "approval_decided", skill=ap["skill"], risk=ap["risk"],
          detail={"approval": apid, "decision": status, "by": by,
                  "input": (ap.get("arguments") or {}).get("input")})
    return ap

def pending_approvals(owner=None):
    c = _conn()
    if owner is None:
        rows = c.execute("SELECT * FROM approvals WHERE status='pending' ORDER BY created_at").fetchall()
    else:
        ids = owned_agent_ids(owner)
        if not ids:
            c.close(); return []
        q = ("SELECT * FROM approvals WHERE status='pending' AND agent_id IN (%s) ORDER BY created_at"
             % ",".join("?" * len(ids)))
        rows = c.execute(q, tuple(ids)).fetchall()
    c.close()
    out = []
    for r in rows:
        d = dict(r); d["arguments"] = json.loads(d["arguments"] or "{}"); out.append(d)
    return out

def approvals_for_run(run_id):
    c = _conn(); rows = c.execute("SELECT * FROM approvals WHERE run_id=? ORDER BY created_at", (run_id,)).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r); d["arguments"] = json.loads(d["arguments"] or "{}"); out.append(d)
    return out

# ---- connections (enabled external MCP servers) ----
def conn_key(cid, owner=None):
    """Row id for a connection. Shared connections use the catalog id; a personal one is
    the catalog id plus a short hash of the owner, so two people can each connect Gmail."""
    if not owner:
        return cid
    return cid + "~" + hashlib.sha1(owner.lower().encode()).hexdigest()[:8]

def enable_connection(cid, transport, command=None, url=None, token=None, owner=None,
                      connected_by=None, credential=None, identity=None):
    import vault
    key = conn_key(cid, owner)
    c = _conn()
    c.execute("INSERT OR REPLACE INTO connections(id,transport,command,url,token,enabled,created_at,owner,catalog_id,connected_by,credential,identity) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              (key, transport, command, url, vault.encrypt(token), 1, now(), owner or "", cid,
               connected_by or "", credential or ("none" if not token else "api_key"), identity or ""))
    c.commit(); c.close()
    return key

def reown_connection(old_key, new_key, owner):
    c = _conn()
    c.execute("DELETE FROM connections WHERE id=? AND id<>?", (new_key, old_key))
    c.execute("UPDATE connections SET id=?, owner=?, connected_by=COALESCE(NULLIF(connected_by,''),?) WHERE id=?", (new_key, owner, owner, old_key))
    c.commit(); c.close()

def update_connection_identity(cid, identity):
    c = _conn(); c.execute("UPDATE connections SET identity=? WHERE id=?", (identity, cid)); c.commit(); c.close()

def update_connection_token(cid, token):
    import vault
    c = _conn(); c.execute("UPDATE connections SET token=? WHERE id=?", (vault.encrypt(token), cid)); c.commit(); c.close()

def get_connection(cid):
    import vault
    c = _conn(); r = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone(); c.close()
    if not r: return None
    d = dict(r); d["token"] = vault.decrypt(d["token"]); return d

def disable_connection(cid):
    c = _conn(); c.execute("DELETE FROM connections WHERE id=?", (cid,)); c.commit(); c.close()

def enabled_connections(owner=None):
    """All enabled connections (the manager starts every one). With owner given: the
    shared ones plus that person's personal ones, which is what they may see and use."""
    import vault
    c = _conn(); rows = c.execute("SELECT * FROM connections WHERE enabled=1").fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r)
        own = d.get("owner") or ""
        if owner is not None and own and own != owner:
            continue
        tok = vault.decrypt(d["token"])
        cred = d.get("credential") or ""
        if not cred:   # rows from before this was recorded: infer from the stored token
            cred = "signin" if (tok or "").lstrip().startswith("{") else ("api_key" if tok else "none")
        out.append({"id": d["id"], "transport": d["transport"], "command": d["command"],
                    "url": d["url"], "token": tok,
                    "owner": own, "catalog_id": d.get("catalog_id") or d["id"],
                    "connected_by": d.get("connected_by") or "", "credential": cred,
                    "identity": d.get("identity") or ""})
    return out

# ---- settings (admin-set values that override environment defaults) ----
def get_setting(key, default=None):
    import vault
    c = _conn(); r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone(); c.close()
    return vault.decrypt(r["value"]) if r and r["value"] is not None else default

def set_setting(key, value):
    import vault
    c = _conn()
    if value is None or value == "":
        c.execute("DELETE FROM settings WHERE key=?", (key,))
    else:
        c.execute("INSERT OR REPLACE INTO settings VALUES(?,?,?)", (key, vault.encrypt(value), now()))
    c.commit(); c.close()

def is_enabled(cid):
    c = _conn(); r = c.execute("SELECT 1 FROM connections WHERE id=? AND enabled=1", (cid,)).fetchone(); c.close()
    return bool(r)

# ---- tool risk overrides ----
def set_override(model_key, risk):
    c = _conn(); c.execute("INSERT OR REPLACE INTO tool_overrides VALUES(?,?)", (model_key, risk)); c.commit(); c.close()

def get_override(model_key):
    c = _conn(); r = c.execute("SELECT risk FROM tool_overrides WHERE model_key=?", (model_key,)).fetchone(); c.close()
    return r["risk"] if r else None

def all_overrides():
    c = _conn(); rows = c.execute("SELECT * FROM tool_overrides").fetchall(); c.close()
    return {r["model_key"]: r["risk"] for r in rows}

def approval_counts():
    c = _conn(); rows = c.execute("SELECT status, COUNT(*) n FROM approvals GROUP BY status").fetchall(); c.close()
    return {r["status"]: r["n"] for r in rows}

# ---- policies ----
def create_policy(name, effect, agent_id="*", tool="*", field="", op="", value="", priority=100):
    c = _conn(); pid = _id("pol")
    c.execute("INSERT INTO policies VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (pid, name, int(priority), agent_id or "*", tool or "*",
               field or "", op or "", value or "", effect, 1, now()))
    c.commit(); c.close(); return pid

def list_policies(enabled_only=False):
    c = _conn()
    q = "SELECT * FROM policies"
    if enabled_only:
        q += " WHERE enabled=1"
    q += " ORDER BY priority ASC, created_at ASC"
    rows = c.execute(q).fetchall(); c.close()
    out = []
    for r in rows:
        d = dict(r)
        a = get_agent(d["agent_id"]) if d["agent_id"] not in ("*", "", None) else None
        d["agent_name"] = a["name"] if a else None
        out.append(d)
    return out

def get_policy(pid):
    c = _conn(); r = c.execute("SELECT * FROM policies WHERE id=?", (pid,)).fetchone(); c.close()
    return dict(r) if r else None

def toggle_policy(pid, enabled):
    c = _conn(); c.execute("UPDATE policies SET enabled=? WHERE id=?", (1 if enabled else 0, pid))
    c.commit(); c.close()

def delete_policy(pid):
    c = _conn(); c.execute("DELETE FROM policies WHERE id=?", (pid,)); c.commit(); c.close()

# ---- discovered (custom) MCP servers ----
def add_custom_server(sid, name, category, transport, url="", command="", description="", repo=""):
    c = _conn()
    c.execute("INSERT OR REPLACE INTO custom_servers VALUES(?,?,?,?,?,?,?,?,?)",
              (sid, name, category or "Discovered", transport, url or "", command or "",
               description or "", repo or "", now()))
    c.commit(); c.close(); return sid

def list_custom_servers():
    c = _conn(); rows = c.execute("SELECT * FROM custom_servers ORDER BY created_at DESC").fetchall(); c.close()
    return [dict(r) for r in rows]

def get_custom_server(sid):
    c = _conn(); r = c.execute("SELECT * FROM custom_servers WHERE id=?", (sid,)).fetchone(); c.close()
    return dict(r) if r else None

def delete_custom_server(sid):
    c = _conn(); c.execute("DELETE FROM custom_servers WHERE id=?", (sid,)); c.commit(); c.close()

def delete_orphan_agents():
    """Delete agents with no owner (created before per-user isolation existed). Their runs
    and pending approvals go too; the hash-chained audit trail is preserved."""
    c = _conn()
    ids = [r["id"] for r in c.execute("SELECT id FROM agents WHERE owner IS NULL OR owner=''").fetchall()]
    for aid in ids:
        c.execute("DELETE FROM approvals WHERE agent_id=? AND status='pending'", (aid,))
        c.execute("DELETE FROM runs WHERE agent_id=?", (aid,))
        c.execute("DELETE FROM agents WHERE id=?", (aid,))
    c.commit(); c.close()
    return len(ids)

# ---- evals ----
def _rows(c, q, args=()):
    rows = c.execute(q, args).fetchall()
    return [dict(r) for r in rows]

def create_suite(agent_id, owner, name):
    c = _conn(); sid = _id("es")
    c.execute("INSERT INTO eval_suites VALUES(?,?,?,?,?)", (sid, agent_id, owner or "", name, now()))
    c.commit(); c.close(); return sid

def get_suite(sid):
    c = _conn(); r = c.execute("SELECT * FROM eval_suites WHERE id=?", (sid,)).fetchone(); c.close()
    return dict(r) if r else None

def list_suites(owner=None, agent_id=None):
    c = _conn(); q = "SELECT * FROM eval_suites"; w = []; a = []
    if owner is not None: w.append("owner=?"); a.append(owner)
    if agent_id: w.append("agent_id=?"); a.append(agent_id)
    if w: q += " WHERE " + " AND ".join(w)
    out = _rows(c, q + " ORDER BY created_at DESC", tuple(a)); c.close(); return out

def delete_suite(sid):
    c = _conn()
    for t in ("eval_cases", "eval_checks"):
        c.execute("DELETE FROM %s WHERE suite_id=?" % t, (sid,))
    for er in c.execute("SELECT id FROM eval_runs WHERE suite_id=?", (sid,)).fetchall():
        c.execute("DELETE FROM eval_results WHERE eval_run_id=?", (er["id"],))
    c.execute("DELETE FROM eval_runs WHERE suite_id=?", (sid,))
    c.execute("DELETE FROM eval_suites WHERE id=?", (sid,))
    c.commit(); c.close()

def add_case(suite_id, text, expected="", source_run_id=None):
    c = _conn(); cid = _id("ec")
    c.execute("INSERT INTO eval_cases VALUES(?,?,?,?,?,?)", (cid, suite_id, text, expected or "", source_run_id, now()))
    c.commit(); c.close(); return cid

def delete_case(cid, suite_id=None):
    """Delete a case; with suite_id, only if it belongs to that suite. Returns rows removed."""
    c = _conn()
    cur = c.execute("DELETE FROM eval_cases WHERE id=? AND (? IS NULL OR suite_id=?)", (cid, suite_id, suite_id))
    c.commit(); c.close(); return cur.rowcount

def list_cases(suite_id):
    c = _conn(); out = _rows(c, "SELECT * FROM eval_cases WHERE suite_id=? ORDER BY created_at", (suite_id,)); c.close(); return out

def add_check(suite_id, kind, name, config):
    c = _conn(); kid = _id("ek")
    c.execute("INSERT INTO eval_checks VALUES(?,?,?,?,?,?)", (kid, suite_id, kind, name, json.dumps(config or {}), now()))
    c.commit(); c.close(); return kid

def delete_check(kid, suite_id=None):
    c = _conn()
    cur = c.execute("DELETE FROM eval_checks WHERE id=? AND (? IS NULL OR suite_id=?)", (kid, suite_id, suite_id))
    c.commit(); c.close(); return cur.rowcount

def list_checks(suite_id):
    c = _conn(); rows = _rows(c, "SELECT * FROM eval_checks WHERE suite_id=? ORDER BY created_at", (suite_id,)); c.close()
    for r in rows: r["config"] = json.loads(r["config"] or "{}")
    return rows

def get_check(kid):
    c = _conn(); r = c.execute("SELECT * FROM eval_checks WHERE id=?", (kid,)).fetchone(); c.close()
    if not r: return None
    d = dict(r); d["config"] = json.loads(d["config"] or "{}"); return d

def create_eval_run(suite_id, label, snapshot):
    c = _conn(); erid = _id("ev")
    c.execute("INSERT INTO eval_runs VALUES(?,?,?,?,?,?,?,?)",
              (erid, suite_id, label or "", json.dumps(snapshot), "running", None, now(), None))
    c.commit(); c.close(); return erid

def finish_eval_run(erid, summary, status="done"):
    c = _conn(); c.execute("UPDATE eval_runs SET status=?, summary=?, finished_at=? WHERE id=?",
                           (status, json.dumps(summary), now(), erid)); c.commit(); c.close()

def get_eval_run(erid):
    c = _conn(); r = c.execute("SELECT * FROM eval_runs WHERE id=?", (erid,)).fetchone(); c.close()
    if not r: return None
    d = dict(r); d["snapshot"] = json.loads(d["snapshot"] or "{}"); d["summary"] = json.loads(d["summary"] or "null"); return d

def list_eval_runs(suite_id, limit=50):
    c = _conn(); rows = _rows(c, "SELECT * FROM eval_runs WHERE suite_id=? ORDER BY created_at DESC LIMIT ?", (suite_id, limit)); c.close()
    for d in rows:
        d["snapshot"] = json.loads(d["snapshot"] or "{}"); d["summary"] = json.loads(d["summary"] or "null")
    return rows

def add_result(erid, case_id, run_id, check_id, passed, detail):
    c = _conn(); rid = _id("er")
    c.execute("INSERT INTO eval_results VALUES(?,?,?,?,?,?,?,?,?)",
              (rid, erid, case_id, run_id, check_id, (None if passed is None else (1 if passed else 0)),
               json.dumps(detail) if detail is not None else None, None, now()))
    c.commit(); c.close(); return rid

def label_result(rid, label):
    c = _conn(); c.execute("UPDATE eval_results SET human_label=? WHERE id=?", (label or None, rid)); c.commit(); c.close()

def list_results(erid):
    c = _conn(); rows = _rows(c, "SELECT * FROM eval_results WHERE eval_run_id=? ORDER BY created_at", (erid,)); c.close()
    for r in rows: r["detail"] = json.loads(r["detail"]) if r["detail"] else None
    return rows

def get_result(rid):
    c = _conn(); r = c.execute("SELECT * FROM eval_results WHERE id=?", (rid,)).fetchone(); c.close()
    return dict(r) if r else None

# ---- annotations (error analysis + explicit feedback) ----
def annotate(run_id, agent_id, owner, verdict, category, note):
    c = _conn(); aid = _id("an")
    c.execute("INSERT INTO annotations VALUES(?,?,?,?,?,?,?,?)",
              (aid, run_id, agent_id, owner or "", verdict or "", (category or "").strip(), (note or "").strip(), now()))
    c.commit(); c.close(); return aid

def annotations_for_run(run_id):
    c = _conn(); out = _rows(c, "SELECT * FROM annotations WHERE run_id=? ORDER BY created_at", (run_id,)); c.close(); return out

def list_annotations(owner=None, limit=500):
    c = _conn()
    if owner is None:
        out = _rows(c, "SELECT * FROM annotations ORDER BY created_at DESC LIMIT ?", (limit,))
    else:
        out = _rows(c, "SELECT * FROM annotations WHERE owner=? ORDER BY created_at DESC LIMIT ?", (owner, limit))
    c.close(); return out

def delete_annotation(aid, owner=None):
    c = _conn()
    cur = c.execute("DELETE FROM annotations WHERE id=? AND (? IS NULL OR owner=?)", (aid, owner, owner))
    c.commit(); c.close(); return cur.rowcount

def approval_stats_by_agent(agent_ids):
    """Approved / denied counts per agent: the implicit human-feedback signal."""
    if not agent_ids: return {}
    c = _conn()
    q = "SELECT agent_id, status, COUNT(*) n FROM approvals WHERE agent_id IN (%s) GROUP BY agent_id, status" % ",".join("?" * len(agent_ids))
    rows = c.execute(q, tuple(agent_ids)).fetchall(); c.close()
    out = {}
    for r in rows:
        out.setdefault(r["agent_id"], {})[r["status"]] = r["n"]
    return out
