"""
Schedules: run any agent on its own, at a time of day, on chosen days, in the owner's time zone.

A scheduled run is an ordinary conversation, started with the schedule's task as the user's
message. It goes through the same path as one a user starts: the agent's own grants, the
admin's policies, approvals (a gated call waits in Approvals as usual), budget caps, the audit
log and the error log. Nothing here knows what any agent does.

The loop wakes every SCAN_SECONDS. A firing is claimed in the database before it runs, so it
never runs twice, even with several threads or workers or across a restart. A firing missed
while Warden was down runs late if it is within LATE_LIMIT, and is otherwise skipped and
logged. If the schedule's previous run is still going or waiting on an approval, the new
firing is skipped and logged rather than piling up.
"""
import datetime, os, threading, time
from zoneinfo import ZoneInfo

import store, errlog

SCAN_SECONDS = int(os.environ.get("WARDEN_SCHEDULE_SCAN_SECONDS", "30"))
LATE_LIMIT = datetime.timedelta(hours=int(os.environ.get("WARDEN_SCHEDULE_LATE_HOURS", "6")))
MAX_PER_AGENT = 10

# Whether an owner may still sign in. The app sets this to its own sign-in check, so a schedule
# never runs for a user the admin has removed from the allowed list.
owner_allowed = lambda owner: True
DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

def _utc(dt):
    return dt.astimezone(datetime.timezone.utc).isoformat()

def _parse(ts):
    return datetime.datetime.fromisoformat(ts)

def valid(time_hm, days, tz):
    """None when the schedule is well formed, else what is wrong with it, in a sentence."""
    try:
        h, m = [int(x) for x in (time_hm or "").split(":")]
        assert 0 <= h < 24 and 0 <= m < 60
    except Exception:
        return "Pick a time of day."
    if not days or any(ch not in "0123456" for ch in days):
        return "Pick at least one day."
    try:
        ZoneInfo(tz)
    except Exception:
        return "Unknown time zone: %s." % (tz or "none")
    return None

def next_run(time_hm, days, tz, after):
    """The first moment strictly after `after` (aware datetime) when this schedule fires, in UTC."""
    zone = ZoneInfo(tz)
    h, m = [int(x) for x in time_hm.split(":")]
    local = after.astimezone(zone)
    for i in range(0, 8):
        d = (local + datetime.timedelta(days=i)).date()
        if str(d.weekday()) not in days:
            continue
        cand = datetime.datetime(d.year, d.month, d.day, h, m, tzinfo=zone)
        if cand > after:
            return cand.astimezone(datetime.timezone.utc)
    raise ValueError("no day selected")

def describe(sch):
    days = "".join(sorted(set(sch["days"])))
    when = ("Every day" if days == "0123456" else "Weekdays" if days == "01234" else
            "Weekends" if days == "56" else ", ".join(DAY_NAMES[int(c)] for c in days))
    return "%s at %s (%s)" % (when, sch["time_hm"], sch["tz"])

def next_local(sch):
    """The next run in the schedule's own time zone, e.g. 'Tue Dec 29, 07:30'."""
    try:
        t = _parse(sch["next_run_at"]).astimezone(ZoneInfo(sch["tz"]))
        return "%s %s %d, %s" % (DAY_NAMES[t.weekday()], t.strftime("%b"), t.day, t.strftime("%H:%M"))
    except Exception:
        return sch.get("next_run_at") or ""

def create(agent_id, owner, task, time_hm, days, tz):
    days = "".join(sorted(set(days or "")))
    why = valid(time_hm, days, tz)
    if why:
        raise ValueError(why)
    task = (task or "").strip()
    if not task:
        raise ValueError("Say what the agent should do each time.")
    if len(store.list_schedules(agent_id=agent_id)) >= MAX_PER_AGENT:
        raise ValueError("An agent can have up to %d schedules." % MAX_PER_AGENT)
    nxt = next_run(time_hm, days, tz, datetime.datetime.now(datetime.timezone.utc))
    return store.create_schedule(agent_id, owner, task[:1500], time_hm, days, tz, _utc(nxt))

def set_enabled(sch, on):
    fields = {"enabled": 1 if on else 0}
    if on:     # resuming never runs the firings missed while paused
        fields["next_run_at"] = _utc(next_run(sch["time_hm"], sch["days"], sch["tz"],
                                              datetime.datetime.now(datetime.timezone.utc)))
    store.update_schedule(sch["id"], **fields)

def _skip(sch, note, level="warning"):
    store.update_schedule(sch["id"], last_note=note)
    errlog.record("schedule", "%s: %s" % (describe(sch), note), owner=sch["owner"],
                  context={"schedule": sch["id"], "agent": sch["agent_id"]}, level=level)

def tick(now=None, start=None):
    """Fire every due schedule once. Returns the ids of the runs started. `start(rid)` runs a
    conversation; by default on a background thread."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    started = []
    for sch in store.due_schedules(_utc(now)):
        try:
            nxt = next_run(sch["time_hm"], sch["days"], sch["tz"], now)
            if not store.claim_schedule(sch["id"], sch["next_run_at"], _utc(nxt)):
                continue                                   # someone else fired it
            rid = _fire(sch, now, start)
            if rid:
                started.append(rid)
        except Exception as ex:
            errlog.record("schedule", "A schedule could not run: %s" % ex, owner=sch.get("owner") or "",
                          context={"schedule": sch.get("id"), "agent": sch.get("agent_id")}, exc=ex)
    return started

def _fire(sch, now, start):
    agent = store.get_agent(sch["agent_id"])
    if not agent or (agent.get("owner") or "") != (sch["owner"] or ""):
        store.update_schedule(sch["id"], enabled=0)
        _skip(sch, "the agent no longer exists or changed owner, so the schedule was paused", level="error")
        return None
    if not owner_allowed(sch["owner"] or ""):
        store.update_schedule(sch["id"], enabled=0)
        _skip(sch, "the owner is no longer allowed to sign in, so the schedule was paused", level="error")
        return None
    due = _parse(sch["next_run_at"])
    if now - due > LATE_LIMIT:
        _skip(sch, "missed at %s while Warden was down; skipped (more than %d hours late)"
                   % (sch["next_run_at"][:16].replace("T", " ") + " UTC", LATE_LIMIT.total_seconds() // 3600))
        return None
    prev = store.get_run(sch["last_run_id"]) if sch.get("last_run_id") else None
    if prev and prev["status"] in ("running", "awaiting_approval"):
        _skip(sch, "the previous scheduled run (%s) is still %s, so this one was skipped"
                   % (prev["id"], "waiting on an approval" if prev["status"] == "awaiting_approval" else "running"))
        return None
    rid = store.create_run(sch["agent_id"], sch["task"])
    store.audit(rid, sch["agent_id"], "scheduled", detail={"schedule": sch["id"], "text": "Started by a schedule: %s" % describe(sch)})
    store.update_schedule(sch["id"], last_run_at=_utc(now), last_run_id=rid, last_note="")
    (start or _start_bg)(rid)
    return rid

def _start_bg(rid):
    import agent_runtime as rt
    def work():
        try:
            rt.advance(rid)
        except Exception as ex:
            r = store.get_run(rid) or {}
            store.audit(rid, r.get("agent_id"), "error", detail={"text": "The scheduled run stopped: %s" % str(ex)[:200]}, exc=ex)
            store.update_run(rid, status="error")
    threading.Thread(target=work, daemon=True, name="warden-scheduled-" + rid).start()

_started = False
_lock = threading.Lock()

def start():
    """Run the loop on a daemon thread, once per process."""
    global _started
    with _lock:
        if _started:
            return
        _started = True
    def loop():
        while True:
            time.sleep(SCAN_SECONDS)
            try:
                tick()
            except Exception as ex:
                errlog.record("schedule", "The scheduler loop failed: %s" % ex, exc=ex)
    threading.Thread(target=loop, daemon=True, name="warden-scheduler").start()
