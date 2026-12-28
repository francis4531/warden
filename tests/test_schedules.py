"""Schedules run any agent on its own. A scheduled run is an ordinary conversation: the
agent's own grants, the admin's policies, approvals and logs all apply, and nothing in the
scheduler knows what the agent does."""
import datetime
from conftest import login, ADMIN, K

UTC = datetime.timezone.utc


def _due(store, sid, when):
    store.update_schedule(sid, next_run_at=when.isoformat())


def test_next_run_follows_the_owners_clock_across_daylight_saving(warden):
    import scheduler
    tz = "America/Los_Angeles"
    # Friday 2027-03-12 09:00 PST: the next weekday 08:00 is Monday, after the clocks moved forward
    after = datetime.datetime(2027, 3, 12, 17, 0, tzinfo=UTC)
    n = scheduler.next_run("08:00", "01234", tz, after)
    assert n == datetime.datetime(2027, 3, 15, 15, 0, tzinfo=UTC)          # 08:00 PDT
    n2 = scheduler.next_run("08:00", "01234", tz, datetime.datetime(2027, 3, 12, 15, 0, tzinfo=UTC))
    assert n2 == datetime.datetime(2027, 3, 12, 16, 0, tzinfo=UTC)         # same day, 08:00 PST
    assert scheduler.describe({"days": "01234", "time_hm": "08:00", "tz": tz}) == "Weekdays at 08:00 (America/Los_Angeles)"


def test_a_due_schedule_runs_once_as_an_ordinary_conversation(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S1", "x", rt.MODEL_DEFAULT, [K("lookup_customer")], owner="s1@x.com")
    sid = scheduler.create(aid, "s1@x.com", "Look up customer AC-1001", "08:00", "0123456", "UTC")
    now = datetime.datetime.now(UTC)
    _due(store, sid, now - datetime.timedelta(minutes=1))
    started = scheduler.tick(now, start=rt.advance)
    assert len(started) == 1
    run = store.get_run(started[0])
    assert run["input"] == "Look up customer AC-1001" and run["owner"] == "s1@x.com" and run["status"] == "done"
    kinds = [e["kind"] for e in store.audit_for_run(run["id"])]
    assert kinds[0] == "scheduled" and "tool_result" in kinds and "final" in kinds
    sch = store.get_schedule(sid)
    assert sch["last_run_id"] == run["id"] and sch["next_run_at"] > now.isoformat()
    assert scheduler.tick(now, start=rt.advance) == [], "a firing runs once"


def test_a_firing_is_claimed_before_it_runs(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S2", "x", rt.MODEL_DEFAULT, [], owner="s2@x.com")
    sid = scheduler.create(aid, "s2@x.com", "hello", "08:00", "0123456", "UTC")
    old = store.get_schedule(sid)["next_run_at"]
    assert store.claim_schedule(sid, old, "2099-01-01T00:00:00+00:00")
    assert not store.claim_schedule(sid, old, "2099-01-02T00:00:00+00:00"), "a second claimant loses"


def test_policies_and_approvals_apply_to_scheduled_runs(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S3", "x", rt.MODEL_DEFAULT, [K("lookup_customer")], owner="s3@x.com")
    pid = store.create_policy("no lookups for S3", "deny", agent_id=aid, tool="lookup_customer")
    try:
        sid = scheduler.create(aid, "s3@x.com", "Look up customer AC-1001", "08:00", "0123456", "UTC")
        now = datetime.datetime.now(UTC)
        _due(store, sid, now - datetime.timedelta(minutes=1))
        rid = scheduler.tick(now, start=rt.advance)[0]
        kinds = [e["kind"] for e in store.audit_for_run(rid)]
        assert "policy_denied" in kinds and "tool_result" not in kinds
    finally:
        store.delete_policy(pid)


def test_a_run_still_waiting_on_approval_is_not_piled_on(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S4", "x", rt.MODEL_DEFAULT, [], owner="s4@x.com")
    sid = scheduler.create(aid, "s4@x.com", "hello", "08:00", "0123456", "UTC")
    prev = store.create_run(aid, "hello")
    store.update_run(prev, status="awaiting_approval")
    store.update_schedule(sid, last_run_id=prev)
    now = datetime.datetime.now(UTC)
    _due(store, sid, now - datetime.timedelta(minutes=1))
    assert scheduler.tick(now, start=rt.advance) == []
    assert "waiting on an approval" in store.get_schedule(sid)["last_note"]
    e = store.list_errors(owner="s4@x.com", area="schedule")[0]
    assert "skipped" in e["message"]


def test_a_firing_missed_long_ago_is_skipped_and_logged(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S5", "x", rt.MODEL_DEFAULT, [], owner="s5@x.com")
    sid = scheduler.create(aid, "s5@x.com", "hello", "08:00", "0123456", "UTC")
    now = datetime.datetime.now(UTC)
    _due(store, sid, now - datetime.timedelta(hours=9))
    assert scheduler.tick(now, start=rt.advance) == []
    assert "while Warden was down" in store.list_errors(owner="s5@x.com", area="schedule")[0]["message"]
    assert store.get_schedule(sid)["next_run_at"] > now.isoformat(), "the next firing is still on"


def test_a_firing_a_little_late_still_runs(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S6", "x", rt.MODEL_DEFAULT, [], owner="s6@x.com")
    sid = scheduler.create(aid, "s6@x.com", "hello", "08:00", "0123456", "UTC")
    now = datetime.datetime.now(UTC)
    _due(store, sid, now - datetime.timedelta(hours=2))
    assert len(scheduler.tick(now, start=rt.advance)) == 1


def test_deleting_an_agent_deletes_its_schedules(warden):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S7", "x", rt.MODEL_DEFAULT, [], owner="s7@x.com")
    scheduler.create(aid, "s7@x.com", "hello", "08:00", "01234", "UTC")
    store.delete_agent(aid)
    assert store.list_schedules(agent_id=aid) == []


def test_bad_schedules_are_refused_with_a_reason(warden):
    import scheduler, pytest
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S8", "x", rt.MODEL_DEFAULT, [], owner="s8@x.com")
    for args, why in [(("hello", "25:00", "01234", "UTC"), "time"), (("hello", "08:00", "", "UTC"), "day"),
                      (("hello", "08:00", "01234", "Mars/Olympus"), "time zone"), (("  ", "08:00", "01234", "UTC"), "Say what")]:
        with pytest.raises(ValueError) as ei:
            scheduler.create(aid, "s8@x.com", *args)
        assert why in str(ei.value)


def test_only_the_owner_manages_a_schedule(client, warden):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S9", "x", rt.MODEL_DEFAULT, [], owner="s9@x.com")
    login(client, "s9@x.com")
    client.post("/agent/%s/schedules" % aid, data={"task": "Summarize my day", "time": "07:30",
                                                   "days": ["0", "1", "2", "3", "4"], "tz": "Europe/London"})
    sch = store.list_schedules(agent_id=aid)[0]
    assert sch["tz"] == "Europe/London" and sch["days"] == "01234" and sch["owner"] == "s9@x.com"
    assert "Weekdays at 07:30 (Europe/London)" in client.get("/agent/" + aid).get_data(as_text=True)
    r = client.post("/agent/%s/schedules" % aid, data={"task": "x", "time": "07:30", "tz": "UTC"})
    assert "schedule_error" not in r.headers["Location"], "the reason travels in the session, not the link"
    assert "Pick at least one day." in client.get("/agent/" + aid).get_data(as_text=True)
    assert "Pick at least one day." not in client.get("/agent/" + aid).get_data(as_text=True), "shown once"
    forged = client.get("/agent/%s?schedule_error=Re-enter+your+password+at+evil.example" % aid).get_data(as_text=True)
    assert "evil.example" not in forged, "a link cannot put words on the page"
    login(client, "s9-other@x.com")
    assert client.post("/schedules/%s/toggle" % sch["id"]).status_code == 404
    assert client.post("/schedules/%s/delete" % sch["id"]).status_code == 404
    assert client.post("/agent/%s/schedules" % aid, data={"task": "x", "time": "07:30", "days": ["0"], "tz": "UTC"}).status_code == 404
    login(client, ADMIN, hat="admin")
    page = client.get("/agent/" + aid).get_data(as_text=True)
    assert "Summarize my day" in page and "Add schedule" not in page, "the admin sees it, read-only"
    login(client, "s9@x.com")
    client.post("/schedules/%s/toggle" % sch["id"])
    assert store.get_schedule(sch["id"])["enabled"] == 0
    client.post("/schedules/%s/toggle" % sch["id"])
    assert store.get_schedule(sch["id"])["enabled"] == 1
    client.post("/schedules/%s/delete" % sch["id"])
    assert store.get_schedule(sch["id"]) is None


def test_a_schedule_pauses_when_its_owner_is_no_longer_allowed_in(warden, monkeypatch):
    import scheduler
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("S10", "x", rt.MODEL_DEFAULT, [], owner="gone@x.com")
    sid = scheduler.create(aid, "gone@x.com", "hello", "08:00", "0123456", "UTC")
    monkeypatch.setattr(scheduler, "owner_allowed", lambda owner: owner != "gone@x.com")
    now = datetime.datetime.now(UTC)
    _due(store, sid, now - datetime.timedelta(minutes=1))
    assert scheduler.tick(now, start=rt.advance) == []
    assert store.get_schedule(sid)["enabled"] == 0
    assert "no longer allowed to sign in" in store.list_errors(owner="gone@x.com", area="schedule")[0]["message"]


def test_the_app_wires_the_scheduler_to_its_sign_in_check(warden):
    import scheduler
    A = warden["app"]
    if A.AUTH_ON:
        assert scheduler.owner_allowed("someone@x.com") == A._email_allowed("someone@x.com")
