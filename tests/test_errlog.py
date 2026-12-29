"""The error log: every failure is kept, attributed, visible to the right users, and never
holds a secret."""
import json, logging, threading
from conftest import login, ADMIN, K


def _errors(store, **kw):
    return store.list_errors(**kw)


def test_a_refused_google_connection_is_kept_with_googles_own_words(client, warden):
    store = warden["store"]
    me = "el1@x.com"
    login(client, me)
    with client.session_transaction() as s:
        s["conn_oauth"] = {"state": "st1", "cid": "google_gmail", "grant_to": "", "resume": "", "scopes": []}
    client.get("/connections/oauth/google/callback?state=st1&error=access_denied"
               "&error_description=Warden+has+not+completed+the+Google+verification+process")
    e = _errors(store, owner=me)[0]
    assert e["area"] == "connect" and e["context"]["connector"] == "google_gmail"
    assert "access_denied" in e["message"] and "verification process" in e["message"]
    # the user sees it on their Error log; another user does not; the admin does
    assert "verification process" in client.get("/errors").get_data(as_text=True)
    login(client, "el1-other@x.com")
    assert "verification process" not in client.get("/errors").get_data(as_text=True)
    login(client, ADMIN, hat="admin")
    page = client.get("/errors").get_data(as_text=True)
    assert "verification process" in page and me in page


def test_an_expired_connection_sign_in_is_kept(client, warden):
    store = warden["store"]
    login(client, "el2@x.com")
    client.get("/connections/oauth/google/callback?state=nope&code=abc")
    assert _errors(store, owner="el2@x.com")[0]["area"] == "connect"


def test_secrets_never_reach_the_log(warden, caplog):
    import errlog
    store = warden["store"]
    caplog.set_level(logging.WARNING, logger="warden")
    eid = errlog.record("connection", "refresh failed for owner sec@x.com: Bearer ya29.a0AfH6SMBxyz123456 "
                        "body {\"access_token\": \"ya29.secretvalue\", \"error\": \"invalid_grant\"} at "
                        "https://h/cb?code=4/0AbCdEf&state=zz key sk-ant-api03-abcdefghijklmnop",
                        owner="sec@x.com",
                        context={"token": "raw-token", "refresh_token": "1//0gabcdefghijklmnopqrstu",
                                 "client_secret": "GOCSPX-abcdefghijklmnop", "nested": {"password": "hunter2"},
                                 "url": "https://h/x?access_token=abc123"})
    e = [r for r in _errors(store, owner="sec@x.com") if r["id"] == eid][0]
    blob = json.dumps(e)
    for secret in ("ya29.a0AfH6SMBxyz123456", "ya29.secretvalue", "4/0AbCdEf", "sk-ant-api03", "raw-token",
                   "1//0gabcdefghijklmnopqrstu", "GOCSPX-abcdefghijklmnop", "hunter2", "abc123"):
        assert secret not in blob, secret
        assert secret not in caplog.text, secret
    assert "invalid_grant" in e["message"], "the provider's reason is kept"
    assert "sec@x.com" in e["message"] and "sec@x.com" not in caplog.text, "emails stay inside Warden"
    assert eid in caplog.text, "the server log line carries the reference"


def test_a_crashed_page_is_kept_and_the_user_gets_a_reference(client, warden, monkeypatch):
    store, A = warden["store"], warden["app"]
    monkeypatch.setitem(A.app.config, "PROPAGATE_EXCEPTIONS", False)
    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(store, "audit_for_owner", boom)
    login(client, "el4@x.com")
    r = client.get("/audit")
    assert r.status_code == 500
    e = _errors(store, owner="el4@x.com")[0]
    assert e["area"] == "page" and "disk on fire" in e["message"] and "Traceback" in (e["trace"] or "")
    assert e["context"]["path"] == "/audit"
    assert e["id"] in (r.get_json() or {}).get("ref", "")


def test_a_failed_tool_call_is_kept_with_its_conversation(warden, monkeypatch):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("EL5", "x", rt.MODEL_DEFAULT, [K("lookup_customer")], owner="el5@x.com")
    rid = store.create_run(aid, "Look up customer AC-1001")
    script = [{"stop_reason": "tool_use", "usage": {}, "model": "fake",
               "content": [{"type": "tool_use", "id": "t1", "name": K("lookup_customer"), "input": {"account_id": "AC-1001"}}]},
              {"stop_reason": "end_turn", "usage": {}, "model": "fake", "content": [{"type": "text", "text": "sorry"}]}]
    n = {"i": 0}
    def fake(system, messages, tools, model=None, **kw):
        r = script[n["i"]]; n["i"] += 1; return r
    monkeypatch.setattr(rt, "_call_model", fake)
    def raises(key, args):
        raise ConnectionError("Gmail answered 403: insufficient permissions")
    monkeypatch.setattr(rt._cm(), "call_by_key", raises)
    rt.advance(rid)
    e = [x for x in _errors(store, owner="el5@x.com") if x["area"] == "tool"][0]
    assert e["run_id"] == rid and "insufficient permissions" in e["message"]
    assert e["context"]["tool"] == K("lookup_customer") and "AC-1001" not in json.dumps(e), "arguments are not kept"


def test_a_conversation_that_stops_on_an_error_is_kept(warden, monkeypatch):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("EL6", "x", rt.MODEL_DEFAULT, [], owner="el6@x.com")
    rid = store.create_run(aid, "hello")
    def fake(*a, **k):
        raise ValueError("model went away")
    monkeypatch.setattr(rt, "_call_model", fake)
    rt.advance(rid)
    e = [x for x in _errors(store, owner="el6@x.com") if x["area"] == "conversation"][0]
    assert e["run_id"] == rid and "Traceback" in (e["trace"] or "")


def test_a_connection_that_cannot_open_is_kept(warden, monkeypatch):
    store, rt = warden["store"], warden["rt"]
    m = rt._cm()
    async def fails(sid, spec, transport):
        raise RuntimeError("Gmail answered 403: Gmail MCP API has not been used in project 123")
    monkeypatch.setattr(m, "_aopen", fails)
    m.connect_spec({"id": "el7-gmail", "transport": "http", "url": "https://gmailmcp.googleapis.com/mcp/v1?key=AIzaSyAbcdefghijklmnop",
                    "token": "tok", "owner": "el7@x.com", "catalog_id": "google_gmail"})
    e = _errors(store, owner="el7@x.com")[0]
    assert e["area"] == "connection" and "has not been used in project" in e["message"]
    assert e["context"]["host"] == "gmailmcp.googleapis.com" and "AIza" not in json.dumps(e)


def test_a_token_refresh_google_refuses_is_kept(warden, monkeypatch):
    import oauth, errlog
    store = warden["store"]
    def refuse(url, data, headers=None):
        raise oauth.ProviderError(400, "invalid_grant Token has been expired or revoked.", url)
    monkeypatch.setattr(oauth, "_post", refuse)
    tok = json.dumps({"type": "oauth", "provider": "google", "access_token": "a", "refresh_token": "r",
                      "expires_at": 0, "token_endpoint": oauth.GOOGLE_TOKEN, "client_id": "c"})
    try:
        oauth.access_token(tok)
        assert False, "should raise"
    except oauth.ProviderError:
        pass
    e = _errors(store, area="connection")[0]
    assert "invalid_grant" in e["message"] and "expired or revoked" in e["message"]


def test_a_background_thread_crash_is_kept(warden):
    store = warden["store"]
    def crash():
        raise RuntimeError("worker fell over el9")
    t = threading.Thread(target=crash, name="el9-worker"); t.start(); t.join()
    e = _errors(store, area="background")[0]
    assert "worker fell over el9" in e["message"] and "el9-worker" in e["message"]


def test_logging_never_raises(warden, monkeypatch):
    import errlog
    store = warden["store"]
    def broken(*a, **k):
        raise RuntimeError("database locked")
    monkeypatch.setattr(store, "record_error", broken)
    assert errlog.record("page", "something") is None


def test_old_entries_are_pruned(warden, monkeypatch):
    import errlog
    store = warden["store"]
    monkeypatch.setattr(errlog, "KEEP", 5)
    for i in range(12):
        errlog.record("registry", "prune %d" % i, level="warning")
    assert len(store.list_errors(limit=100)) == 5
    assert store.list_errors(limit=1)[0]["message"] == "prune 11"


def test_the_admin_overview_counts_recent_errors(client, warden):
    import errlog
    errlog.record("boot", "overview check el12")
    login(client, ADMIN, hat="admin")
    page = client.get("/app").get_data(as_text=True)
    assert "in the last 24 hours" in page and "Error log" in page


def test_a_challenge_header_is_kept_readable():
    import errlog
    said = errlog.scrub('[Bearer realm="https://accounts.google.com/", error="invalid_token"] Bearer ya29.abcdef')
    assert 'realm="https://accounts.google.com/"' in said and 'error="invalid_token"' in said
    assert "ya29.abcdef" not in said


class _Resp:
    def __init__(self, status, www=""):
        self.status_code = status; self.headers = {"www-authenticate": www}; self.text = ""
    def json(self):
        raise ValueError("no body")

class _HTTPErr(Exception):
    def __init__(self, resp):
        super().__init__("401"); self.response = resp


def test_a_google_401_names_the_client_setting_and_other_providers_are_unchanged(warden):
    import connection_manager as cm
    www = 'Bearer realm="https://accounts.google.com/", error="invalid_token"'
    for cid in ("google_gmail", "google_drive"):
        said = cm._explain(_HTTPErr(_Resp(401, www)), cm.catalog_mod.BY_ID[cid])
        assert "AI-powered agent" in said and "every Google connector" in said
    other = next(e for e in cm.catalog_mod.CATALOG if e.get("provider") != "google")
    assert "AI-powered agent" not in cm._explain(_HTTPErr(_Resp(401)), other)


def test_refused_forms_without_a_session_are_not_kept(client, warden):
    store = warden["store"]
    before = len(store.list_errors(limit=5000, area="page"))
    for _ in range(5):
        client.post("/run", data={"agent_id": "x"})
    assert len(store.list_errors(limit=5000, area="page")) == before, "anyone can send these"
    login(client, "csrf1@x.com", csrf_exempt=False)
    client.post("/run", data={"agent_id": "x"})
    e = store.list_errors(owner="csrf1@x.com", area="page")[0]
    assert "CSRF" in e["message"], "a signed-in user's refused form is kept"


def test_a_sign_in_callback_with_a_made_up_code_is_not_kept(client, warden, monkeypatch):
    import urllib.request
    store = warden["store"]
    def refuse(*a, **k):
        raise urllib.error.URLError("bad code")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    before = len(store.list_errors(limit=5000, area="sign-in"))
    for i in range(3):
        with client.session_transaction() as s:
            s["oauth_state"] = "st%d" % i
        client.get("/auth/google/callback?state=st%d&code=made-up" % i)
    assert len(store.list_errors(limit=5000, area="sign-in")) == before


def test_a_providers_error_text_is_cut_short(warden, monkeypatch):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("EL13", "x", rt.MODEL_DEFAULT, [K("lookup_customer")], owner="el13@x.com")
    rid = store.create_run(aid, "x")
    long = "Invalid query: " + "from:hr@corp subject:salary review " * 40
    rt._log_tool_error(rid, {"id": aid}, K("lookup_customer"), "Gmail", {"error": "provider_error", "message": long}, None)
    e = store.list_errors(owner="el13@x.com", area="tool")[0]
    assert len(e["message"]) < 280 and e["message"].endswith("...")


def test_one_user_cannot_flood_the_shared_log(client, warden, monkeypatch):
    import errlog
    store = warden["store"]
    monkeypatch.setattr(errlog, "PER_USER_HOUR", 5)
    errlog.record("boot", "someone else's real failure fl0")
    login(client, "flood@x.com", csrf_exempt=False)
    for _ in range(20):
        client.post("/run", data={"agent_id": "x"})
    mine = store.list_errors(owner="flood@x.com", limit=100)
    assert len(mine) == 5 and "server log only" in mine[0]["message"]
    assert any(e["message"] == "someone else's real failure fl0" for e in store.list_errors(limit=5000))
    assert errlog.record("connect", "other user still logged", owner="calm@x.com"), "the limit is per user"
