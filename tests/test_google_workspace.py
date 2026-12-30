"""Google Workspace as one card: tick services, one consent page, each service its own
connection. Disconnecting one never revokes the grant the others still use."""
import json, time, urllib.parse
from conftest import login
import catalog

GMAIL, DRIVE = "google_gmail", "google_drive"


def _scopes(cid, level="read"):
    return next(e for e in catalog.CATALOG if e["id"] == cid)["scopes"][level]


def _token(granted):
    return json.dumps({"type": "oauth", "provider": "google", "access_token": "at", "refresh_token": "rt",
                       "expires_at": int(time.time()) + 3600, "token_endpoint": "https://oauth2.googleapis.com/token",
                       "client_id": "x", "client_secret": "y", "scopes": granted, "granted": granted,
                       "obtained_at": int(time.time())})


def test_connections_shows_one_google_card_with_a_box_per_service(client, warden):
    login(client, "gw1@x.com")
    page = client.get("/connections").get_data(as_text=True)
    assert page.count('id="google-workspace"') == 1
    google = [e for e in catalog.CATALOG if e.get("provider") == "google"]
    assert page.count('name="ids"') == len(google)
    assert "Connect your Google account" not in page                   # no per-service cards
    assert page.count("Google hasn&#39;t verified this app") + page.count("Google hasn't verified this app") <= 1


def test_one_sign_in_asks_for_every_ticked_service(client, warden):
    login(client, "gw2@x.com")
    r = client.post("/connections/oauth/start", data={"ids": [GMAIL, DRIVE], "scope": "read"})
    assert r.status_code == 302 and "accounts.google.com" in r.location
    asked = urllib.parse.parse_qs(urllib.parse.urlparse(r.location).query)["scope"][0].split()
    for sc in _scopes(GMAIL) + _scopes(DRIVE):
        assert sc in asked
    with client.session_transaction() as s:
        assert s["conn_oauth"]["cids"] == [GMAIL, DRIVE] and s["conn_oauth"]["level"] == "read"
    # nothing ticked, or something that is not Google, connects nothing
    r = client.post("/connections/oauth/start", data={"ids": ["github"], "scope": "read"})
    assert "Tick+at+least+one" in r.location or "Tick%20at%20least%20one" in r.location


def test_each_service_connects_and_an_unticked_one_is_reported(client, warden, monkeypatch):
    A, store = warden["app"], warden["store"]
    me = "gw3@x.com"
    login(client, me)
    monkeypatch.setattr(A.oauth, "google_exchange", lambda *a, **k: _token(_scopes(GMAIL)))   # Drive left unticked
    monkeypatch.setattr(A.cm(), "connect_spec", lambda spec: {"status": "connected", "tool_count": 3})
    with client.session_transaction() as s:
        s["conn_oauth"] = {"state": "gw", "cid": GMAIL, "cids": [GMAIL, DRIVE], "level": "read",
                           "scopes": _scopes(GMAIL) + _scopes(DRIVE), "grant_to": "", "resume": "", "personal": True}
    r = client.get("/connections/oauth/google/callback?state=gw&code=abc")
    assert store.get_connection(store.conn_key(GMAIL, me))["enabled"]
    drive = store.get_connection(store.conn_key(DRIVE, me))
    assert not drive or not drive["enabled"]
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.location).query)
    assert q["connected"] == [GMAIL] and "Google Drive" in q["oauth_error"][0] and "unticked" in q["oauth_error"][0]
    assert any("Google Drive" in e["message"] for e in store.list_errors(owner=me))


def test_disconnecting_one_google_service_keeps_the_others_working(client, warden, monkeypatch):
    A, store = warden["app"], warden["store"]
    me = "gw4@x.com"
    login(client, me)
    for cid in (GMAIL, DRIVE):
        store.enable_connection(cid, "http", url="https://x", token=_token(_scopes(cid)), owner=me,
                                connected_by=me, credential="signin", identity="")
    revoked = []
    monkeypatch.setattr(A.oauth, "revoke", lambda tok: revoked.append(tok) or True)
    client.post("/connections/disable", data={"id": store.conn_key(GMAIL, me)})
    assert revoked == []                                     # Drive still needs the grant
    client.post("/connections/disable", data={"id": store.conn_key(DRIVE, me)})
    assert len(revoked) == 1                                 # the last one goes, Google forgets it
