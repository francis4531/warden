"""Activity: the audit log in plain sentences, the shorter user menu, the lighter Home, and
the conversation page's collapsed steps. Sentences come from the entry kind, the agent's
name and the tool's name, so any agent and any tool read the same way."""
import activity
from conftest import login, ADMIN, K


def test_every_kind_reads_as_a_sentence_for_any_tool():
    names = {"a1": "Invoice Bot"}
    say = lambda kind, **kw: activity.describe({"kind": kind, "agent_id": "a1", **kw}, names)
    assert say("tool_result", skill="acme__send_invoice", detail={"result": {"ok": 1}})["text"] == "Invoice Bot used send invoice"
    bad = say("tool_result", skill="acme__send_invoice", detail={"result": {"error": "quota", "message": "Quota hit"}})
    assert bad["text"] == "Invoice Bot tried send invoice, and it failed" and bad["tone"] == "bad" and bad["quote"] == "Quota hit"
    assert say("approval_request", skill="x__wire_money")["text"] == "Invoice Bot asked to run wire money, held for approval"
    d = say("approval_decided", skill="x__wire_money", detail={"decision": "denied", "by": "dana@x.com"})
    assert d["text"] == "dana@x.com denied wire money for Invoice Bot" and d["tone"] == "bad"
    assert say("run_started", detail={"input": "Pay the March invoices"})["quote"] == "Pay the March invoices"
    assert say("model_call", detail={"input_tokens": 611, "output_tokens": 40, "cost": 0.0018})["quote"] == "611 tokens in, 40 out, $0.0018"
    assert say("model_call", detail={"cost": 0})["tech"] and say("thought", detail={"text": "hm"})["tech"]
    assert not say("final", detail={"text": "Done"})["tech"]
    # an entry for an agent that is gone, and a kind nobody planned for, still read
    assert activity.describe({"kind": "tool_result", "agent_id": "gone", "skill": "s__t"}, names)["text"] == "An agent used t"
    assert activity.describe({"kind": "brand_new_kind", "detail": {"text": "x"}})["text"] == "Brand new kind"


def _run(warden, owner, text="Look up customer AC-1001"):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("Plain Agent", "Answer account questions.", rt.MODEL_DEFAULT, [K("lookup_customer")], owner=owner)
    rid = store.create_run(aid, text); rt.advance(rid)
    return aid, rid


def test_activity_shows_sentences_and_hides_plumbing_until_asked(client, warden):
    me = "act1@x.com"
    _run(warden, me)
    login(client, me)
    page = client.get("/audit").get_data(as_text=True)
    assert "Plain Agent used lookup customer" in page and "Conversation started with Plain Agent" in page
    assert "called the model" not in page and "technical step" in page
    assert "Plain Agent called the model" in client.get("/audit?tech=1").get_data(as_text=True)
    assert "cache_read_tokens" in client.get("/audit?view=raw").get_data(as_text=True)
    # another user's steps never show
    login(client, "act1-other@x.com")
    assert "Plain Agent used" not in client.get("/audit").get_data(as_text=True)


def test_users_get_one_activity_item_and_tabs_the_admin_keeps_full_pages(client, warden):
    login(client, "act2@x.com")
    home = client.get("/app").get_data(as_text=True)
    nav = home[home.index('id="railmenu"'):home.index("</nav>", home.index('id="railmenu"'))]
    assert ">Activity</a>" in nav
    for gone in (">Evals</a>", ">Audit log</a>", ">Error log</a>", ">Observability</a>"):
        assert gone not in nav
    for path in ("/audit", "/errors", "/observability", "/evals"):
        page = client.get(path).get_data(as_text=True)
        assert 'class="acttabs"' in page and "What your agents did." in page, path
    login(client, ADMIN, hat="admin")
    page = client.get("/audit").get_data(as_text=True)
    assert 'class="acttabs"' not in page and ">Audit log</a>" in page and ">Observability</a>" in page


def test_home_lists_agents_as_cards_with_status_and_schedule(client, warden):
    import scheduler
    me = "act3@x.com"
    aid, _ = _run(warden, me)
    scheduler.create(aid, me, "Daily check", "07:30", "01234", "America/Los_Angeles")
    login(client, me)
    home = client.get("/app").get_data(as_text=True)
    assert 'class="acard"' in home and "Plain Agent" in home and "Weekdays at 07:30" in home
    assert "Last active" in home and "Last 7 days:" in home
    assert 'class="atab"' not in home and 'class="tiles"' not in home


def test_conversation_page_hides_the_run_id_behind_the_trace_link(client, warden):
    me = "act4@x.com"
    _, rid = _run(warden, me)
    login(client, me)
    page = client.get("/run/" + rid).get_data(as_text=True)
    assert 'title="Every step of %s' % rid in page
    assert '<span style="color:var(--dim);font-family:var(--mono);font-size:11.5px">%s</span>' % rid not in page
    assert "class=\\\"steps\\\"" in page or 'class="steps"' in page
