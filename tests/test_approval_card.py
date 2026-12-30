"""The approval card: readable labels, and every amount checked against what the user asked
for, whatever the tool or server. Plus the phone layout's tab bar."""
import json
from conftest import login, K


def test_labels_read_like_words_for_any_tool(warden):
    A = warden["app"]
    assert A.human_label("account_id") == "Account ID"
    assert A.human_label("refundAmountUSD") == "Refund amount USD"
    assert A.human_label("customer-email") == "Customer email"
    parts = A.format_args({"account_id": "AC-1", "note": "x"})
    assert [p["label"] for p in parts] == ["Account ID", "Note"]


def test_amounts_are_read_from_the_users_own_words(warden):
    A = warden["app"]
    got = [a["v"] for a in A.asked_amounts("Refund $120, or 1,500 euros, or \u00a330. Cap it at $2k")]
    assert got == [120, 1500, 30, 2000]
    assert A.asked_amounts("Look up customer AC-1001") == []


def test_amount_note_matches_flags_and_never_assumes_a_unit(warden):
    A = warden["app"]
    asked = A.asked_amounts("Refund $120 please")
    assert A.amount_note(120, asked)["level"] == "ok"
    cents = A.amount_note(12000, asked)
    assert cents["level"] == "warn" and "cents" in cents["text"]
    off = A.amount_note(4200, asked)
    assert off["level"] == "warn" and "$120" in off["text"] and "4,200" in off["text"]
    assert A.amount_note(4200, []) is None          # nothing asked, nothing claimed
    # the one-line summary never invents a currency sign
    assert A.arg_summary({"amount": 4200, "reason": "dup"}) == "Amount 4,200 \u00b7 dup"


def _held_refund(warden, owner, text, amount=None):
    store, rt = warden["store"], warden["rt"]
    aid = store.create_agent("Card", "x", rt.MODEL_DEFAULT,
                             [K("lookup_customer"), K("issue_refund")], owner=owner)
    rid = store.create_run(aid, text)
    rt.advance(rid)
    assert store.get_run(rid)["status"] == "awaiting_approval"
    if amount is not None:                          # an agent that picked the wrong number
        c = store._conn()
        row = c.execute("SELECT id, arguments FROM approvals WHERE run_id=?", (rid,)).fetchone()
        args = json.loads(row["arguments"]); args["input"]["amount"] = amount
        c.execute("UPDATE approvals SET arguments=? WHERE id=?", (json.dumps(args), row["id"]))
        c.commit(); c.close()
    return rid


def test_a_wrong_amount_is_flagged_on_every_approval_surface(client, warden):
    me = "card1@x.com"
    rid = _held_refund(warden, me, "Refund $120 to customer AC-1002 for the double charge", amount=4200)
    login(client, me)
    ev = client.get("/run/%s/events" % rid).get_json()
    money = [p for p in ev["pending"][0]["parts"] if p.get("money")][0]
    assert money["label"] == "Amount" and money["value"] == "4,200" and money["note"]["level"] == "warn"
    page = client.get("/approvals").get_data(as_text=True)
    assert "Your request mentions $120, but the agent wants 4,200" in page
    assert "check the amount</span>" in client.get("/app").get_data(as_text=True)


def test_the_sandbox_asks_for_the_amount_the_user_named(client, warden):
    me = "card2@x.com"
    rid = _held_refund(warden, me, "Refund $120 to customer AC-1002 for the double charge")
    login(client, me)
    ev = client.get("/run/%s/events" % rid).get_json()
    money = [p for p in ev["pending"][0]["parts"] if p.get("money")][0]
    assert money["value"] == "120" and money["note"]["level"] == "ok"
    assert "check the amount</span>" not in client.get("/app").get_data(as_text=True)


def test_phones_get_a_tab_bar_with_the_approvals_count(client, warden):
    me = "card3@x.com"
    _held_refund(warden, me, "Refund $50 to customer AC-1003 for the double charge")
    login(client, me)
    page = client.get("/app").get_data(as_text=True)
    assert 'class="tabbar"' in page and 'class="menubtn"' in page
    tab = page[page.index('class="tabbar"'):]
    assert "Approvals<span class=\"badge\">1</span>" in tab and "Connections" in tab
