"""Activity: the audit log in plain sentences.

Every audit entry becomes one sentence a user can read ("Customer Support used lookup
customer"), plus an optional quote and a tone. Model calls, thoughts and other plumbing are
marked technical and hidden unless asked for. Nothing here knows any particular agent, tool
or server: sentences are built from the entry's kind, the agent's name and the tool's name.
"""
import json

# entries a user does not need to read to know what happened
TECHNICAL = {"model_call", "thought", "context_trimmed", "model_retry", "continued", "resumed",
             "web_settings_changed", "catalog_availability", "operator_retired",
             "reference_tools_retired", "connection_reowned"}


def tool_words(skill):
    """builtin_enterprise__issue_refund -> issue refund"""
    return (skill or "").split("__")[-1].replace("_", " ").strip() or "a tool"


def _short(v, n=140):
    if v is None:
        return ""
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n - 1].rstrip() + "\u2026"


def _result_error(res):
    if isinstance(res, dict) and (res.get("error") or res.get("isError")):
        return _short(res.get("message") or res.get("error") or "failed", 160)
    return ""


def describe(e, names=None):
    """One audit entry -> {"text", "quote", "tone", "tech"}. names maps agent id to a name."""
    names = names or {}
    kind = e.get("kind") or ""
    d = e.get("detail") if isinstance(e.get("detail"), dict) else {}
    who = names.get(e.get("agent_id")) or "An agent"
    tool = tool_words(e.get("skill"))
    text, quote, tone = "", "", ""

    if kind == "run_started":
        text, quote = "Conversation started with %s" % who, _short(d.get("input") or d.get("text"))
    elif kind == "user_message":
        text, quote = "You replied to %s" % who, _short(d.get("text") or d.get("input"))
    elif kind == "scheduled":
        text, quote = "%s started on its schedule" % who, _short(d.get("text"))
    elif kind in ("tool_result", "tool_result_gated"):
        err = _result_error(d.get("result"))
        if err:
            text, quote, tone = "%s tried %s, and it failed" % (who, tool), err, "bad"
        elif kind == "tool_result_gated":
            text, tone = "%s ran %s after approval" % (who, tool), "ok"
        else:
            text = "%s used %s" % (who, tool)
    elif kind == "approval_request":
        text, tone = "%s asked to run %s, held for approval" % (who, tool), "warn"
    elif kind == "approval_decided":
        dec = d.get("decision") or "decided"
        by = d.get("by") or "the owner"
        text = "%s %s %s for %s" % (by, dec, tool, who)
        tone = "ok" if dec == "approved" else "bad"
    elif kind == "approval_mismatch":
        text, tone = "%s was not run: its details changed after approval" % tool.capitalize(), "bad"
    elif kind == "denied":
        text, tone = "%s was not allowed to run %s" % (who, tool), "bad"
    elif kind == "policy_denied":
        text, quote, tone = "A rule stopped %s from running %s" % (who, tool), _short(d.get("policy") or d.get("text")), "bad"
    elif kind == "eval_held":
        text = "An eval held %s instead of running it" % tool
    elif kind == "model_call":
        toks = "%s tokens in, %s out" % (d.get("input_tokens", 0), d.get("output_tokens", 0))
        text, quote = "%s called the model" % who, toks + (", $%.4f" % d["cost"] if d.get("cost") else "")
    elif kind == "thought":
        text, quote = "%s thought it through" % who, _short(d.get("text"), 200)
    elif kind == "final":
        text, quote = "%s answered" % who, _short(d.get("text"), 200)
    elif kind in ("error", "refused", "budget_stop", "web_unavailable"):
        label = {"error": "%s stopped with an error", "refused": "%s declined the request",
                 "budget_stop": "%s stopped at its spending limit",
                 "web_unavailable": "%s could not use the web"}[kind]
        text, quote, tone = label % who, _short(d.get("text"), 200), "bad"
    elif kind == "web_search":
        text, quote = "%s searched the web" % who, _short(d.get("query") or d.get("text"))
    elif kind == "web_fetch":
        text, quote = "%s read a web page" % who, _short(d.get("url") or d.get("text"))
    elif kind == "delegation":
        text, quote = "%s handed a task to %s" % (who, d.get("member") or "a team member"), _short(d.get("task"))
    elif kind == "delegation_result":
        text, quote = "%s reported back to %s" % (d.get("member") or "A team member", who), _short(d.get("result"))
    elif kind == "connection_request":
        text, quote, tone = "%s asked for a connection" % who, _short(d.get("need")), "warn"
    elif kind == "connection_granted":
        text, quote, tone = "A connection was given to %s" % who, _short(d.get("text")), "ok"
    elif kind == "connection_declined":
        text, quote = "A connection request from %s was declined" % who, _short(d.get("need") or d.get("text"))
    elif kind == "agent_created":
        text = "An agent was created" if who == "An agent" else "Agent %s was created" % who
    elif kind == "risk_override":
        text, quote = "The admin changed how %s is governed" % tool, _short(d.get("text") or d.get("risk"))
    elif kind == "admin_view":
        text, quote = "An admin opened a conversation with %s" % who, _short(d.get("text"))
    else:
        text, quote = kind.replace("_", " ").capitalize(), _short(d.get("text") or "")
    if text and text[0].islower() and "@" not in text.split(" ")[0]:
        text = text[0].upper() + text[1:]
    return {"text": text, "quote": quote, "tone": tone, "tech": kind in TECHNICAL}


def day_label(ts, today, yesterday):
    day = (ts or "")[:10]
    return "Today" if day == today else "Yesterday" if day == yesterday else day
