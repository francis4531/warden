"""
Error log: every failure Warden sees, in one place, for the admin to read.

record() writes one entry to the errors table and one line to the server log (Render's
Logs tab), and never raises: a failure to log must not turn into a second failure.

What is kept: when, which part of Warden (area), the message users saw or the provider's own
words, who it happened to, the conversation it belongs to, a little context (which
connection, which tool, which page) and, for crashes, the stack trace.

What is never kept: tokens, keys, passwords, authorization codes, or a message body. Keys
that look sensitive are replaced with [redacted] and token-shaped values are scrubbed
wherever they appear. User emails are kept in the database so the admin can see who was
affected, but they are scrubbed from the server log line, which leaves Warden.
"""
import datetime, json, logging, os, re, sys, threading, traceback

log = logging.getLogger("warden")

KEEP = 5000          # entries kept; older ones are pruned as new ones arrive
PER_USER_HOUR = int(os.environ.get("WARDEN_ERRORS_PER_USER_HOUR", "60"))
# Entries one user can add to the stored log in an hour. The log is shared by the whole
# studio, so one user (or anyone, while sign-in is open) must not be able to push everyone
# else's failures out. Past the limit, entries still go to the server log.

AREAS = {
    "page": "Page crashed",
    "background": "Background task crashed",
    "boot": "Startup",
    "sign-in": "Sign-in",
    "connect": "Connecting an account",
    "connection": "Connection",
    "tool": "Tool call",
    "conversation": "Conversation",
    "drafting": "Drafting",
    "evals": "Evals",
    "schedule": "Schedules",
    "telemetry": "Trace export",
    "registry": "Registry search",
    "vault": "Stored secrets",
}

_SECRET_KEYS = ("token", "secret", "password", "passwd", "api_key", "apikey", "access_key",
                "authorization", "credential", "private_key", "passphrase", "code_verifier",
                "verifier", "cookie", "code", "state")
_WORD = re.compile(r"[a-z0-9]+")

def _secret_key(k):
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(k)).lower()
    words = _WORD.findall(k)
    joined = " " + " ".join(words) + " "
    return any((" " + m.replace("_", " ") + " ") in joined for m in _SECRET_KEYS)

_SCRUB = [
    # a token after "Bearer", but not a challenge header's own fields (Bearer realm="...", error="...")
    (re.compile(r"\bBearer\s+(?!(?:realm|error|error_description|scope|resource_metadata)=)[A-Za-z0-9._~+/-]+=*", re.I), "Bearer [token]"),
    (re.compile(r"\bya29\.[A-Za-z0-9._-]+"), "[token]"),                        # Google access token
    (re.compile(r"\b1//[A-Za-z0-9._-]{20,}"), "[token]"),                       # Google refresh token
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*"), "[token]"),   # JWT
    (re.compile(r"\b(?:sk|ghp|gho|ghu|ghs|xoxb|xoxp|AKIA|AIza|GOCSPX)[A-Za-z0-9_-]{12,}"), "[api-key]"),
    (re.compile(r"(?i)\b(access_token|refresh_token|id_token|client_secret|api_key|apikey|password|code|token)"
                r"(\"?\s*[:=]\s*\"?)[^\"&\s,}]+"), r"\1\2[redacted]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[card-number]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[ssn]"),
]
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

def scrub(text):
    """Token-shaped values out of a string. Emails stay (see the module note)."""
    if not isinstance(text, str):
        return text
    for rx, rep in _SCRUB:
        text = rx.sub(rep, text)
    return text

def clean(obj, depth=0):
    """Context made safe to keep: sensitive keys redacted, strings scrubbed and cut short."""
    if depth > 4:
        return "[...]"
    if isinstance(obj, dict):
        return {str(k)[:60]: ("[redacted]" if _secret_key(k) else clean(v, depth + 1)) for k, v in list(obj.items())[:40]}
    if isinstance(obj, (list, tuple)):
        return [clean(v, depth + 1) for v in list(obj)[:40]]
    if isinstance(obj, str):
        return scrub(obj)[:500]
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return scrub(str(obj))[:500]

def _trace(exc):
    if exc is None:
        return None
    try:
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    except Exception:
        tb = repr(exc)
    return scrub(tb)[-6000:]

class _NotKept(Exception):
    pass

def _under_limit(store, owner):
    """True while this user may still add to the stored log this hour. The entry that reaches
    the limit is replaced by one note saying the rest of the hour goes to the server log."""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).isoformat()
    n = sum(store.error_counts(since, owner=owner).values())
    if n < PER_USER_HOUR - 1:
        return True
    if n == PER_USER_HOUR - 1:
        store.record_error("page", "warning", "%d entries for this user in the last hour; further entries this hour "
                           "go to the server log only" % PER_USER_HOUR, owner=owner)
    return False

def record(area, message, owner=None, run_id=None, context=None, exc=None, level="error", keep=True):
    """Keep one failure. Returns the entry's id (a reference users can quote), or None.
    keep=False writes the server log line only: for events anyone can cause without signing
    in, which must not be able to push real entries out of the error log."""
    try:
        msg = scrub(str(message or (exc and (str(exc) or exc.__class__.__name__)) or "unknown error"))
        msg = " ".join(msg.split())[:1200]
        ctx = clean(context or {})
        lvl = logging.WARNING if level == "warning" else logging.ERROR
        eid = None
        try:
            if not keep:
                raise _NotKept()
            import store
            if owner and not _under_limit(store, owner):
                raise _NotKept()
            eid = store.record_error(area, "warning" if lvl == logging.WARNING else "error", msg,
                                     owner=owner or "", run_id=run_id or "", context=ctx, trace=_trace(exc))
        except _NotKept:
            pass
        except Exception as ex:
            log.error("error log: could not store an entry (%s)", ex)
        line = "[%s] %s%s%s" % (area, msg, (" run=" + run_id) if run_id else "",
                                (" ref=" + eid) if eid else "")
        if ctx:
            line += " " + json.dumps(ctx, ensure_ascii=False, default=str)[:600]
        log.log(lvl, _EMAIL.sub("[email]", line))
        if exc is not None and lvl == logging.ERROR:
            log.log(lvl, _EMAIL.sub("[email]", _trace(exc) or ""))
        return eid
    except Exception:
        try:
            log.exception("error log: record failed")
        except Exception:
            pass
        return None

def install():
    """Catch what nothing else catches: crashes in background threads, and unhandled
    exceptions at the top of the process."""
    def _thread_hook(args):
        if args.exc_type is SystemExit:
            return
        record("background", "%s crashed: %s" % (getattr(args.thread, "name", "a thread"), args.exc_value),
               exc=args.exc_value)
    threading.excepthook = _thread_hook
    prev = sys.excepthook
    def _sys_hook(t, v, tb):
        if not issubclass(t, KeyboardInterrupt):
            record("background", "unhandled: %s" % v, exc=v)
        prev(t, v, tb)
    sys.excepthook = _sys_hook

def configure_logging():
    """Send Warden's log lines to the server output with a timestamp, once."""
    root = logging.getLogger()
    if not root.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(h)
    if root.level > logging.INFO or root.level == logging.NOTSET:
        root.setLevel(logging.INFO)
    for noisy in ("httpx", "httpcore", "urllib3", "mcp", "anthropic"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
