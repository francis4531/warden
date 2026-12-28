"""
Multi-server MCP connection manager.

Owns one dedicated asyncio loop thread. Tool discovery is done once at connect time and
cached, so listing tools never re-hits a server. For execution: stdio/builtin servers
keep a persistent session (subprocess spawn is expensive); HTTP servers open a fresh
short-lived session per call, entirely within one coroutine, because the streamable-HTTP
transport binds its cancel scope to the creating task and cannot be reused across tasks.
"""
import os, sys, asyncio, threading, warnings, shlex
from contextlib import asynccontextmanager
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
try:
    from mcp.client.streamable_http import streamablehttp_client
    _HTTP_OK = True
except Exception:
    _HTTP_OK = False

import catalog as catalog_mod

HERE = os.path.dirname(os.path.abspath(__file__))
BUILTINS = {
    "builtin_enterprise": [sys.executable, os.path.join(HERE, "mcp_server.py")],
} if catalog_mod.sample_on() else {}

class _LoopThread:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                w = asyncio.ThreadedChildWatcher(); w.attach_loop(self.loop)
                asyncio.set_child_watcher(w)
            except Exception:
                pass
        threading.Thread(target=self._run, daemon=True).start()
    def _run(self):
        asyncio.set_event_loop(self.loop)
        def _on_error(loop, ctx):
            import errlog
            ex = ctx.get("exception")
            errlog.record("connection", "MCP event loop: %s" % (ctx.get("message") or ex), exc=ex, level="warning")
        self.loop.set_exception_handler(_on_error)
        self.loop.run_forever()
    def run(self, coro, timeout=None):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

def _host(url):
    from urllib.parse import urlparse
    try:
        return urlparse(url).netloc
    except Exception:
        return ""

def _leaf(e):
    """The first real exception inside nested ExceptionGroups (anyio TaskGroups wrap them)."""
    subs = getattr(e, "exceptions", None)
    while subs:
        e = subs[0]; subs = getattr(e, "exceptions", None)
    return e

def _explain(e, cat):
    """A sentence a person can act on, instead of 'unhandled errors in a TaskGroup'."""
    e = _leaf(e)
    resp = getattr(e, "response", None)
    status = getattr(resp, "status_code", None)
    if status:
        www = (resp.headers.get("www-authenticate") or "") if getattr(resp, "headers", None) else ""
        vendor = (cat or {}).get("name", "the server").split(" (")[0]
        # the provider's own words first: Google's 403 names the project and the API to enable
        detail = ""
        try:
            body = resp.json()
            err = body.get("error") if isinstance(body, dict) else None
            if isinstance(err, dict):
                detail = err.get("message") or ""
            elif isinstance(err, str):
                detail = err
        except Exception:
            try:
                detail = (resp.text or "")[:300]
            except Exception:
                detail = ""
        detail = " ".join(detail.split())
        if detail:
            return "%s answered %s: %s" % (vendor, status, detail[:400])
        if status == 401:
            # When every Google server refuses the token at once, the usual cause is the OAuth client
            # itself: Google's MCP servers only accept tokens from a client marked for AI agents.
            hint = ("Google rejected the token (invalid_token). The usual cause: the OAuth client is not marked "
                    "\"Use this client for an AI-powered agent\" (Google Auth Platform, Clients, open the client Warden "
                    "uses). An admin turns it on once for every Google connector. If it is on, check that the %s API "
                    "is enabled in the client's project and that %s access was ticked on the consent page. Then "
                    "disconnect and connect again." % (vendor, vendor)) if (cat or {}).get("provider") == "google" else \
                   "%s rejected the token (401): check it and try again; if it persists, the token lacks the scope this server needs." % vendor
            return hint + ((" [" + www[:80] + "]") if www else "")
        if status == 403:
            return "%s refused access (403): the account or project is not allowed to use this API. For Google, enable the %s API in the project and check the consent screen's test users." % (vendor, vendor)
        if status == 404:
            return "%s answered 404 at its MCP endpoint; the catalog URL may be out of date." % vendor
        return "%s answered HTTP %s." % (vendor, status)
    return (str(e) or e.__class__.__name__)

def _http_params(sid, spec):
    cat = catalog_mod.BY_ID.get(spec.get("catalog_id") or sid, {})
    url = spec.get("url") or cat.get("run")
    import oauth
    headers = {"User-Agent": oauth.USER_AGENT}      # some edges 403 an anonymous client
    tok = spec.get("token")                 # only ever the owner's own token; never from the environment
    if tok:
        if oauth.is_oauth(tok):
            # OAuth connection: mint a fresh access token, persisting a refreshed record
            import store
            def _persist(new):
                spec["token"] = new
                store.update_connection_token(sid, new)
            tok = oauth.access_token(tok, persist=_persist)
        headers["Authorization"] = tok if tok.lower().startswith("bearer") else f"Bearer {tok}"
    return url, headers

def _stdio_params(sid, spec, transport):
    if transport == "builtin":
        cmd = BUILTINS[sid]
    else:
        run = spec.get("command") or catalog_mod.BY_ID.get(sid, {}).get("run", "")
        cmd = shlex.split(run)
        if not cmd:
            raise RuntimeError("no command configured")
    return StdioServerParameters(command=cmd[0], args=cmd[1:], env=_child_env(sid, spec))

# What a spawned MCP server process may see. Never the studio's own secrets (the Anthropic
# key, the session secret, the Google client secret): a third-party npx/uvx package fetched at
# connect time gets the basics plus the one variable the catalog entry declares, if any.
_ENV_PASS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "USER", "SHELL", "TERM",
             "NODE_PATH", "NPM_CONFIG_CACHE", "UV_CACHE_DIR", "PYTHONPATH", "VIRTUAL_ENV",
             "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
             "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "SystemRoot", "APPDATA", "LOCALAPPDATA")

def _child_env(sid, spec):
    env = {k: os.environ[k] for k in _ENV_PASS if k in os.environ}
    cat = catalog_mod.BY_ID.get(spec.get("catalog_id") or sid, {})
    var = cat.get("env")
    if var and spec.get("token"):          # the owner's own token, passed the way the server expects it
        env[var] = spec["token"]
    for k, v in (spec.get("env") or {}).items():          # explicit per-connection variables
        if isinstance(k, str) and isinstance(v, str):
            env[k] = v
    return env

@asynccontextmanager
async def _http_session(sid, spec):
    url, headers = _http_params(sid, spec)
    async with streamablehttp_client(url, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session

class _Manager:
    def __init__(self):
        self._lt = _LoopThread()
        self._lock = threading.Lock()
        self._sessions = {}   # sid -> persistent session (stdio/builtin only)
        self._keep = {}       # sid -> [context managers] to keep alive
        self._http = {}       # sid -> spec (http servers, fresh session per call)
        self._toolcache = {}  # sid -> [ {name,description,input_schema} ]  (from connect)
        self._status = {}     # sid -> status dict
        self._toolmap = {}    # model_name -> (sid, tool)
        self._started = False

    def ensure_started(self, enabled_specs=None):
        with self._lock:
            if not self._started:
                for sid in BUILTINS:
                    self._connect(sid, {"id": sid, "transport": "builtin"})
                self._started = True
            for spec in (enabled_specs or []):
                if spec["id"] not in self._status:
                    self._connect(spec["id"], spec)
            self._rebuild_toolmap()

    def connect_spec(self, spec):
        with self._lock:
            self._connect(spec["id"], spec); self._rebuild_toolmap()
        return self._status.get(spec["id"])

    def disconnect(self, sid):
        with self._lock:
            self._sessions.pop(sid, None); self._keep.pop(sid, None)
            self._http.pop(sid, None); self._toolcache.pop(sid, None)
            self._status.pop(sid, None); self._rebuild_toolmap()

    # ---- connect (on loop thread) ----
    def _connect(self, sid, spec):
        cat = catalog_mod.BY_ID.get(spec.get("catalog_id") or sid, {})
        name = cat.get("name", spec.get("catalog_id") or sid)
        transport = spec.get("transport") or cat.get("transport", "stdio_node")
        try:
            tools = self._lt.run(self._aopen(sid, spec, transport), timeout=75)
            self._toolcache[sid] = tools
            self._status[sid] = {"status": "connected", "error": None, "name": name,
                                 "transport": transport, "tool_count": len(tools),
                                 "owner": spec.get("owner") or "", "catalog_id": spec.get("catalog_id") or sid}
        except Exception as e:
            msg = _explain(e, cat)
            low = msg.lower()
            if transport != "http" and ("closed" in low or "exit" in low or "broken pipe" in low or not msg.strip()):
                msg = ("server exited on startup, it likely needs credentials or configuration. "
                       "Edit the command to supply them (e.g. a real connection string or token).")
            self._status[sid] = {"status": "error", "error": msg[:480],
                                 "name": name, "transport": transport, "tool_count": 0,
                                 "owner": spec.get("owner") or "", "catalog_id": spec.get("catalog_id") or sid}
            import errlog
            errlog.record("connection", "%s could not connect: %s" % (name, msg), owner=spec.get("owner") or "",
                          context={"connection": sid, "connector": spec.get("catalog_id") or sid, "transport": transport,
                                   "host": _host(spec.get("url") or cat.get("run") or "") if transport == "http" else ""},
                          exc=_leaf(e))

    async def _aopen(self, sid, spec, transport):
        if transport == "http":
            if not _HTTP_OK:
                raise RuntimeError("HTTP transport unavailable in this build")
            self._http[sid] = spec
            async with _http_session(sid, spec) as session:      # validate + discover, same task
                resp = await session.list_tools()
                return _tools(resp)
        # stdio / builtin: persistent session
        params = _stdio_params(sid, spec, transport)
        cm = stdio_client(params)
        read, write = await cm.__aenter__()
        sess_cm = ClientSession(read, write)
        session = await sess_cm.__aenter__()
        await session.initialize()
        self._keep[sid] = [cm, sess_cm]; self._sessions[sid] = session
        resp = await session.list_tools()
        return _tools(resp)

    async def _acall(self, sid, tool, args):
        if sid in self._http:
            async with _http_session(sid, self._http[sid]) as session:   # fresh, same task
                result = await session.call_tool(tool, args or {})
                return _text(result)
        result = await self._sessions[sid].call_tool(tool, args or {})
        return _text(result)

    def _rebuild_toolmap(self):
        self._toolmap = {}
        for sid, tools in self._toolcache.items():
            for t in tools:
                self._toolmap[f"{sid}__{t['name']}"[:64]] = (sid, t["name"])

    # ---- queries (use cache; no live calls) ----
    def connected_servers(self):
        return [dict(id=sid, **self._status[sid]) for sid in self._status]

    def all_tools(self):
        out = []
        with self._lock:
            for sid, tools in self._toolcache.items():
                st = self._status.get(sid, {})
                sname = st.get("name", sid)
                for t in tools:
                    key = f"{sid}__{t['name']}"[:64]
                    self._toolmap[key] = (sid, t["name"])
                    out.append({"key": key, "server_id": sid, "server_name": sname,
                                "owner": st.get("owner") or "", "catalog_id": st.get("catalog_id") or sid,
                                "tool": t["name"], "description": t["description"],
                                "input_schema": t["input_schema"], "annotations": t.get("annotations") or {}})
        return out

    def call_by_key(self, key, args):
        sid, tool = self._toolmap.get(key, (None, None))
        if sid is None:
            return '{"error":"unknown tool ' + str(key) + '"}'
        with self._lock:
            return self._lt.run(self._acall(sid, tool, args), timeout=90)

def _tools(resp):
    out = []
    for t in resp.tools:
        ann = getattr(t, "annotations", None)
        a = {}
        if ann is not None:
            for k in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                v = getattr(ann, k, None)
                if v is not None:
                    a[k] = bool(v)
        out.append({"name": t.name, "description": t.description or "", "input_schema": t.inputSchema,
                    "annotations": a})
    return out
def _text(result):
    text = "\n".join(c.text for c in result.content if getattr(c, "type", None) == "text")
    if getattr(result, "isError", False):
        # the server answered with an error: say so in a shape the runtime and the model both recognize
        import json as _j
        return _j.dumps({"error": "provider_error", "message": text[:1500]})
    return text

_CM = None
_CM_LOCK = threading.Lock()
def manager():
    global _CM
    with _CM_LOCK:
        if _CM is None:
            _CM = _Manager()
    return _CM
