"""HTML rendering. Every value from the system or the user goes through html.escape."""

from __future__ import annotations

from dataclasses import dataclass
from html import escape

POLL_INTERVAL_MS = 4500
NATIVE_FALLBACK_MS = 1500

STYLE = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#1d2329;--muted:#5b6670;
--border:#d8dde3;--accent:#1f6feb;--accent-text:#fff;--neutral:#6b7580;--good:#1a7f37;
--warn:#9a6700;--error:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#0f1317;--card:#181d23;--text:#e6e9ec;
--muted:#9aa5b1;--border:#2c343d;--accent:#4c8dff;--accent-text:#0b0f14;--neutral:#8b96a1;
--good:#3fb950;--warn:#d29922;--error:#f85149}}
*{box-sizing:border-box}
body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:var(--bg);color:var(--text)}
main{max-width:34rem;margin:0 auto;padding:1.25rem}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.25rem}
h1{font-size:1.35rem;margin:0 0 .75rem}
.badge{display:inline-flex;align-items:center;gap:.45rem;font-weight:600;padding:.2rem .7rem;
border-radius:999px;border:1px solid currentColor}
.badge::before{content:"";width:.6rem;height:.6rem;border-radius:50%;background:currentColor}
.neutral{color:var(--neutral)}.good{color:var(--good)}.warn{color:var(--warn)}
.error{color:var(--error)}
.animated::before{animation:pulse 1.2s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.25}}
.note{color:var(--muted)}
.actions{display:flex;flex-direction:column;gap:.6rem;margin:1rem 0}
.button,button{display:block;width:100%;text-align:center;font:inherit;font-weight:600;
padding:.8rem 1rem;border-radius:8px;border:1px solid var(--accent);background:var(--accent);
color:var(--accent-text);text-decoration:none;cursor:pointer}
.button.secondary,button.secondary{background:transparent;color:var(--accent)}
button[disabled]{opacity:.6;cursor:default}
.linkbutton{display:inline;width:auto;padding:0;border:0;background:none;color:var(--accent);
font-weight:400;text-decoration:underline}
label{display:block;margin:.75rem 0 .25rem}
input{width:100%;font:inherit;padding:.6rem;border-radius:8px;border:1px solid var(--border);
background:var(--bg);color:var(--text)}
.who{font-size:.9rem;color:var(--muted);margin-top:1rem}
.who form{display:inline}
@media (prefers-reduced-motion:reduce){*,*::before{animation:none!important;
transition:none!important}}
"""

# Static script: it reads values only from data attributes, so no request data reaches
# script context.
SCRIPT = """
(function(){
var body=document.body;
var shown=body.getAttribute('data-state');
var ready=body.getAttribute('data-ready')==='true';
if(body.getAttribute('data-poll')==='1'&&window.fetch){
setInterval(function(){
fetch('/api/status',{credentials:'same-origin',cache:'no-store',
headers:{'Accept':'application/json'}}).then(function(response){
if(!response.ok){throw new Error('poll');}return response.json();
}).then(function(status){
if(status.state!==shown||(status.state==='running'&&status.ready&&!ready)){
window.location.assign('/');}
}).catch(function(){});
},POLL_MS);
}
var native=document.getElementById('open-native');
if(native){
native.addEventListener('click',function(event){
event.preventDefault();
var left=false;
function mark(){left=true;}
window.addEventListener('blur',mark);
window.addEventListener('pagehide',mark);
document.addEventListener('visibilitychange',function(){if(document.hidden){left=true;}});
window.location.href=native.getAttribute('href');
setTimeout(function(){
if(!left&&!document.hidden){window.location.href=native.getAttribute('data-fallback');}
},FALLBACK_MS);
});
}
})();
""".replace("POLL_MS", str(POLL_INTERVAL_MS)).replace("FALLBACK_MS", str(NATIVE_FALLBACK_MS))


def human_age(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 10:
        return "just now"
    if seconds < 60:
        return f"{seconds} seconds ago"
    if seconds < 3600:
        minutes = seconds // 60
        return "1 minute ago" if minutes == 1 else f"{minutes} minutes ago"
    hours = seconds // 3600
    return "1 hour ago" if hours == 1 else f"{hours} hours ago"


@dataclass(frozen=True)
class ConnectInfo:
    host: str
    port: int
    session: str
    web_path: str

    @property
    def native_uri(self) -> str:
        # The port is always explicit: without it the viewer uses its own default port.
        return f"dcv://{self.host}:{self.port}{self.web_path}#{self.session}"

    @property
    def browser_url(self) -> str:
        port = "" if self.port == 443 else f":{self.port}"
        return f"https://{self.host}{port}{self.web_path}#{self.session}"

    def connection_file(self) -> str:
        return (
            "[version]\n"
            "format=1.0\n"
            "\n"
            "[connect]\n"
            f"host={self.host}\n"
            f"port={self.port}\n"
            f"sessionid={self.session}\n"
            f"weburlpath={self.web_path}\n"
        )


@dataclass(frozen=True)
class Viewer:
    """Who is looking at the page."""

    mode: str  # tailnet or password
    identified: bool
    name: str = ""
    label: str = ""
    address: str = ""


@dataclass(frozen=True)
class PageModel:
    title: str
    idle_text: str
    page_state: str  # stopped, start_failed, pending, stopping, preparing, ready, unknown
    ec2_state: str
    ready: bool
    message: str
    viewer: Viewer
    connect: ConnectInfo
    last_start_text: str = ""


def page_state(ec2_state: str, start_failed: bool, ready: bool) -> str:
    if ec2_state == "stopped":
        return "start_failed" if start_failed else "stopped"
    if ec2_state == "pending":
        return "pending"
    if ec2_state == "stopping":
        return "stopping"
    if ec2_state == "running":
        return "ready" if ready else "preparing"
    return "unknown"


POLLING_STATES = {"pending", "stopping", "preparing"}


def _document(title: str, body_attributes: str, content: str, nonce: str) -> str:
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"light dark\">"
        f"<title>{escape(title)}</title>"
        f"<style nonce=\"{escape(nonce)}\">{STYLE}</style></head>"
        f"<body{body_attributes}><main><div class=\"card\">{content}</div></main>"
        f"<script nonce=\"{escape(nonce)}\">{SCRIPT}</script></body></html>\n"
    )


def _viewer_line(viewer: Viewer) -> str:
    if viewer.mode == "password":
        who = f" as {escape(viewer.name)}" if viewer.name else ""
        return (
            f"<div class=\"who\">Signed in{who} ({escape(viewer.label)}). "
            "<form method=\"post\" action=\"/logout\">"
            "<button class=\"linkbutton\" type=\"submit\">Sign out</button></form></div>"
        )
    if viewer.identified:
        on_node = f" on {escape(viewer.label)}" if viewer.label else ""
        return f"<p class=\"who\">You are {escape(viewer.name)}{on_node}.</p>"
    return (
        f"<p class=\"who\">Your address {escape(viewer.address)} is not recognised on the "
        "private network, so you can see the status but cannot start the desktop.</p>"
    )


def _start_form(label: str, enabled: bool) -> str:
    disabled = "" if enabled else " disabled"
    return (
        "<form method=\"post\" action=\"/api/start\">"
        f"<button type=\"submit\"{disabled}>{escape(label)}</button></form>"
    )


def _disabled(label: str) -> str:
    return f"<button type=\"button\" disabled>{escape(label)}</button>"


def render_status_page(model: PageModel, nonce: str) -> str:
    idle = escape(model.idle_text)
    idle_note = (
        f"The desktop stops itself after {idle} with nobody connected."
    )
    can_start = model.viewer.identified
    state = model.page_state
    if state == "stopped":
        badge = ("Stopped", "neutral")
        note = f"The desktop is switched off. Start it here. {idle_note}"
        actions = _start_form("Start the desktop", can_start)
    elif state == "start_failed":
        badge = ("Start failed", "error")
        note = (
            "AWS accepted the last start but could not place the desktop, so it went back "
            "to stopped. This is usually a short-lived capacity problem in AWS, not a fault "
            "in this page. Try again in a minute or two."
        )
        actions = _start_form("Try again", can_start)
    elif state == "pending":
        badge = ("Starting", "warn animated")
        note = "Start-up takes a few minutes. This page updates itself."
        if model.last_start_text:
            note += " " + escape(model.last_start_text)
        actions = _disabled("Starting...")
    elif state == "stopping":
        badge = ("Shutting down", "warn animated")
        note = "The desktop is shutting down. Wait until it has stopped, then start it again."
        actions = _disabled("Shutting down...")
    elif state == "preparing":
        badge = ("Running", "good")
        note = f"{escape(model.message)} This page updates itself. {idle_note}"
        actions = _disabled("Preparing the connection...")
    elif state == "ready":
        badge = ("Running", "good")
        note = f"The desktop is ready. {idle_note}"
        connect = model.connect
        actions = (
            f"<a class=\"button\" id=\"open-native\" href=\"{escape(connect.native_uri)}\" "
            f"data-fallback=\"{escape(connect.browser_url)}\">Open in the DCV viewer</a>"
            "<a class=\"button secondary\" href=\"/connection-file\">"
            "Download a connection file</a>"
            f"<a class=\"button secondary\" href=\"{escape(connect.browser_url)}\">"
            "Open in the browser</a>"
        )
    else:
        badge = ("Unknown", "error")
        note = (
            "The desktop's state cannot be read at the moment. Reload this page in a minute. "
            "If this continues, tell the person who looks after the desktop."
        )
        actions = ""
    poll = "1" if state in POLLING_STATES else "0"
    body_attributes = (
        f" data-state=\"{escape(model.ec2_state)}\""
        f" data-ready=\"{'true' if model.ready else 'false'}\" data-poll=\"{poll}\""
    )
    content = (
        f"<h1>{escape(model.title)}</h1>"
        f"<p><span class=\"badge {badge[1]}\">{escape(badge[0])}</span></p>"
        f"<p class=\"note\">{note}</p>"
        f"<div class=\"actions\">{actions}</div>"
        f"{_viewer_line(model.viewer)}"
    )
    return _document(model.title, body_attributes, content, nonce)


def render_message_page(title: str, heading: str, message: str, nonce: str,
                        badge_class: str = "error") -> str:
    content = (
        f"<h1>{escape(title)}</h1>"
        f"<p><span class=\"badge {escape(badge_class)}\">{escape(heading)}</span></p>"
        f"<p class=\"note\">{escape(message)}</p>"
        "<p><a href=\"/\">Back to the desktop status</a></p>"
    )
    return _document(title, " data-poll=\"0\"", content, nonce)


def render_login_page(title: str, nonce: str, error: str = "") -> str:
    error_html = f"<p class=\"error\">{escape(error)}</p>" if error else ""
    content = (
        f"<h1>{escape(title)}</h1>"
        "<p class=\"note\">Sign in to see and start the desktop.</p>"
        f"{error_html}"
        "<form method=\"post\" action=\"/login\">"
        "<label for=\"password\">Password</label>"
        "<input id=\"password\" name=\"password\" type=\"password\" required "
        "autocomplete=\"current-password\" autofocus>"
        "<label for=\"name\">Your name (optional, shown in the start record)</label>"
        "<input id=\"name\" name=\"name\" type=\"text\" maxlength=\"64\" autocomplete=\"name\">"
        "<div class=\"actions\"><button type=\"submit\">Sign in</button></div>"
        "</form>"
    )
    return _document(title, " data-poll=\"0\"", content, nonce)
