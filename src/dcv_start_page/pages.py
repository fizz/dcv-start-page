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
.desktop{border-top:1px solid var(--border);padding-top:1rem;margin-top:1rem}
.desktop h2{font-size:1.1rem;margin:0 0 .5rem}
@media (prefers-reduced-motion:reduce){*,*::before{animation:none!important;
transition:none!important}}
"""

# Static script: it reads values only from data attributes, so no request data reaches
# script context.
SCRIPT = """
(function(){
var body=document.body;
var shown=body.getAttribute('data-signature');
if(body.getAttribute('data-poll')==='1'&&window.fetch){
setInterval(function(){
fetch('/api/status',{credentials:'same-origin',cache:'no-store',
headers:{'Accept':'application/json'}}).then(function(response){
if(!response.ok){throw new Error('poll');}return response.json();
}).then(function(status){
if(status.signature!==shown){window.location.assign('/');}
}).catch(function(){});
},POLL_MS);
}
Array.prototype.forEach.call(document.querySelectorAll('.open-native'),function(native){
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
});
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

    mode: str  # tailnet, password or saml
    identified: bool
    name: str = ""
    label: str = ""
    address: str = ""


# The message for a read failure with no more specific cause (an EC2 API error).
READ_FAILURE_TEXT = "The desktop's state cannot be read."


@dataclass(frozen=True)
class DesktopModel:
    """One desktop's row."""

    instance_id: str
    label: str
    page_state: str  # stopped, start_failed, pending, stopping, preparing, no_host, ready
    ec2_state: str
    ready: bool
    message: str
    connect: ConnectInfo | None
    last_start_text: str = ""

    @property
    def signature(self) -> str:
        return f"{self.instance_id}:{self.ec2_state}:{'true' if self.ready else 'false'}"


@dataclass(frozen=True)
class PageModel:
    title: str
    idle_text: str
    viewer: Viewer
    desktops: tuple[DesktopModel, ...] = ()
    failure: str = ""  # set when no desktop could be read

    @property
    def signature(self) -> str:
        if not self.desktops:
            return "unknown"
        return ";".join(desktop.signature for desktop in self.desktops)


def page_state(ec2_state: str, start_failed: bool, ready: bool, has_host: bool = True) -> str:
    if ec2_state == "stopped":
        return "start_failed" if start_failed else "stopped"
    if ec2_state == "pending":
        return "pending"
    if ec2_state == "stopping":
        return "stopping"
    if ec2_state == "running":
        if not has_host:
            return "no_host"
        return "ready" if ready else "preparing"
    return "unknown"


POLLING_STATES = {"pending", "stopping", "preparing"}


def _document(title: str, body_attributes: str, content: str, nonce: str,
              head_extra: str = "") -> str:
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"light dark\">"
        f"{head_extra}"
        f"<title>{escape(title)}</title>"
        f"<style nonce=\"{escape(nonce)}\">{STYLE}</style></head>"
        f"<body{body_attributes}><main><div class=\"card\">{content}</div></main>"
        f"<script nonce=\"{escape(nonce)}\">{SCRIPT}</script></body></html>\n"
    )


def _viewer_line(viewer: Viewer) -> str:
    if viewer.mode in ("password", "saml"):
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


def _start_form(label: str, enabled: bool, instance_id: str) -> str:
    disabled = "" if enabled else " disabled"
    return (
        "<form method=\"post\" action=\"/api/start\">"
        f"<input type=\"hidden\" name=\"instance_id\" value=\"{escape(instance_id)}\">"
        f"<button type=\"submit\"{disabled}>{escape(label)}</button></form>"
    )


def _disabled(label: str) -> str:
    return f"<button type=\"button\" disabled>{escape(label)}</button>"


def _desktop_parts(desktop: DesktopModel, can_start: bool, idle_note: str,
                   file_href: str) -> tuple[tuple[str, str], str, str]:
    """Badge, note (HTML) and actions (HTML) of one desktop."""
    state = desktop.page_state
    idle = f" {idle_note}" if idle_note else ""
    if state == "stopped":
        return (("Stopped", "neutral"), f"The desktop is switched off. Start it here.{idle}",
                _start_form("Start the desktop", can_start, desktop.instance_id))
    if state == "start_failed":
        note = (
            "AWS accepted the last start but could not place the desktop, so it went back "
            "to stopped. This is usually a short-lived capacity problem in AWS, not a fault "
            "in this page. Try again in a minute or two."
        )
        return (("Start failed", "error"), note,
                _start_form("Try again", can_start, desktop.instance_id))
    if state == "pending":
        note = "Start-up takes a few minutes. This page updates itself."
        if desktop.last_start_text:
            note += " " + escape(desktop.last_start_text)
        return ("Starting", "warn animated"), note, _disabled("Starting...")
    if state == "stopping":
        return (("Shutting down", "warn animated"),
                "The desktop is shutting down. Wait until it has stopped, then start it again.",
                _disabled("Shutting down..."))
    if state == "preparing":
        return (("Running", "good"),
                f"{escape(desktop.message)} This page updates itself.{idle}",
                _disabled("Preparing the connection..."))
    if state == "no_host":
        return ("Running", "good"), escape(desktop.message), ""
    if state == "ready" and desktop.connect is not None:
        connect = desktop.connect
        actions = (
            f"<a class=\"button open-native\" href=\"{escape(connect.native_uri)}\" "
            f"data-fallback=\"{escape(connect.browser_url)}\">Open in the DCV viewer</a>"
            f"<a class=\"button secondary\" href=\"{escape(file_href)}\">"
            "Download a connection file</a>"
            f"<a class=\"button secondary\" href=\"{escape(connect.browser_url)}\">"
            "Open in the browser</a>"
        )
        return ("Running", "good"), f"The desktop is ready.{idle}", actions
    return (("Unknown", "error"),
            "The desktop's state cannot be read at the moment. Reload this page in a minute.",
            "")


def _failure_note(message: str) -> str:
    if message and message != READ_FAILURE_TEXT:
        # A configuration fault: reloading cannot fix it, so do not suggest it.
        return escape(message)
    return (
        "The desktop's state cannot be read at the moment. Reload this page in a "
        "minute. If this continues, tell the person who looks after the desktop."
    )


def render_status_page(model: PageModel, nonce: str) -> str:
    idle_note = f"The desktop stops itself after {escape(model.idle_text)} with nobody connected."
    can_start = model.viewer.identified
    poll = "1" if any(d.page_state in POLLING_STATES for d in model.desktops) else "0"
    body_attributes = f" data-signature=\"{escape(model.signature)}\" data-poll=\"{poll}\""
    heading = f"<h1>{escape(model.title)}</h1>"
    if not model.desktops:
        content = (
            f"{heading}<p><span class=\"badge error\">Unknown</span></p>"
            f"<p class=\"note\">{_failure_note(model.failure)}</p>"
            "<div class=\"actions\"></div>"
        )
    elif len(model.desktops) == 1:
        badge, note, actions = _desktop_parts(model.desktops[0], can_start, idle_note,
                                              "/connection-file")
        content = (
            f"{heading}<p><span class=\"badge {badge[1]}\">{escape(badge[0])}</span></p>"
            f"<p class=\"note\">{note}</p>"
            f"<div class=\"actions\">{actions}</div>"
        )
    else:
        rows = []
        for desktop in model.desktops:
            file_href = f"/connection-file?instance_id={desktop.instance_id}"
            badge, note, actions = _desktop_parts(desktop, can_start, "", file_href)
            rows.append(
                f"<section class=\"desktop\"><h2>{escape(desktop.label)}</h2>"
                f"<p><span class=\"badge {badge[1]}\">{escape(badge[0])}</span></p>"
                f"<p class=\"note\">{note}</p>"
                f"<div class=\"actions\">{actions}</div></section>"
            )
        each = (f"Each desktop stops itself after {escape(model.idle_text)} with nobody "
                "connected.")
        content = (
            f"{heading}<p class=\"note\">{len(model.desktops)} desktops. {each}</p>"
            + "".join(rows)
        )
    content += _viewer_line(model.viewer)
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


def render_signed_in_page(title: str, nonce: str) -> str:
    """Shown after a SAML sign-in. Its refresh to / is a same-site navigation, so the
    SameSite=Strict session cookie is sent with it."""
    content = (
        f"<h1>{escape(title)}</h1>"
        "<p><span class=\"badge good\">Signed in</span></p>"
        "<p class=\"note\">Opening the desktop status.</p>"
        "<p><a href=\"/\">Continue to the desktop status</a></p>"
    )
    return _document(title, " data-poll=\"0\"", content, nonce,
                     head_extra="<meta http-equiv=\"refresh\" content=\"0;url=/\">")
