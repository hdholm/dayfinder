#!/usr/bin/env python3
"""Dayfinder: let a small group pick the best day of the week.

Meant to be stood up, used for a few days, and thrown away.  When the day is
chosen, delete this script, the database and the log; nothing else is left behind.

A CGI script using only the Python standard library (it works on Python 3.13
and later, where the cgi and cgitb modules no longer exist).

Settings: either edit the defaults just below, or set these environment variables.
  DAYFINDER_DB          path to the SQLite database (created if it is missing)
  DAYFINDER_LOG         where to append tracebacks (default: next to the database)
  DAYFINDER_ALLOW_HTTP  set to 1 if the server has no HTTPS.  By default the login
                        cookie is marked Secure, and browsers will not keep a Secure
                        cookie that arrives over plain HTTP, so nobody could log in.
                        With 1, the cookie also works over HTTP, which means the
                        passwords and logins cross the network unencrypted.

Put the database and the log OUTSIDE the directory the web server publishes.
"""
import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import sys
import time
import traceback
from contextlib import closing
from urllib.parse import parse_qs

DB_PATH = os.environ.get("DAYFINDER_DB", "/path/to/days.db")
LOG_PATH = os.environ.get("DAYFINDER_LOG", DB_PATH + ".errors.log")
# No HTTPS on this server?  Set DAYFINDER_ALLOW_HTTP=1, or replace this line with ALLOW_HTTP = True
ALLOW_HTTP = os.environ.get("DAYFINDER_ALLOW_HTTP") == "1"

COOKIE_NAME = "dayfinder_session"
SESSION_SECONDS = 7 * 24 * 3600
MAX_BODY = 8192
MIN_PASSWORD = 8
NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9 ._-]{0,31}$")

WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
VOTE_LABELS = ("Can't", "Possible", "Good")           # 0, 1, 2

# Styling: Bootstrap 6 (alpha), pinned to an exact version and checked with a subresource integrity hash,
# so the file cannot change underneath you.  To update, change both lines; the hash is the base64 of the
# SHA-384 of dist/css/bootstrap.min.css from the npm package.
BOOTSTRAP_CSS = "https://cdn.jsdelivr.net/npm/bootstrap@6.0.0-alpha.2/dist/css/bootstrap.min.css"
BOOTSTRAP_SRI = "sha384-MKn5NWVBEuQXJE7TSKSgPUmMiSCmVTfCsR+VSSeQpHnoyJQZZFn/kBn+Ht5jZDPQ"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  nickname TEXT PRIMARY KEY,
  phash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS preference (
  nickname TEXT PRIMARY KEY REFERENCES users(nickname),
  monday    INTEGER NOT NULL DEFAULT 1 CHECK (monday    BETWEEN 0 AND 2),
  tuesday   INTEGER NOT NULL DEFAULT 1 CHECK (tuesday   BETWEEN 0 AND 2),
  wednesday INTEGER NOT NULL DEFAULT 1 CHECK (wednesday BETWEEN 0 AND 2),
  thursday  INTEGER NOT NULL DEFAULT 1 CHECK (thursday  BETWEEN 0 AND 2),
  friday    INTEGER NOT NULL DEFAULT 1 CHECK (friday    BETWEEN 0 AND 2),
  saturday  INTEGER NOT NULL DEFAULT 1 CHECK (saturday  BETWEEN 0 AND 2),
  sunday    INTEGER NOT NULL DEFAULT 1 CHECK (sunday    BETWEEN 0 AND 2)
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  nickname TEXT NOT NULL,
  expires INTEGER NOT NULL
);
"""


class BadRequest(Exception):
    pass


# ---------------------------------------------------------------- passwords

def new_password_hash(password):
    """scrypt with a random salt, stored as 'scrypt$salt$hash' (hex)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (salt.hex(), digest.hex())


def check_password(password, stored):
    """True if the password matches the stored scrypt hash (stored is None for no such user)."""
    if stored:
        try:
            _, salt_hex, digest_hex = stored.split("$")
            digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                    n=2**14, r=8, p=1, dklen=32)
            return hmac.compare_digest(digest.hex(), digest_hex)
        except ValueError:
            return False
    # No such user: burn the same time as a real check, so timing does not
    # reveal which nicknames exist.
    hashlib.scrypt(password.encode("utf-8"), salt=b"0" * 16, n=2**14, r=8, p=1, dklen=32)
    return False


# ----------------------------------------------------------------- sessions

def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_for(token):
    return hmac.new(token.encode("utf-8"), b"dayfinder-csrf", hashlib.sha256).hexdigest()[:32]


def start_session(conn, nickname):
    token = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO sessions VALUES (?,?,?)",
                 (hash_token(token), nickname, int(time.time()) + SESSION_SECONDS))
    return token


def session_user(conn, token):
    if not token:
        return None
    row = conn.execute("SELECT nickname FROM sessions WHERE token_hash=? AND expires>?",
                       (hash_token(token), int(time.time()))).fetchone()
    return row[0] if row else None


def is_https():
    """Best guess whether the browser reached us over HTTPS (also behind a TLS-terminating proxy)."""
    return (os.environ.get("HTTPS", "").lower() in ("on", "1")
            or os.environ.get("REQUEST_SCHEME", "").lower() == "https"
            or os.environ.get("HTTP_X_FORWARDED_PROTO", "").lower() == "https")


def connection_notice():
    """A warning for the login page when the connection or the setting is a problem."""
    if is_https():
        return ""
    if ALLOW_HTTP:
        return ("This connection is not encrypted, so anyone on the network could read what you type. "
                "Choose a password you use nowhere else.")
    return ("This page was reached over plain HTTP, but the login cookie is marked Secure, so your "
            "browser will not keep it and you will not be able to log in.  Whoever runs this page "
            "needs to enable HTTPS, or to set DAYFINDER_ALLOW_HTTP=1.")


def cookie_header(value, max_age):
    path = os.path.dirname(os.environ.get("SCRIPT_NAME", "")) or "/"
    parts = ["%s=%s" % (COOKIE_NAME, value), "Path=%s" % path, "Max-Age=%d" % max_age,
             "HttpOnly", "SameSite=Lax"]
    if is_https() or not ALLOW_HTTP:  # Secure unless this is plain HTTP and that was allowed
        parts.append("Secure")
    return "Set-Cookie: " + "; ".join(parts)


def read_cookie_token():
    for part in os.environ.get("HTTP_COOKIE", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE_NAME and re.fullmatch(r"[A-Za-z0-9_-]{20,100}", value):
            return value
    return None


# --------------------------------------------------------------------- input

def read_form():
    """Parse an application/x-www-form-urlencoded POST body (this page has no uploads)."""
    if os.environ.get("REQUEST_METHOD", "GET") != "POST":
        return {}
    try:
        length = int(os.environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        raise BadRequest("bad length")
    if length < 0 or length > MAX_BODY:
        raise BadRequest("body too large")
    ctype = os.environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    if ctype != "application/x-www-form-urlencoded":
        raise BadRequest("unsupported content type")
    body = sys.stdin.buffer.read(length).decode("utf-8", "replace")
    parsed = parse_qs(body, keep_blank_values=True, max_num_fields=50)
    return {key: values[0] for key, values in parsed.items()}


def clean_nickname(raw):
    return (raw or "").strip().lower()


# ------------------------------------------------------------------ database

def open_db():
    conn = sqlite3.connect(DB_PATH, isolation_level=None, timeout=10)
    conn.executescript(SCHEMA)
    conn.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
    return conn


def tally(conn):
    """{day: [can't, possible, good]} counts.  Column names come from WEEKDAYS only."""
    counts = {}
    for day in WEEKDAYS:
        row = [0, 0, 0]
        for value, n in conn.execute("SELECT %s, count(*) FROM preference GROUP BY %s" % (day, day)):
            if value in (0, 1, 2):
                row[value] = n
        counts[day] = row
    return counts


# ---------------------------------------------------------------------- page

def e(text):
    return html.escape(str(text), quote=True)


def render_page(conn, user, token, message, show_password_form, action_url):
    out = []
    w = out.append
    w('<!DOCTYPE html>\n<html lang="en"><head>\n<meta charset="utf-8">\n'
      '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
      '<link href="%s" rel="stylesheet" integrity="%s" crossorigin="anonymous">\n'
      '<title>Choosing a Day</title></head>\n<body>\n'
      '<div class="container">\n'
      '<h1 class="text-center">Choosing a Day</h1>\n' % (BOOTSTRAP_CSS, BOOTSTRAP_SRI))
    w("""<p>Yes this is very ugly, but most of the real bugs are gone.  If you haven't used this yet,
click "Create User" below and give it a name (first name is fine) and a password to use (at least %d
characters).  This is just so that we don't accidentally count duplicate votes, and it lets you come
back and change your vote until the day is chosen.  If you have used it before you will likely be logged
in automatically.  If not, give your name and password and click Login.</p>
<p>For each day of the week, select whether it is good; not good, but workable; or completely
unmanageable.  You MUST click Submit Answers to register your choices.  The chart shows quantities of
green, yellow and red per day to show how people are responding.</p>\n""" % MIN_PASSWORD)
    if message:
        w('<p><b>%s</b></p>\n' % e(message))
    form_open = '<form method="post" action="%s">\n' % e(action_url)

    if user is None:
        notice = connection_notice()
        if notice:
            w('<div class="alert theme-warning" role="alert">%s</div>\n' % e(notice))
        w(form_open)
        w('<p>Nickname: <input type="text" name="nickname" maxlength="32" autocomplete="username"> '
          'Password: <input type="password" name="password" autocomplete="current-password"> '
          '<button type="submit" name="action" value="login">Login</button> '
          '<button type="submit" name="action" value="create">Create User</button></p>\n</form>\n'
          '</div></body></html>\n')
        return "".join(out)

    csrf = '<input type="hidden" name="csrf" value="%s">' % csrf_for(token)
    w("<p>Welcome back, <b>%s</b></p>\n" % e(user.capitalize()))

    if show_password_form:
        w(form_open)
        w("<p>To change your password enter your new password twice (at least %d characters).</p>\n"
          % MIN_PASSWORD)
        w('<p>New password: <input type="password" name="newpass" autocomplete="new-password"> '
          'Verify: <input type="password" name="passconfirm" autocomplete="new-password"> %s '
          '<button type="submit" name="action" value="set_password">Submit</button> '
          '<button type="submit" name="action" value="cancel">Cancel</button></p>\n</form>\n'
          '</div></body></html>\n' % csrf)
        return "".join(out)

    w("<h2>Enter your preferences</h2>\n<p>Select which days work best for you.</p>\n")
    w(form_open)
    # Totals: one stacked bar per day, green / yellow / red.  Each vote is one unit wide, and
    # all the bars are as wide as the number of people who have voted, so they line up.  Drawn
    # as inline SVG: the widths are plain attributes, so no inline styles (which the
    # Content-Security-Policy above would block) are needed.  The page is a single stacked
    # column, with no grid, so it reads the same on a phone and on a desktop.
    counts = tally(conn)
    voters = max(1, max(sum(c) for c in counts.values()))
    w("<h3>Everyone's answers</h3>\n")
    w('<table class="table table-sm align-middle w-100"><tbody>\n')
    for day in WEEKDAYS:
        bad, maybe, good = counts[day]
        label = "%s: %d good, %d possible, %d can't" % (day.capitalize(), good, maybe, bad)
        w('<tr><td>%s</td><td class="w-100">' % day.capitalize())
        w('<svg role="img" aria-label="%s" width="100%%" height="22" viewBox="0 0 %d 1" '
          'preserveAspectRatio="none"><title>%s</title>' % (e(label), voters, e(label)))
        x = 0
        for n, css in ((good, "fg-success"), (maybe, "fg-warning"), (bad, "fg-danger")):
            if n:
                w('<rect class="%s" fill="currentColor" x="%d" y="0" width="%d" height="1"/>' % (css, x, n))
                x += n
        w('</svg></td><td class="text-nowrap small">%d / %d / %d</td></tr>\n' % (good, maybe, bad))
    w("</tbody></table>\n"
      '<p class="small">Green / yellow / red: good, possible, can\'t.</p>\n')
    # This person's choices
    row = conn.execute("SELECT %s FROM preference WHERE nickname=?" % ", ".join(WEEKDAYS),
                       (user,)).fetchone()
    choices = row if row else (1,) * 7
    w("<h3>Your answers</h3>\n")
    w('<table class="table table-striped"><tbody>\n')
    for i, day in enumerate(WEEKDAYS):
        w("<tr><td>%s</td>" % day.capitalize())
        for value, label in enumerate(VOTE_LABELS):
            checked = " checked" if choices[i] == value else ""
            w('<td class="text-nowrap"><input type="radio" id="%s%d" name="%s" value="%d"%s> '
              '<label for="%s%d">%s</label></td>' % (day, value, day, value, checked, day, value, e(label)))
        w("</tr>\n")
    w('</tbody></table>\n<p><button type="submit" name="action" value="vote">Submit Answers</button>\n%s</p>\n' % csrf)
    # Who has voted
    w("<p>Votes counted:</p>\n<ul>\n")
    for (nick,) in conn.execute("SELECT nickname FROM preference ORDER BY nickname"):
        w("<li>%s</li>\n" % e(nick))
    w("</ul>\n")
    w('<p><button type="submit" name="action" value="show_password">Change Password</button> '
      '<button type="submit" name="action" value="logout">Log Out / Switch User</button></p>\n')
    w("</form>\n</div></body></html>\n")
    return "".join(out)


def respond(status, headers, body):
    head = ["Status: %s" % status,
            "Content-Type: text/html; charset=utf-8",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: same-origin",
            "Content-Security-Policy: default-src 'none'; style-src https://cdn.jsdelivr.net; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"]
    head.extend(headers)
    sys.stdout.buffer.write(("\r\n".join(head) + "\r\n\r\n").encode("utf-8") + body.encode("utf-8"))
    sys.stdout.buffer.flush()


# ---------------------------------------------------------------------- main

def handle():
    form = read_form()
    action = form.get("action", "")
    action_url = os.path.basename(os.environ.get("SCRIPT_NAME", "")) or "dayfinder"
    headers = []
    message = ""
    show_password_form = False

    with closing(open_db()) as conn:
        token = read_cookie_token()
        user = session_user(conn, token)

        if action in ("login", "create"):
            nick = clean_nickname(form.get("nickname"))
            password = form.get("password", "")
            if action == "create":
                if not NICKNAME_RE.match(nick):
                    message = ("Nicknames use letters, digits, spaces, dots, dashes and underscores, "
                               "up to 32 characters.")
                elif len(password) < MIN_PASSWORD:
                    message = "Please choose a password of at least %d characters." % MIN_PASSWORD
                else:
                    try:
                        conn.execute("INSERT INTO users (nickname, phash) VALUES (?,?)",
                                     (nick, new_password_hash(password)))
                    except sqlite3.IntegrityError:
                        message = "That nickname already exists.  Please choose a different one."
                    else:
                        conn.execute("INSERT INTO preference (nickname) VALUES (?)", (nick,))
                        token = start_session(conn, nick)
                        user = nick
                        headers.append(cookie_header(token, SESSION_SECONDS))
                        message = "New account for %s created." % nick
            else:
                row = conn.execute("SELECT phash FROM users WHERE nickname=?", (nick,)).fetchone()
                if check_password(password, row[0] if row else None):
                    token = start_session(conn, nick)
                    user = nick
                    headers.append(cookie_header(token, SESSION_SECONDS))
                else:
                    time.sleep(1)  # slow down guessing
                    message = "Login failed."
                    user = None
        elif user is not None:
            # Everything else needs a logged-in user, and a matching CSRF token on changes.
            changing = action in ("vote", "set_password", "logout")
            if changing and not hmac.compare_digest(form.get("csrf", ""), csrf_for(token)):
                raise BadRequest("missing or wrong form token; reload the page and try again")
            if action == "vote":
                for day in WEEKDAYS:  # day names come from the WEEKDAYS constant, never from input
                    value = form.get(day, "")
                    if value in ("0", "1", "2"):
                        conn.execute("UPDATE preference SET %s=? WHERE nickname=?" % day,
                                     (int(value), user))
                message = "Your choices have been saved."
            elif action == "show_password":
                show_password_form = True
            elif action == "set_password":
                new, confirm = form.get("newpass", ""), form.get("passconfirm", "")
                if new != confirm:
                    message = "Your new passwords do not match.  Please try again."
                    show_password_form = True
                elif len(new) < MIN_PASSWORD:
                    message = "Please choose a password of at least %d characters." % MIN_PASSWORD
                    show_password_form = True
                else:
                    conn.execute("UPDATE users SET phash=? WHERE nickname=?",
                                 (new_password_hash(new), user))
                    # Sign out everywhere else, then start a fresh session here.
                    conn.execute("DELETE FROM sessions WHERE nickname=?", (user,))
                    token = start_session(conn, user)
                    headers.append(cookie_header(token, SESSION_SECONDS))
                    message = "Your password has been updated."
            elif action == "logout":
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (hash_token(token),))
                headers.append(cookie_header("", 0))
                user = None
                token = None
        elif action:
            message = "Please log in first."

        respond("200 OK", headers, render_page(conn, user, token, message, show_password_form, action_url))


def main():
    try:
        handle()
    except BadRequest as exc:
        respond("400 Bad Request", [], "<!DOCTYPE html><title>Error</title><p>Bad request: %s</p>" % e(exc))
    except Exception:
        try:
            with open(LOG_PATH, "a") as log:
                log.write("%s\n%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), traceback.format_exc()))
        except OSError:
            pass
        respond("500 Internal Server Error", [],
                "<!DOCTYPE html><title>Error</title><p>Something went wrong.  "
                "The error has been logged.</p>")


if __name__ == "__main__":
    main()
