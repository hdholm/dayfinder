#!/usr/bin/env python3
"""Run dayfinder.py as a real CGI process against a scratch database and check what it does.

    python3 tests/test_cgi.py

Standard library only.  Exits non-zero if any check fails.  Takes several seconds, because each
failed login deliberately takes a second.
"""
import os, subprocess, sys, sqlite3, hashlib, time, re, urllib.parse, tempfile, pathlib
SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "dayfinder.py"
TMP = tempfile.mkdtemp(prefix="dayfinder-test-")
DB = os.path.join(TMP, "days_test.db")

def run(form=None, cookie=None, method=None, ctype="application/x-www-form-urlencoded", raw=None, length=None, extra=None, https=True):
    body = raw if raw is not None else (urllib.parse.urlencode(form).encode() if form is not None else b"")
    env = {"PATH": os.environ["PATH"], "DAYFINDER_DB": DB, "SCRIPT_NAME": "/cgi-bin/dayfinder",
           "REQUEST_METHOD": method or ("POST" if form is not None or raw is not None else "GET"),
           "CONTENT_TYPE": ctype, "CONTENT_LENGTH": str(len(body) if length is None else length)}
    if https: env["HTTPS"] = "on"
    if extra: env.update(extra)
    if cookie: env["HTTP_COOKIE"] = "dayfinder_session=" + cookie
    t = time.time()
    p = subprocess.run([sys.executable, "-W", "error::DeprecationWarning", str(SCRIPT)],
                       input=body, env=env, capture_output=True)
    dt = time.time() - t
    out = p.stdout.decode()
    head, _, page = out.partition("\r\n\r\n")
    status = re.search(r"Status: (\d+)", head)
    ck = re.search(r"Set-Cookie: dayfinder_session=([^;]*)([^\r]*)", head)
    return dict(status=int(status.group(1)) if status else None, head=head, page=page, cookie=ck.group(1) if ck else None,
                cookie_attrs=ck.group(2) if ck else "", stderr=p.stderr.decode(), dt=dt)

fails = 0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  " + str(extra)[:300]))
    if not cond: fails += 1

def csrf(page): return re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)

r = run()
check("anonymous GET shows login form", r["status"] == 200 and "Login" in r["page"] and r["cookie"] is None, r["stderr"])
check("security headers present", "Content-Security-Policy" in r["head"] and "nosniff" in r["head"])

r = run({"action":"create","nickname":"x' OR 1=1 --","password":"longenough1"})
check("hostile nickname refused at creation", "Nicknames use" in r["page"] and r["cookie"] is None)
r = run({"action":"create","nickname":"alice","password":"short"})
check("short password refused", "at least 8" in r["page"] and r["cookie"] is None)
r = run({"action":"create","nickname":"Alice","password":"correct horse"})
check("account created, cookie set", r["status"]==200 and r["cookie"] and "Welcome back, <b>Alice</b>" in r["page"], r["stderr"])
check("cookie flags", all(f in r["cookie_attrs"] for f in ("HttpOnly","SameSite=Lax","Secure","Max-Age=","Path=/cgi-bin")), r["cookie_attrs"])
tok = r["cookie"]; cs = csrf(r["page"])
check("no password in the page", "correct horse" not in r["page"] and 'name="password"' not in r["page"])
r = run({"action":"create","nickname":"alice","password":"another pass1"})
check("duplicate nickname refused", "already exists" in r["page"] and r["cookie"] is None)

con = sqlite3.connect(DB)
h = con.execute("select phash from users where nickname='alice'").fetchone()[0]
check("password stored as salted scrypt", h.startswith("scrypt$") and "correct horse" not in h, h)
check("token stored only as hash", con.execute("select count(*) from sessions where token_hash=?", (tok,)).fetchone()[0]==0 and
      con.execute("select count(*) from sessions").fetchone()[0]==1)

# voting
r = run({"action":"vote","csrf":cs,"monday":"2","tuesday":"0","wednesday":"1","thursday":"7","friday":"1; DROP TABLE users","saturday":"","sunday":"2"}, cookie=tok)
prefs = con.execute("select monday,tuesday,wednesday,thursday,friday,saturday,sunday from preference where nickname='alice'").fetchone()
check("valid votes saved, invalid ignored", prefs == (2,0,1,1,1,1,2), prefs)
check("tally reflects the vote immediately (no refresh)", "Monday: 1 good, 0 possible, 0 can" in r["page"] and "<svg" in r["page"] and "Your choices have been saved" in r["page"])
check("users table intact", con.execute("select count(*) from users").fetchone()[0]==1)
r = run({"action":"vote","monday":"0"}, cookie=tok)
check("vote without CSRF token rejected", r["status"]==400, r["status"])
r = run({"action":"vote","csrf":"0"*32,"monday":"0"}, cookie=tok)
check("vote with wrong CSRF token rejected", r["status"]==400)
check("vote unchanged after rejected requests", con.execute("select monday from preference where nickname='alice'").fetchone()[0]==2)
r = run({"action":"vote","monday":"0"})
check("vote with no session does nothing", "Please log in first" in r["page"] and con.execute("select monday from preference where nickname='alice'").fetchone()[0]==2)

# script injection / quote in stored nicknames
con.execute("insert into users(nickname,phash) values (?,?)", ("<script>alert(1)</script>", "x"))
con.execute("insert into preference(nickname) values (?)", ("<script>alert(1)</script>",))
con.execute("insert into users(nickname,phash) values (?,?)", ("o'brien", "x"))
con.execute("insert into preference(nickname) values (?)", ("o'brien",))
con.commit()
r = run(cookie=tok)
check("stored markup in nicknames is escaped", "<script>alert(1)</script>" not in r["page"] and "&lt;script&gt;alert(1)&lt;/script&gt;" in r["page"])
# a user whose nickname contains a quote can vote (this was the SQL injection point)
t2 = sqlite3.connect(DB); t2.execute("insert into sessions values (?,?,?)", (hashlib.sha256(b"Q"*30).hexdigest(), "o'brien", int(time.time())+999)); t2.commit()
r = run({"action":"vote","csrf":csrf(run(cookie="Q"*30)["page"]),"monday":"0"}, cookie="Q"*30)
check("quote in nickname is harmless when saving votes", con.execute("select monday from preference where nickname=?", ("o'brien",)).fetchone()[0]==0 and r["status"]==200, r["stderr"])

# logins
r = run({"action":"login","nickname":"alice","password":"wrong"})
check("wrong password fails, slowly, no cookie", "Login failed." in r["page"] and r["cookie"] is None and r["dt"]>=1.0, r["dt"])
r = run({"action":"login","nickname":"nobody","password":"whatever"})
check("unknown user gives the same message", "Login failed." in r["page"] and r["cookie"] is None)
r = run({"action":"login","nickname":"alice' --","password":"x"})
check("SQL in login nickname just fails", "Login failed." in r["page"])
r = run({"action":"login","nickname":"ALICE ","password":"correct horse"})
check("login works (case/space-insensitive nickname)", r["cookie"] and r["cookie"]!=tok, r["page"][:300])
tok2 = r["cookie"]

# password change
r = run({"action":"show_password"}, cookie=tok2)
check("password form shown", "newpass" in r["page"])
cs2 = csrf(r["page"])
r = run({"action":"set_password","csrf":cs2,"newpass":"brand new pw 1","passconfirm":"different"}, cookie=tok2)
check("mismatched new passwords refused", "do not match" in r["page"])
r = run({"action":"set_password","csrf":cs2,"newpass":"short","passconfirm":"short"}, cookie=tok2)
check("short new password refused", "at least 8" in r["page"])
r = run({"action":"set_password","csrf":cs2,"newpass":"brand new pw 1","passconfirm":"brand new pw 1"}, cookie=tok2)
tok3 = r["cookie"]
check("password changed, fresh cookie issued", "has been updated" in r["page"] and tok3 and tok3 != tok2, r["page"][:200])
check("old sessions invalidated", "Login" in run(cookie=tok)["page"] and "Login" in run(cookie=tok2)["page"] and "Welcome back" in run(cookie=tok3)["page"])
check("old password no longer works", run({"action":"login","nickname":"alice","password":"correct horse"})["cookie"] is None)
check("new password works", run({"action":"login","nickname":"alice","password":"brand new pw 1"})["cookie"] is not None)

# logout
r = run(cookie=tok3); cs3 = csrf(r["page"])
r = run({"action":"logout","csrf":cs3}, cookie=tok3)
check("logout shows login form and clears cookie", "Login" in r["page"] and "Max-Age=0" in r["head"])
check("session gone after logout", "Login" in run(cookie=tok3)["page"])

# expiry
t2.execute("insert into sessions values (?,?,?)", (hashlib.sha256(b"E"*30).hexdigest(), "alice", int(time.time())-5)); t2.commit()
check("expired session rejected", "Login" in run(cookie="E"*30)["page"])

# malformed requests
check("oversize body rejected", run(raw=b"a=b", length=100000)["status"]==400)
check("wrong content type rejected", run(raw=b"{}", ctype="application/json")["status"]==400)
check("garbage cookie ignored", run(cookie="not a token;;")["status"]==200)

# HTTP / HTTPS handling
r = run({"action":"login","nickname":"alice","password":"brand new pw 1"}, https=True)
check("HTTPS: cookie is Secure", r["cookie"] and "Secure" in r["cookie_attrs"])
r = run({"action":"login","nickname":"alice","password":"brand new pw 1"}, https=False)
check("plain HTTP, not allowed: cookie still Secure (so login would not stick)", r["cookie"] and "Secure" in r["cookie_attrs"])
r = run(https=False)
check("plain HTTP, not allowed: login page explains the problem", "plain HTTP" in r["page"] and "DAYFINDER_ALLOW_HTTP=1" in r["page"])
r = run({"action":"login","nickname":"alice","password":"brand new pw 1"}, https=False, extra={"DAYFINDER_ALLOW_HTTP":"1"})
check("plain HTTP, allowed: cookie is not Secure", r["cookie"] and "Secure" not in r["cookie_attrs"], r["cookie_attrs"])
r = run(https=False, extra={"DAYFINDER_ALLOW_HTTP":"1"})
check("plain HTTP, allowed: login page warns the connection is unencrypted", "not encrypted" in r["page"] and "plain HTTP" not in r["page"])
r = run({"action":"login","nickname":"alice","password":"brand new pw 1"}, https=True, extra={"DAYFINDER_ALLOW_HTTP":"1"})
check("allowed but actually HTTPS: cookie is still Secure", r["cookie"] and "Secure" in r["cookie_attrs"])
r = run(https=False, extra={"HTTP_X_FORWARDED_PROTO":"https"})
check("behind a TLS proxy: no warning", "plain HTTP" not in r["page"] and "not encrypted" not in r["page"])
check("HTTPS: no warning", "plain HTTP" not in run()["page"] and "not encrypted" not in run()["page"])
check("session lifetime is a week", "Max-Age=604800" in run({"action":"login","nickname":"alice","password":"brand new pw 1"})["cookie_attrs"])
check("logged-in page labels the button clearly", "Log Out / Switch User" in run(cookie=run({"action":"login","nickname":"alice","password":"brand new pw 1"})["cookie"])["page"])
check("fresh schema has no leftover columns", [c[1] for c in con.execute("pragma table_info(users)")]==["nickname","phash"])
check("preference is one row per person", con.execute("select count(*) from (select nickname from preference group by nickname having count(*)>1)").fetchone()[0]==0)

# Styling: Bootstrap 6 alpha, pinned and integrity-checked; no classes from older versions; one stacked column
r = run()
check("login page pins Bootstrap 6.0.0-alpha.2 with an integrity hash",
      "bootstrap@6.0.0-alpha.2/dist/css/bootstrap.min.css" in r["page"] and 'integrity="sha384-' in r["page"])
check("login page uses Bootstrap 6 class names, not 5",
      "container-xxl" not in r["page"] and "alert-warning" not in r["page"])
r = run(https=False)
check("plain-HTTP notice uses the Bootstrap 6 alert classes", 'class="alert theme-warning"' in r["page"])
tk = run({"action":"login","nickname":"alice","password":"brand new pw 1"})["cookie"]
pg = run(cookie=tk)["page"]
check("voting page is a single stacked column (no grid columns)", 'class="col"' not in pg and "Everyone's answers" in pg and "Your answers" in pg)
check("bars use the Bootstrap 6 foreground color classes", "fg-success" in pg or "fg-warning" in pg or "fg-danger" in pg)
check("tally table is full width, so the bars have room", 'table table-sm align-middle w-100' in pg)
print("log file:", os.path.exists(DB+".errors.log"))
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
