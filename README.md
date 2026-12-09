# Dayfinder

A very small Python CGI script and SQLite database that lets a group of people pick the best
day of the week to meet. Each person marks every day as **Good**, **Possible**, or **Can't**,
and everyone sees a bar chart of the totals. Whichever day is mostly green with no red is the
one to pick.

It is meant to be **stood up, used for a few days, and thrown away.** There are no long-term
accounts, no dates, no time slots, no e-mail, and no mailing list. It is explicitly *not* a robust
scheduling tool, just a quick sign-up sheet that does the arithmetic. If you need more than that,
use one of the many scheduling services that exist.

The story behind it, and a longer walk-through, is in the article
[Dayfinder: Picking a Day of the Week for a Group](https://holmgrown.com/tsak/articles/dayfinder/).

The page you see on your first visit:

![The login page](docs/dayfinder-login.webp)

And after logging in. Here five people have voted, and Wednesday is the obvious winner:

![The voting page](docs/dayfinder-vote.webp)

## What you need

- A web server that can run CGI scripts.
- Python 3 (tested on 3.11; it uses only the standard library and nothing that was removed in 3.13).
- A directory the web server's user can write to, because SQLite creates its journal file next to
  the database.
- Browsers that can reach `cdn.jsdelivr.net`, which serves the stylesheet (see "Styling" below).

## Standing it up

1. Copy `dayfinder.py` to wherever your web server runs CGI scripts. It must be executable by the
   user the server runs it as (I used mode 700). Where a server runs scripts as their owner
   (suEXEC), ownership and permissions are checked, and a script writable by others is refused.
2. Tell it where to keep its database, by editing the `DB_PATH` line near the top of the script or
   by setting the `DAYFINDER_DB` environment variable. Keep the database, and the error log that
   sits beside it, **outside** the directory the web server publishes. The script creates its
   tables the first time it runs.
3. Decide about HTTPS (next section).
4. Send the group the link.

### HTTP or HTTPS?

When you log in, the script gives your browser a cookie. By default that cookie is marked
`Secure`, so the browser sends it only over HTTPS. That is the right default, because
passwords and logins are exactly what you don't want crossing a network in the clear.

The catch: a browser will not even *keep* a `Secure` cookie that arrives over plain HTTP. If your
server doesn't do HTTPS, **nobody will be able to log in.** They will get the page back with no
error and then be asked to log in again on every click. The script detects this and shows a
yellow notice on the login page, but it can't fix it for you.

If the server already supports HTTPS, use it and ignore the rest of this section. If it doesn't,
and you would rather not stand up certificates for something that will exist for a few days, you
can allow plain HTTP in either of two ways:

- set the environment variable `DAYFINDER_ALLOW_HTTP` to `1` (for Apache, `SetEnv
  DAYFINDER_ALLOW_HTTP 1` when your configuration lets you use it), or
- change this line near the top of the script so that it reads `ALLOW_HTTP = True`:

  ```python
  ALLOW_HTTP = os.environ.get("DAYFINDER_ALLOW_HTTP") == "1"
  ```

With that on, the cookie works over plain HTTP and the login page shows a different notice: *"This
connection is not encrypted... Choose a password you use nowhere else."* That is the whole
trade-off. Over plain HTTP, anyone on the same network as one of your users, such as coffee-shop or
hotel Wi-Fi, could read the nickname, the password, and the login cookie. For a group choosing a
weekday, with everyone told to pick a throwaway password, that is a reasonable risk for a few
days. It is not a reasonable risk for anything else. If the connection really is HTTPS, even when
you have allowed HTTP, the cookie stays `Secure`.

### Taking it down

When the group has chosen a day, **delete the script, the database file, and the error log.** That
is the whole cleanup. Don't leave it running afterward: it is an open login page for as long as it
exists. Logins last a week at most, and everything is in the one database file.

## Settings

Edit the defaults near the top of `dayfinder.py`, or use environment variables.

| Variable | Meaning |
| --- | --- |
| `DAYFINDER_DB` | Path to the SQLite database. Created if it is missing. |
| `DAYFINDER_LOG` | Where tracebacks are appended. Defaults to the database path plus `.errors.log`. |
| `DAYFINDER_ALLOW_HTTP` | Set to `1` if the server has no HTTPS (see above). |

## Styling

The page is styled with [Bootstrap](https://getbootstrap.com/) **6.0.0-alpha.2**, loaded from the
jsDelivr CDN so that the script has no files to install. Bootstrap 6 is an alpha release, so the
script pins that exact version *and* a subresource integrity hash. The browser will only use the
file if it matches, which means it can't change underneath you. If the CDN can't be reached, or
you ever need to update, nothing breaks: the page still works, just unstyled, and the bar chart
loses its colors.

To change versions, edit the `BOOTSTRAP_CSS` and `BOOTSTRAP_SRI` lines near the top of the script.
The hash is the base64 of the SHA-384 of `dist/css/bootstrap.min.css` from that version's npm
package. Note that Bootstrap 6 renamed several classes from Bootstrap 5, so a different major
version needs the class names in the script checked too (the tests will tell you the obvious
ones). The Content-Security-Policy the script sends allows styles only from `cdn.jsdelivr.net`, so
if you host the stylesheet yourself, change that header as well.

The page is a single stacked column on purpose: a stack reads the same on a phone and on a
desktop, and needs no breakpoint classes. (Bootstrap 6 does have responsive classes, but they put
the breakpoint first, such as `md:col`, where Bootstrap 5 had `col-md`.)

## How votes are stored

Three small tables, created automatically: `users` (a nickname and a salted scrypt password hash),
`preference` (one row per person, a column per weekday holding 0 = Can't, 1 = Possible, 2 = Good,
defaulting to 1 so that someone who signs up and never votes counts against no day), and
`sessions` (a hash of each login token and when it expires). You can query the tally yourself:

```sql
SELECT count(*) FROM preference WHERE monday = 0;     -- how many can't do Monday
SELECT count(*) FROM preference WHERE wednesday = 2;  -- how many say Wednesday is good
```

## Security, honestly

It is a few hundred lines written for a small, friendly group, and it is **not a security audit
candidate.** What it does do: every query uses placeholders (the weekday column names come from a
fixed list in the script, never from the request); everything from the database or the request is
escaped on output; passwords are salted scrypt hashes with an eight-character minimum; logins are
random tokens that expire after a week, stored only as hashes, in an `HttpOnly`, `SameSite=Lax`
cookie; anything that changes data needs a form token; a failed login takes a second; and the
response carries a Content-Security-Policy and a few other headers. The tests run it as a real CGI
process against scratch databases, including hostile nicknames, forged and missing form tokens,
expired sessions, and the HTTP and HTTPS cases.

Browsers must accept cookies, since that is all that ties a request to a login. The login
throttle is a speed bump, not rate limiting. For a page that lives for a few days that is enough.
For anything longer-lived, or for people beyond your own group, start with a real framework and
don't write your own login code.

## Tests

```sh
python3 tests/test_cgi.py
```

Standard library only. It takes several seconds, because each failed login takes a second on
purpose, and exits non-zero if any check fails.

## License

MIT. See [LICENSE](LICENSE).
