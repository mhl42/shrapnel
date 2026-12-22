"""Find literal credentials in config values, and keep them out of reports.

Three questions are kept apart, because mixing them is how a secret gets printed.

1. Is this a place where a credential belongs? After a secret-named flag, under a
   secret-named key, in a header value, in a URL's userinfo. Then the whole value is hidden,
   to the end of the argument, whatever it looks like.
2. Is the whole value a pointer to a secret kept elsewhere, in a form that cannot be
   mistaken for the secret: ${NAME}, ${env:NAME}, ${input:id}, {env:NAME}, $env:NAME,
   op://vault/item/field? Only then is it shown. $NAME, %NAME% and a command substitution
   are shown in shell text only (a hook command, a permission rule), where a shell expands
   them. In an argument list nothing expands them, so there they may be the value itself.
3. Does it look like a real credential? Only that decides whether SH002 is raised. A
   placeholder, a short value, a file path or a name that is merely about a secret can stop
   the finding. It never brings a value back on screen.

One place is less certain than the others: a name and a colon in one word, as in
`auth:generate-keys` or `auth-service:v1.2.3`. That is a script, an image tag or a port far
more often than a key and its value, so there the value is hidden only when it looks random,
or when the name says password.

There is also a floor. scrub_args() and scrub_url() existed before this module, and whatever
those older versions kept out of their output, these keep out too, by construction: the old
decision is worked out next to the new one and the stricter of the two is applied. The only
thing shown that the old code hid is a whole-value pointer in one of the forms above.

Nothing here prints or returns a secret value. Every pattern is bounded or anchored, and text
is walked once, so hostile input costs linear time.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import fields, is_dataclass
from enum import Enum
from functools import lru_cache

REDACTED = "<redacted>"

# Key names that usually hold a credential.
SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE)",
    re.IGNORECASE,
)

_ENV_SEGMENTS = {"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PAT", "APIKEY", "CREDENTIAL", "CREDENTIALS", "COOKIE"}
_KEY_PREFIX = {"API", "ACCESS", "PRIVATE", "SECRET", "SIGNING", "ENCRYPTION", "MASTER", "SERVICE", "LICENSE"}


def is_secret_env_name(name: str) -> bool:
    """Segment-based match, so MAX_THINKING_TOKENS or *_SESSION_ID do not count."""
    parts = [p for p in re.split(r"[_\-.]", name.upper()) if p]
    if any(p in _ENV_SEGMENTS for p in parts):
        return True
    return any(p == "KEY" and i > 0 and parts[i - 1] in _KEY_PREFIX for i, p in enumerate(parts)) or (
        len(parts) > 1 and parts[-1] == "KEY"
    )


# ---------------------------------------------------------------- token shapes

# Published prefixes of well-known credentials: (prefix, characters of the body, least length).
_PREFIXED = [
    (r"sk-ant-", "A-Za-z0-9_-", 16),  # Anthropic
    (r"[sr]k_(?:live|test)_", "A-Za-z0-9", 10),  # Stripe secret and restricted keys
    (r"whsec_", "A-Za-z0-9", 20),  # Stripe webhook signing secret
    (r"gh[pousr]_", "A-Za-z0-9", 20),  # GitHub
    (r"github_pat_", "A-Za-z0-9_", 20),
    (r"glpat-", "A-Za-z0-9_-", 20),  # GitLab
    (r"xox[abeoprs]-", "A-Za-z0-9-", 10),  # Slack
    (r"xapp-", "A-Za-z0-9-", 10),
    (r"AIza", "0-9A-Za-z_-", 30),  # Google API key
    (r"ya29\.", "A-Za-z0-9_-", 20),  # Google OAuth access token
    (r"npm_", "A-Za-z0-9", 30),
    (r"pypi-", "A-Za-z0-9_-", 30),
    (r"hf_", "A-Za-z0-9", 30),  # Hugging Face
    (r"dop_v1_", "a-f0-9", 40),  # DigitalOcean
    (r"lin_api_", "A-Za-z0-9", 20),  # Linear
    (r"ntn_", "A-Za-z0-9", 20),  # Notion
    (r"figd_", "A-Za-z0-9_-", 20),  # Figma
    (r"sntrys_", "A-Za-z0-9_=-", 20),  # Sentry
    (r"gsk_", "A-Za-z0-9", 20),  # Groq
    (r"xai-", "A-Za-z0-9", 20),
    (r"r8_", "A-Za-z0-9", 20),  # Replicate
    (r"tvly-", "A-Za-z0-9-", 20),  # Tavily
    (r"pplx-", "A-Za-z0-9", 20),  # Perplexity
    (r"sbp_", "a-f0-9", 20),  # Supabase
]
_AWS_KEY_ID = r"A[KS]IA[0-9A-Z]{16}"  # long-lived and temporary
_PEM = r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----"
_B64URL = "A-Za-z0-9_-"

# A whole value that is clearly a credential, even under an innocent key name. Anchored at
# the start, so the open-ended counts cost one pass. This is the pattern `main` had, with
# more prefixes: substituting it hides the token to its end.
SECRET_VALUE = re.compile(
    "^(?:"
    + "|".join(
        [rf"{p}[{c}]{{{n},}}" for p, c, n in _PREFIXED]
        + [rf"sk-[{_B64URL}]{{16,}}", _AWS_KEY_ID, _PEM,
           rf"SG\.[{_B64URL}]{{16,}}\.[{_B64URL}]{{16,}}",  # SendGrid
           rf"eyJ[{_B64URL}]{{10,}}\.[{_B64URL}]{{10,}}\.[{_B64URL}]{{10,}}"]  # JWT, and JWE with its five parts
    )
    + ")"
)
# The same shapes in the middle of a longer string. Here every count is fixed, so a search
# over hostile text stays linear; _redact_shapes() then takes the rest of the token. In the
# middle of text "sk-" followed by words is often a package or folder name, so there the
# generic shape must contain a digit. "eyJ" starts every base64 JSON object, a JWT included.
_SECRET_INSIDE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(
        [rf"{p}[{c}]{{{n}}}" for p, c, n in _PREFIXED]
        + [rf"sk-(?=[A-Za-z_-]{{0,200}}[0-9])[{_B64URL}]{{16}}", _AWS_KEY_ID, _PEM,
           rf"SG\.[{_B64URL}]{{16,64}}\.[{_B64URL}]{{16}}", rf"eyJ[{_B64URL}]{{17}}"]
    )
    + ")"
)
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.=+~%")
_PEM_END = "PRIVATE KEY-----"


def _redact_shapes(text: str) -> tuple[str, int]:
    """Replace every known token shape, to the end of the token, and count them."""
    out: list[str] = []
    pos = hits = 0
    for m in _SECRET_INSIDE.finditer(text):
        if m.start() < pos:
            continue  # inside a token that is already hidden
        end = m.end()
        if m.group(0).startswith("-----BEGIN"):
            close = text.find(_PEM_END, end)
            end = close + len(_PEM_END) if close >= 0 else len(text)
        else:
            while end < len(text) and text[end] in _TOKEN_CHARS:
                end += 1
        out += [text[pos:m.start()], REDACTED]
        pos = end
        hits += 1
    out.append(text[pos:])
    return "".join(out), hits


# ---------------------------------------------------------------- readable or random

# A credential is random; a script name, an image tag or a dated slug is made of words and
# short numbers. `auth:generate-keys`, `auth-service:v1.2.3-alpine3.19` and
# `stripe-payments-prod-2024-v2` are readable. A UUID, a hash and `hunter2Zq9xK7mP4w` are not.
_PIECE = re.compile(r"[A-Za-z0-9]+")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_RUNS = re.compile(r"[A-Za-z]+|[0-9]+")
_ONE_CASE = re.compile(r"^(?:[A-Z]?[a-z]+|[A-Z]+)$")  # word, Word, WORD
_CAMEL = re.compile(r"^(?:[A-Z]?[a-z]+(?:[A-Z][a-z]{2,})*|[A-Z]+)$")  # also checkSessionTokens
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_NO_VOWEL = re.compile(r"[^aeiouy]{5}")


def _wordlike(letters: str) -> bool:
    """A word has vowels. Five consonants in a row, or hardly any vowel, is a random string."""
    low = letters.lower()
    return len(low) < 6 or (not _NO_VOWEL.search(low) and 5 * sum(c in "aeiouy" for c in low) >= len(low))


def _readable_piece(piece: str) -> bool:
    """One run of letters and digits that reads as a word, a number or a version."""
    if piece.isdigit():
        return len(piece) <= 8
    if piece.isalpha():
        return len(piece) <= 24 and bool(_CAMEL.match(piece)) and _wordlike(piece)
    if len(piece) > 16 or (len(piece) >= 8 and _HEX.match(piece)):
        return False
    runs = _RUNS.findall(piece)  # alpine3, v2, 2025q1, sha256
    return len(runs) <= 3 and all(r.isdigit() or (_ONE_CASE.match(r) and _wordlike(r)) for r in runs)


def _readable(value: str) -> bool:
    """True when every part of the value is a word or a short number. False when in doubt."""
    if not value.isascii() or _UUID.search(value) or _SECRET_INSIDE.search(value):
        return False
    return all(_readable_piece(piece) for piece in _PIECE.findall(value))


# ---------------------------------------------------------------- question 2: pointers

# The only values shown in a credential's place: the whole value names where the secret is,
# in a form that cannot be the secret itself. ${input:id} is how VS Code asks the user.
_POINTER = re.compile(
    r"^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\{(?:env|input):[A-Za-z0-9_.-]+\}|\{env:[A-Za-z0-9_.-]+\}"
    r"|\$env:[A-Za-z_][A-Za-z0-9_]*)$"
)
# A 1Password reference is op://vault/item/field, with an optional section. Text that merely
# starts with op:// is not one, and a part that looks random may be the secret itself.
_OP_REFERENCE = re.compile(r"^op://[^/\s?]+/[^/\s?]+/[^/\s?]+(?:/[^/\s?]+)?(?:\?attribute=[a-z]+)?$")
# In shell text a shell expands these. They must be upper case, as variables that hold
# secrets are: "$uperS3cret" and "%pw%" are passwords. In an argument list nothing expands
# them and "$SECRET1" can be the password, so there they are hidden.
_SHELL_VARIABLE = re.compile(r"^(\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%)$")


def _bare(value: str) -> str:
    """The value without the quotes around it."""
    v = value.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" else v


def is_pointer(value: str) -> bool:
    """True when the whole value points at a secret kept elsewhere."""
    v = _bare(value)
    return bool(_POINTER.match(v) or (_OP_REFERENCE.match(v) and _readable(v[5:])))


def _may_show(value: str, shell: bool) -> bool:
    """What may be printed in a credential's place.

    Everywhere: a pointer. In shell text also $NAME and %NAME%, and the `*` of a permission
    rule pattern, which stands for any text.
    """
    if is_pointer(value):
        return True
    v = _bare(value)
    return shell and bool(_SHELL_VARIABLE.match(v) or (v.rstrip(")") and set(v.rstrip(")")) <= {"*"}))


_VARIABLE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_SHELL_VALUE = re.compile(r"\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|\([^()]*\))|%[A-Za-z_][A-Za-z0-9_]*%|`[^`]*`")


def _from_elsewhere(password: str, shell: bool) -> bool:
    """mysql -p"$PW", curl -u "$NAME:$PW": the password is all of it a variable or a command's output.

    It stays hidden, but no credential is written there. In single quotes a shell expands
    nothing, and a name in mixed case may be a password that starts with a "$".
    """
    v = password.strip('"')
    return bool(_VARIABLE.fullmatch(v) or (shell and _SHELL_VALUE.fullmatch(v)))


# ---------------------------------------------------------------- question 3: is it a credential

# A value that points at another variable instead of holding the secret.
INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{env:[^}]+\}$")
# Wider than a pointer: a shell variable in either case (not mixed, which is what a password
# looks like), a command substitution, a default such as ${VAR:-x}. None of these is a
# literal credential, but only a strict pointer is ever shown.
_WHOLE_REFERENCE = re.compile(
    r"^(\$[A-Z_][A-Z0-9_]*|\$[a-z_][a-z0-9_]*|\$env:[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\$\(.*\)|`.*`|op://.+)$"
)
_EMBEDDED_REFERENCE = re.compile(r"\$\{[^}]{1,200}\}|\{env:[^}]{1,200}\}")
# Text left in a template for the reader to replace.
_PLACEHOLDER = re.compile(
    r"^(<.*>|\*+|x{4,}|\.{3,}|your[-_ ].*|.*[-_ ]here|change[-_]?me|replace[-_]?me|placeholder|todo"
    r"|none|null|true|false|redacted)$",
    re.IGNORECASE,
)


def is_reference(value: str) -> bool:
    """True when the value names a variable, a prompt or a secret store, not the secret itself."""
    v = value.strip()
    return bool(_POINTER.match(v) or _WHOLE_REFERENCE.match(v) or _EMBEDDED_REFERENCE.search(v))


# A secret-sounding key whose last word says the value is about the secret, not the secret.
_POINTER_WORDS = {
    "FILE", "PATH", "DIR", "URL", "URI", "HOST", "ENDPOINT", "DOMAIN", "METHOD", "TYPE", "MODE", "PROVIDER",
    "SCHEME", "FLOW", "REALM", "ISSUER", "AUDIENCE", "SCOPE", "SCOPES", "ENABLED", "DISABLED", "REQUIRED",
    "TTL", "EXPIRY", "EXPIRES", "LIMIT", "COUNT", "LENGTH", "SIZE", "NAME", "USER", "USERNAME",
    "HEADER", "PREFIX", "PORT", "TIMEOUT", "VERSION", "REGION", "ENV", "VAR", "HELPER", "COMMAND", "STDIN", "FD",
}
# ..._ID is an identifier after these words (OAUTH_CLIENT_ID), and a secret after others (VAULT_SECRET_ID).
_ID_OWNERS = {"CLIENT", "KEY", "ACCOUNT", "TENANT", "PROJECT", "APP", "USER", "ORG", "SESSION", "REQUEST", "TRACE"}
_PASSWORD_WORDS = {"PASSWORD", "PASSWD", "PASSPHRASE"}
# "AUTH" is part of these words without meaning a credential.
_AUTH_LOOKALIKES = {"AUTHOR", "AUTHORS", "AUTHORED", "AUTHORITY", "AUTHORITIES"}
# A file path: a known root or a file extension. A base64 secret can start with "/" too
# (an AWS secret key does, one time in 64), so a leading slash alone is not enough.
_FILE_PATH = re.compile(
    r"^(?:~[\\/]|\.{1,2}[\\/]|[A-Za-z]:[\\/]|/(?:run|etc|var|home|Users|opt|usr|tmp|mnt|srv|root|proc|dev|data)/)[^\s]*$"
    r"|^[\\/]?[A-Za-z0-9._ \\/~-]*\.(?:json|pem|key|txt|ya?ml|toml|p12|pfx|crt|cer|der|pub|conf|cfg|ini|env|xml|db|sqlite|jks|kdbx|properties)$"
)
# A relative folder written in lower case, or a host name: `password: config/`, `ghcr.io`.
_FOLDER_OR_HOST = re.compile(r"^[a-z0-9_.-]+(?:/[a-z0-9_.-]*)+$|^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/\S*)?$")


def _dashes(text: str) -> str:
    """Typographic dashes read as the ASCII one and accents are dropped, so a flag cannot hide behind them."""
    if text.isascii():
        return text
    out = []
    for ch in unicodedata.normalize("NFKD", text):
        if 0x2010 <= ord(ch) <= 0x2015 or ord(ch) == 0x2212:
            out.append("-")
        elif not unicodedata.combining(ch):
            out.append(ch)
    return "".join(out)


def _words(key: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", _dashes(key))  # apiKeyFile -> api_Key_File
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.upper()) if w]


def _names_a_secret(words: list[str]) -> bool:
    return bool(SECRET_NAME.search("_".join(w for w in words if w not in _AUTH_LOOKALIKES)))


def _about_the_secret(words: list[str]) -> bool:
    if not words:
        return False
    if words[-1] == "ID":
        return len(words) > 1 and words[-2] in _ID_OWNERS
    return words[-1] in _POINTER_WORDS


def looks_like_inline_secret(key: str, value: object) -> bool:
    """True when a config entry holds a literal credential value."""
    if not isinstance(value, str) or not value.strip():
        return False
    v = value.strip()
    if SECRET_VALUE.match(v) or _SECRET_INSIDE.search(v):
        return True
    if is_reference(v) or _PLACEHOLDER.match(v):
        return False
    if "://" in v and _scrub_url(v, text=True)[1]:
        return True  # DATABASE_URL=postgresql://user:password@host/db
    words = _words(key)
    if not _names_a_secret(words):
        return False
    if _about_the_secret(words) or _FILE_PATH.match(v) or _FOLDER_OR_HOST.match(v):
        return False  # GITHUB_TOKEN_FILE, AUTH_METHOD, GOOGLE_APPLICATION_CREDENTIALS=/path/key.json
    if any(p in w for w in words for p in _PASSWORD_WORDS):  # PGPASSWORD, dbPassword
        return True  # a password is a secret however short it is
    return len(v) >= 12 and " " not in v


def bearer_in_header(value: object) -> bool:
    if not isinstance(value, str):
        return False
    m = re.match(r"^\s*(Bearer|Basic|token)\s+(\S+)", value, re.IGNORECASE)
    return bool(m and not is_reference(m.group(2)) and not _PLACEHOLDER.match(m.group(2)))


# ---------------------------------------------------------------- URLs

_SECRET_PARAMS = {"TOKEN", "KEY", "APIKEY", "SECRET", "PASSWORD", "PASSWD", "PWD", "AUTH", "SIG", "SIGNATURE",
                  "JWT", "BEARER", "CREDENTIAL", "CREDENTIALS", "SESSION", "SID", "JSESSIONID", "PHPSESSID", "SESSIONID", "SESSID"}
# Run-together names: authtoken, accesstoken, secretkey. "key" needs a word in front that
# says whose key it is, or "monkey" would count.
_PARAM_SUFFIX = re.compile(r"(token|secret|password|passwd|auth|signature|jwt)$"
                           r"|(?:api|access|secret|private|auth|session|client|app|master|signing|license)key$")
_OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_.~=:%+-]{20,}$")
_SCHEME = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://")  # the look-behind keeps the search linear
_LOGIN = re.compile(_SCHEME.pattern + r"([^/?#]+)@")  # a URL up to the end of its userinfo
_SESSION_PARAMS = frozenset({"JSESSIONID", "PHPSESSID", "SESSIONID", "SESSID", "SID", "SIG", "SIGNATURE", "JWT", "PWD"})
_LOGIN_SCHEMES = ("ssh", "git+ssh", "ssh+git", "sftp", "scp", "rsync", "git")


@lru_cache(maxsize=4096)
def _secret_param(name: str) -> bool:
    return bool(_SECRET_PARAMS & set(_words(name)) or _PARAM_SUFFIX.search(name.lower()))


@lru_cache(maxsize=4096)
def _session_param(name: str) -> bool:
    """A parameter whose name alone says it is a session id, a signature or a password: ;sid=, ;pwd=."""
    words = _words(name)
    return len(words) == 1 and words[0] in _SESSION_PARAMS


def _params_have_credential(params: str) -> bool:
    for pair in re.split(r"[&;]", params):
        name, eq, value = pair.partition("=")
        if eq and value and _secret_param(name) and not is_reference(value) and not _PLACEHOLDER.match(value):
            return True
    return False


def _opaque(segment: str) -> bool:
    """A long path segment of mixed letters and digits: a capability URL keeps its secret there.

    A UUID, a hash and a random string count. A slug of words and dates, such as
    stripe-payments-prod-2024-v2, does not.
    """
    return bool(
        _OPAQUE_SEGMENT.match(segment)
        and sum(c.isdigit() for c in segment) >= 3
        and sum(c.isalpha() for c in segment) >= 3
        and not _readable(segment)
    )


def _path_segment(segment: str, web: bool) -> tuple[str, bool]:
    """One path segment without its secrets: a token, an opaque blob, a ;key=value parameter.

    Also says whether a parameter held a definite credential, as in /app;jsessionid=...
    """
    if _SECRET_INSIDE.search(segment) or (web and _opaque(segment)):
        return REDACTED, False
    name, semi, params = segment.partition(";")
    if not semi:
        return segment, False
    kept = [p.partition("=")[0] + "=" + REDACTED if "=" in p and _secret_param(p.partition("=")[0]) else p
            for p in params.split(";")]
    return name + ";" + ";".join(kept), _params_have_credential(params)


def _scrub_url(url: str, text: bool) -> tuple[str, bool]:
    """Return the URL without its secrets, and whether it held a definite credential.

    `text` is for a URL met inside a command line: the query and fragment leave a marker, and
    a login name on an ssh-style URL stays. A config `url` field loses userinfo, query and
    fragment outright, as it always did.
    """
    head, sep, rest = url.partition("//")
    if not sep:
        head, rest = "", url  # mcp.example.com/sse?token=... and https:/host/x: all of it is read
    head += sep
    scheme = head[:-3].lower()
    cut = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    authority, tail = rest[:cut], rest[cut:]
    userinfo, at, host = authority.rpartition("@")
    found = False
    if at:
        _, colon, password = userinfo.partition(":")
        literal = not is_reference(password if colon else userinfo)
        if text and not colon and (scheme in _LOGIN_SCHEMES or userinfo == "git"):
            host = userinfo + "@" + host  # ssh://git@host: a login name, not a secret
        else:
            host = REDACTED + "@" + host
            # In a config `url` field any userinfo counts, as before. In a command line a bare
            # user name is hidden too, but only a password or a token-length name is reported.
            found = literal and (not text or bool(colon and password) or len(userinfo) >= 16)
    else:
        # A password may hold "/", which ends the authority early. If an "@" follows before the
        # query, everything up to the last one is hidden. Hiding is cheap; SH002 is not raised.
        before_query = re.split(r"[?#]", tail, maxsplit=1)[0]
        if ":" in authority and "@" in before_query:
            host = REDACTED + "@"
            tail = tail[tail.rindex("@", 0, len(before_query)) + 1:]
    # jdbc:sqlserver://db:1433;user=sa;password=...: parameters after the host, where a path would
    # start. From a secret one whose value looks like a credential on, the rest of the URL is
    # hidden, since a password may hold ";" or "/". So is a session id or a signature that
    # looks random (;jsessionid=, ;sid=, ;sig=), and a password named ;pwd=, unless it is a
    # pointer or a placeholder. A readable one, such as ;SID=ORCL for a database, stays.
    name, semi, params = host.partition(";")
    kept = []
    for pair in params.split(";") if semi else ():
        key, eq, value = pair.partition("=")
        if eq and _secret_param(key) and (_credential(key, value) or (
                _session_param(key) and (_password_key(key) or not _readable(value)) and _params_have_credential(pair))):
            kept.append(key + "=" + REDACTED)
            found, tail = True, ""
            break
        kept.append(pair)
    host = name + semi + ";".join(kept)
    tail, _, fragment = tail.partition("#")
    path, _, query = tail.partition("?")
    web = scheme.startswith(("http", "ws")) or not sep
    if _SECRET_INSIDE.search(path):
        found = True
    segments = [_path_segment(seg, web) for seg in path.split("/")]
    path = "/".join(shown for shown, _ in segments)
    found = found or any(hit for _, hit in segments)
    found = found or _params_have_credential(query) or _params_have_credential(fragment)
    found = found or bool(_SECRET_INSIDE.search(query) or _SECRET_INSIDE.search(fragment))
    out = head + host + path
    if text:  # inside a command line, show that something was there
        out += ("?" + REDACTED if query else "") + ("#" + REDACTED if fragment else "")
    return out, found


def url_has_credential(url: str) -> bool:
    # Without "//" the reading above is a guess at where the host ends, so the old test, kept
    # at the end of this module, still counts there: it reported these URLs before.
    return _scrub_url(url, text=False)[1] or ("//" not in url and _old_url_has_credential(url))


def scrub_url(url: str) -> str:
    """Drop userinfo, query string and fragment, which often carry tokens, and token-like path segments.

    The old rule for a login, anything between "//" and the next "@", is applied to the whole
    text before this module's own reading and again after it. So a login is hidden wherever
    it stands, as it always was: after three slashes, with no scheme, in the middle of a path.
    """
    hidden = "//" + REDACTED + "@"
    shown = _OLD_LOGIN.sub(hidden, _scrub_url(_OLD_LOGIN.sub(hidden, url), text=False)[0])
    return shown.split("?", 1)[0]  # the old rule for a query string, whatever the URL looks like


# ---------------------------------------------------------------- question 1: where a credential belongs

_KEY_RUN = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+")
_KEY_LAST = re.compile(_KEY_RUN.pattern + "$")  # the key that ends a word: $env:API_KEY, $token
_FLAG = re.compile(r"^--?[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SCHEMES = {"BEARER", "BASIC", "TOKEN", "DIGEST", "NEGOTIATE"}
# The word after one of these flags is not the credential: --password-stdin reads it from
# standard input, --token-file names a file.
_NOT_A_VALUE = {"STDIN", "FILE", "FD", "ENV", "NAME"}
_SHORT_SECRET_FLAGS = {"KEY", "PAT", "PASS", "PWD"}
_MYSQL = ("mysql", "mysqldump", "mysqladmin", "mariadb")
# After `name:` a value made of these characters may be a script name, an image tag or a port.
_PLAIN_VALUE = re.compile(r"^[A-Za-z0-9._/@+:-]+$")
_PROSE_WORD = re.compile(r"^[A-Za-z][a-z']{0,19}[.,;:!?]?$")

# Where one command ends and the next begins, and the words that stand in front of a command.
# The rules for one program (curl -u, mysql -p, sshpass -p) follow the program wherever it
# stands in the line, and nothing else: in `find /var/lib/mysql -print` mysql is not a command.
_SEPARATORS = frozenset({"&&", "||", ";", "|", "|&", "&", "--"})
_OPERATORS = _SEPARATORS - {"--"} | {"<", ">", ">>", "<<", "<<<", "2>", "2>>", "&>", "2>&1"}
_WRAPPERS: dict[str, frozenset[str]] = {  # each with its flags that take a value
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t"}),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "-C"}),
    "exec": frozenset({"-a"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-d", "-s", "-E"}),
    "timeout": frozenset({"-s", "-k"}),
    "watch": frozenset({"-n"}),
    **{name: frozenset() for name in ("nohup", "time", "command", "builtin", "if", "then", "elif", "else", "while",
                                      "until", "do", "!", "{", "(")},
}
_CONTAINER_TOOLS = ("docker", "podman", "nerdctl")  # docker [compose] exec [options] container command
_EXEC_VALUE_FLAGS = frozenset({"-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--detach-keys", "--index"})
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CURL_CLUSTER = re.compile(r"^-[A-Za-z#]{1,8}u$")  # -sSu name:password
# A separator with no space after it, and the word that follows: /srv&&curl, true;mysql, x|curl.
# The word is outside quotes, since it holds none, and the separator is not escaped. It may be
# empty, when the separator ends its word: /srv&& curl.
_GLUED = re.compile(r"(?<!\\)(?:&&|[;|])([^;|&\"'`]*)$")
_FOLLOWED = frozenset({"curl", "sshpass", *_MYSQL, *_WRAPPERS, *_CONTAINER_TOOLS})


@lru_cache(maxsize=4096)
def _secret_key(key: str) -> bool:
    """A key such as API_TOKEN, X-Api-Key or dbPassword: its value is a credential."""
    words = [w for w in _words(key) if w not in _AUTH_LOOKALIKES]
    return bool(words) and (_names_a_secret(words) or is_secret_env_name("_".join(words)) or words == ["PWD"])


@lru_cache(maxsize=4096)
def _password_key(key: str) -> bool:
    """A key that names a password: its value is a secret however short and readable it is."""
    words = _words(key)
    return bool(words) and (any(p in w for w in words for p in _PASSWORD_WORDS) or words[-1] in ("PWD", "PASS"))


def _credential(key: str, value: str) -> bool:
    """Where a key is less certain than in `KEY=value`: does its value look like a credential?

    It does when it would be reported and is random, or stands under a name that says
    password, as after a name and a colon. A word, a number, a pointer, a placeholder and a
    path do not, so `"tokens":5` and `"apiKeyName":"primary"` stay as written there. In
    "Bearer <token>" the token is the value.
    """
    scheme, space, rest = value.partition(" ")
    if space and rest.strip() and scheme.upper() in _SCHEMES:
        value = rest.strip()
    if len(value) < 7 and not _password_key(key):
        return False  # shorter than any value reported under a name that does not say password
    return (_password_key(key) or not _readable(value)) and looks_like_inline_secret(key, value)


@lru_cache(maxsize=4096)
def _ends_in_pass(key: str) -> bool:
    """MYSQL_PWD, DB_PASS, smtp.pass: PWD or PASS after another word. PWD, PASS and OLDPWD are not."""
    words = _words(key)
    return len(words) > 1 and words[-1] in ("PWD", "PASS")


_VALUE_START = re.compile(r"[^\s;&|=\"'`]{0,300}")  # an unquoted value, up to where a shell or a list would end it
_DRIVE = re.compile(r"^[A-Za-z]:")
_FOLDER_START = re.compile(r"^([A-Za-z][A-Za-z_.-]+)[\\/]")  # out/, Build\, node_modules/
_PASS_END = re.compile(r"(?:PASS|PWD)(?=[\"']?[=:])", re.IGNORECASE)
_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _password_variable(key: str, value: str) -> bool:
    """DB_PASS=...: a password when its value looks random.

    Random here means letters and digits mixed: three or more of each, as for an opaque path
    segment, or a run of eight or more letters and digits with two digits or more in it, in a
    value that reads as no word, number or version. FIRST_PASS=1, LAST_PASS=1734789600,
    RENDER_PASS=depth, RENDER_PASS=GBuffer2, SHADER_PASS=pass_0x1F and OCR_PASS=v2.1.0-rc3 are
    left as they are, and so is a file path. Under a name that ends in PWD a value that starts
    with /, ~, ., a variable ($, %, a backtick) or a drive, or a relative path whose first part
    is a word, is a folder: BUILD_PWD=/workspace/3f2a1b9/src, WORK_PWD=$HOME/w/3f2a1b9c,
    OUT_PWD=Build/3f2a1b9c. A random value that holds a slash seldom starts with a word. Only
    the value's start is read: what stands in quotes, or else up to a space, ";", "&", "|" or "=".
    """
    if not _ends_in_pass(key):
        return False
    value = value[:301]
    if value[:1] in ("\"", "'"):
        close = value.find(value[0], 1)
        v = value[1:close] if close > 0 else value[1:]
    else:
        v = _VALUE_START.match(value).group(0)
    if key.upper().endswith("PWD") and (v.startswith(("/", "~", ".", "$", "%", "`")) or _DRIVE.match(v) or _FOLDER_OR_HOST.match(v)
                                        or ((first := _FOLDER_START.match(v)) and _readable(first.group(1)))):
        return False
    mixed = (sum(c.isdigit() for c in v) >= 3 and sum(c.isalpha() for c in v) >= 3) or any(
        len(p) >= 8 and sum(c.isdigit() for c in p) >= 2 and sum(c.isalpha() for c in p) >= 3 for p in _PIECE.findall(v))
    return mixed and not _readable(v) and not _FILE_PATH.match(v)


def _password_variable_end(word: str) -> int:
    """Where the value starts in DB_PASS=<random>, $env:DB_PASS='<random>' or "DB_PASS":"<random>".

    The name is the run of name characters that ends at the "=", wherever it stands in the
    word, or a name in quotes before a colon, as in JSON. 0 when the word holds none.
    """
    for m in _PASS_END.finditer(word):
        end = m.end()
        quote = word[end] if word[end] in "\"'" else ""
        sep = end + len(quote)
        if (word[sep] == ":") != bool(quote):
            continue  # "=" after a bare name, ":" after a quoted one
        start = end
        while start and word[start - 1] in _KEY_CHARS:
            start -= 1
        if quote and (not start or word[start - 1] != quote):
            continue
        key = word[start:end]
        if not _secret_key(key) and _password_variable(key, word[sep + 1:sep + 302]):
            return sep + 1
    return 0


@lru_cache(maxsize=4096)
def _secret_flag(word: str) -> bool:
    """A bare flag whose next argument is a credential: --token, --api-key, --passphrase, --key."""
    flag = _dashes(word)
    if not _FLAG.match(flag):
        return False
    words = [w for w in _words(flag) if w not in _AUTH_LOOKALIKES]
    if not words or words[-1] in _NOT_A_VALUE:
        return False
    return _secret_key(flag) or words[-1] in _SHORT_SECRET_FLAGS


@lru_cache(maxsize=4096)
def _flag_about_a_secret(word: str) -> bool:
    """Any flag with a secret in its name, --password-stdin and --with-token included."""
    flag = _dashes(word)
    return bool(_FLAG.match(flag)) and _names_a_secret(_words(flag))


def _spaced_key(word: str) -> str:
    """The key in a word followed by an "=" standing alone, or nothing.

    The key ends the word ($env:API_KEY, password, $env:MYSQL_PWD), or is the whole word in
    quotes, as in a PowerShell table (@{ "Authorization" = ... }). It names a secret or ends
    in PASS or PWD. A quoted variable, as in `[ "$API_KEY" = "" ]`, is no key.
    """
    if len(word) > 2 and word[0] in "\"'" and word[-1] == word[0]:
        key = word[1:-1] if _KEY_RUN.fullmatch(word, 1, len(word) - 1) else ""
    else:
        named = _KEY_LAST.search(word)
        key = named.group(0) if named else ""
    return key if key and (_secret_key(key) or _ends_in_pass(key)) else ""


def _program(word: str) -> str:
    return re.split(r"[\\/]", word.strip("\"'"))[-1].lower().removesuffix(".exe")


def _followed(word: str) -> bool:
    return _program(word.lstrip("$(`")) in _FOLLOWED


def _glued_start(words: list[str]) -> bool:
    """Does a command with rules here start after a separator inside a word?

    It does in /srv&&curl, and in `/srv&& curl` and `/srv&&NAME=value curl`, where the program
    is the next word that is not NAME=value.
    """
    after = ""  # the next word that is not NAME=value
    for word in reversed(words):
        # One that stands alone, and a ";" that ends a word, are read as separators already.
        if (";" in word or "|" in word or "&&" in word) and word not in _SEPARATORS:
            m = _GLUED.search(word)
            part = m.group(1) if m else None
            if part == "" and word.endswith(";"):
                part = None
            if part is not None and (_followed(part) if part and not _ASSIGNMENT.match(part) else _followed(after)):
                return True
        if not _ASSIGNMENT.match(word):
            after = word
    return False


def _new_command(where: dict) -> None:
    where.update(command=True, program="", wrapper=None, skip=0, exec=0, secret_flag=False)


def _track(where: dict, word: str) -> None:
    """Follow which program the words belong to: where["program"], empty until it is known."""
    if len(word) > 1 and word.startswith(("$(", "`", "(")):
        _new_command(where)  # echo $(mysql ...): a command starts inside the brackets
    if where["skip"]:
        where["skip"] -= 1
    elif word in _SEPARATORS:
        _new_command(where)
    elif where["exec"]:
        if where["exec"] == 1:
            if word == "exec":
                where["exec"] = 2
            elif word != "compose" and not word.startswith("-"):
                where["exec"] = 0  # docker run, docker build: no command of ours follows
        elif word.startswith("-"):
            where["skip"] = int(word in _EXEC_VALUE_FLAGS)
        else:
            _new_command(where)  # that was the container, and a command follows it
    elif where["command"]:
        if word.startswith("-"):
            where["skip"] = int(bool(where["wrapper"]) and word in _WRAPPERS[where["wrapper"]])
        elif not _ASSIGNMENT.match(word):  # NAME=value stands in front of a command
            name = _program(word.lstrip("$(`"))
            if name in _WRAPPERS:
                where["wrapper"] = name
            elif not (where["wrapper"] == "timeout" and name[:1].isdigit()):  # timeout 5 curl ...
                where.update(command=False, program=name, wrapper=None, exec=int(name in _CONTAINER_TOOLS))


def _closing_quote(text: str, start: int) -> int:
    """Index of the quote that closes the one at `start`, or -1."""
    quote, i, n = text[start], start + 1, len(text)
    while i < n:
        if text[i] == "\\" and quote == '"' and i + 1 < n:
            i += 2
        elif text[i] == quote:
            return i
        else:
            i += 1
    return -1


def _split(text: str) -> list[str]:
    """Shell-like words with the white space between them, so "".join() gives the text back.

    A quoted stretch stays inside its word, spaces and all. Even indexes are white space
    (possibly empty), odd indexes are words.
    """
    parts: list[str] = []
    unclosed: set[str] = set()  # once a quote type has no partner, none later has one either
    i, n = 0, len(text)
    while i < n:
        j = i
        while j < n and text[j].isspace():
            j += 1
        parts.append(text[i:j])
        i = j
        while j < n and not text[j].isspace():
            if text[j] in "\"'" and text[j] not in unclosed:
                close = _closing_quote(text, j)
                if close < 0:
                    unclosed.add(text[j])
                j = close + 1 if close >= 0 else j + 1
            else:
                j += 1
        if j > i:
            parts.append(text[i:j])
        i = j
    return parts


def _later_login(login: re.Match) -> tuple[str, str, str]:
    """The userinfo of a URL found by _LOGIN, split at its colon. Empty for ssh://git@host, which logs in by name."""
    userinfo = login.group(1)
    name, colon, password = userinfo.partition(":")
    if not colon and (name == "git" or login.group(0)[:login.start(1) - login.start() - 3].lower() in _LOGIN_SCHEMES):
        return "", "", ""
    return userinfo, colon, password


def _scrub_word(word: str, state: dict) -> tuple[str, bool]:
    """One word that is not in a credential's place by position: look inside it."""
    if len(word) < 14 and "=" not in word and ":" not in word:
        return word, False  # too short for a token, and no key in front of a value
    if SECRET_VALUE.match(word):
        return REDACTED, True
    probe = word
    if not word.isascii():
        probe = _dashes(word)  # tökén=... is read as token=...
        if len(probe) != len(word):
            probe = word
    scheme = _SCHEME.search(word) if "://" in word else None
    # {"url":"https://h","apiKey":"..."}: a URL in quotes ends at the quote that closes it.
    closed = min((at for at in (word.find(q, scheme.end()) for q in "\"'") if at >= 0), default=len(word)) if scheme else 0
    after_url = None  # where the value of a key after such a URL starts
    backslash = "\\" in word
    readable_tail = False
    for run in _KEY_RUN.finditer(probe):
        if scheme and run.start() >= scheme.start():
            if closed == len(word):
                break  # inside a URL the colons belong to it: auth.example.com:8443
            if run.start() < closed:
                continue
        end = run.end()
        quoted = end < len(word) and word[end] in "\"'"
        if quoted:
            end += 1  # "password":"..."
        escaped = backslash and word.startswith('\\"', end)
        if escaped:
            end += 2  # {\"password\":\"...\"} inside double quotes
        if end >= len(word) or word[end] not in "=:" or word.startswith(("::", "://"), end):
            continue
        key = run.group(0)
        if not (_secret_key(key) or (key.startswith("-") and _secret_flag(key))):  # --key=... as --key ...
            continue
        if escaped or (scheme and run.start() > closed):
            # A key between escaped quotes was not read at all, and what follows a URL was read as
            # part of it, so both are new ground. Such a key counts when its value is in quotes
            # of the same kind and looks like a credential, and then ends the search.
            if escaped:
                start = end + 3
                opened = word.startswith('\\"', end + 1)
                close = word.find('\\"', start) if opened else -1
                if close < 0 and (end + 1 == len(word) or (opened and word[start:].upper() in _SCHEMES)):
                    # {\"token\": \"...\"} and \"Bearer ...\": the value is in the next word, and
                    # is read as after a name in quotes and a colon.
                    state["after"], state["key"] = ("quoted" if end + 1 == len(word) else "escaped-scheme"), key
                    break
            else:
                start = end + 2
                close = _closing_quote(word, end + 1) if word[end + 1:start] in ("\"", "'") else -1
            if close < 0 or not _credential(key, word[start:close]):
                continue
            if scheme and run.start() > closed:
                after_url = end + 1
                break
            return _redact_shapes(word[:end + 1])[0] + REDACTED, True
        if readable_tail and word[end] == ":" and not _password_key(key):
            continue  # part of a value already found readable
        value = word[end + 1:]
        if not value:
            # "Authorization:" opening a header hides the rest of it. Later in a line only a scheme
            # word after it, such as Bearer, says a credential follows, and after a name in quotes a
            # quoted value that looks like a credential, as in JSON. "--token=" hides the next word.
            state["after"] = "next" if word[end] == "=" else ("rest" if state["first"] else "quoted" if quoted else "scheme")
            state["key"] = key
            return word, False
        if _may_show(value, state["shell"]) or (_words(key) == ["PWD"] and _FILE_PATH.match(_bare(value))):  # PWD=/srv/app is a folder
            return word, False
        if word[end] == ":":
            if len(value) < 12 and _bare(value).upper() in _SCHEMES:  # Authorization:Bearer, and the credential after it
                state["after"], state["key"] = ("rest" if state["first"] else "next"), key
                return word, False
            # A name with a colon is not always a key: npm run auth:generate-keys, an image tag
            # auth-service:v1.2.3, host:port, plugin:skill. Only a value that looks random is one.
            if not quoted and not _password_key(key) and _PLAIN_VALUE.match(value) and _readable(value):
                readable_tail = True
                continue
        state["value_at"] = end + 1
        return word[:end + 1] + REDACTED, looks_like_inline_secret(key, _bare(value))
    if scheme:
        url, found = _scrub_url(word[scheme.start():], text=True)
        if after_url is not None:
            # The value is hidden to the end of the word. What stands in front of it is shown as
            # the reading above shows it, and where the two differ nothing after the scheme is.
            front = _scrub_url(word[scheme.start():after_url], text=True)[0]
            front = front if url.startswith(front) else scheme.group(0)
            url, found = front if front.endswith(REDACTED) else front + REDACTED, True
        # https://name:password@h1,https://name:password@h2: that was the reading of one URL. A login
        # on a later URL in the word is hidden as the first one is, and its password is reported,
        # also where the reading above hid it as part of the first URL. A pointer stays as written.
        shown, last = [], 0
        for login in _LOGIN.finditer(url, 1):
            userinfo, colon, password = _later_login(login)
            if userinfo and not _may_show(password if colon else userinfo, state["shell"]):
                shown += [url[last:login.start(1)], REDACTED]
                last = login.end(1)
        if not found:
            for login in _LOGIN.finditer(word, scheme.end()):
                userinfo, colon, password = _later_login(login)
                if (colon and password or len(userinfo) >= 16) and not is_reference(password if colon else userinfo):
                    found = True
                    break
        return word[:scheme.start()] + "".join(shown) + url[last:], found
    out, hits = _redact_shapes(word)
    return out, bool(hits)


def _substitution(words: list[str], gaps: list[str] | None, i: int, at: int, depth: int, state: dict) -> tuple[int, str, bool] | None:
    """A value that is a command substitution, $(...) or backticks, ending where its word ends.

    It says where the secret comes from, so it is shown whole, over as many words as it
    runs, with the command inside it scrubbed like any other. Returns the index of its last
    word, the text to show and whether a credential was found in it. None when the value is
    something else; after one that does not close no other is tried, to keep the walk linear.
    """
    first = words[i][at:]
    quote = '"' if first.startswith('"') else ""
    body = first[len(quote):]
    opener = "$(" if body.startswith("$(") else "`" if body.startswith("`") else ""
    if not opener or gaps is None or depth >= 4 or state["stuck"]:
        return None
    closer = ")" if opener == "$(" else "`"
    pieces: list[str] = []
    text, k, level = body[len(opener):], i, 1
    while True:
        end = -1
        if closer == "`":
            end = text.find("`")
        else:
            for j, ch in enumerate(text):
                level += (ch == "(") - (ch == ")")
                if level == 0:
                    end = j
                    break
        if end >= 0:
            after = text[end + 1:]
            if after not in (quote, quote + ";"):
                break
            pieces.append(text[:end])
            shown, hit = _scrub_level("".join(pieces), depth + 1, True)
            return k, quote + opener + shown + closer + after, hit
        k += 1
        if quote or k >= len(words):
            break
        pieces += [text, gaps[k]]
        text = words[k]
    state["stuck"] = True
    return None


def _prose(key: str, rest: list[str]) -> bool:
    """`password: do not log it anywhere` is a sentence, not a header with its value."""
    return (
        key.isalpha() and key.islower() and key != "cookie" and not key.startswith("authoriz")
        and len(rest) >= 3 and rest[0].upper() not in _SCHEMES and all(_PROSE_WORD.match(w) for w in rest)
    )


def _scrub_sequence(words: list[str], depth: int, shell: bool, gaps: list[str] | None = None,
                    first: list[str | None] | None = None) -> tuple[list[str | None], bool]:
    """Hide credentials in a run of words: arguments, or the words of one command line.

    `gaps` is the white space in front of each word, when the words come from text. `first` is
    the result of the first reading, given for the second, in which a separator inside a word
    starts a command. Returns the words to print (None for one that is dropped) and whether a
    credential was certain.
    """
    glued = first is not None
    out: list[str | None] = []
    found = False
    state = {"after": None, "key": "", "first": True, "shell": shell, "value_at": None, "stuck": False}
    where: dict = {}
    _new_command(where)
    login_seen = False
    i = 0
    while i < len(words):
        word = words[i]
        after, key = state["after"], state["key"]
        state["after"] = None
        if gaps is not None and i and "\n" in gaps[i] and not words[i - 1].endswith("\\"):
            _new_command(where)  # a new line is a new command
        if after == "rest" and _prose(key, words[i:]):
            after = None
        if after in ("quoted", "escaped-scheme"):
            # {"user": "bob", "password": "..."}: after a name in quotes and a colon, a value in
            # quotes that looks like a credential is one. Anything else is read as after a bare name.
            # Between escaped quotes the value ends at \", and after \"Bearer it starts the word.
            value = None
            if after == "escaped-scheme":
                close = word.find('\\"')
                value = word[:close] if close > 0 else None
            elif word.startswith('\\"'):
                close = word.find('\\"', 2)
                value = word[2:close] if close >= 2 else None
                if close < 0 and word[2:].upper() in _SCHEMES and i + 1 < len(words):
                    out.append(word)  # {\"Authorization\": \"Bearer ...\"}: the token is in the next word
                    state["after"], state["key"], state["first"] = "escaped-scheme", key, False
                    i += 1
                    continue
            elif word.startswith(("\"", "'")):  # an argument can be empty
                close = _closing_quote(word, 0)
                value = word[1:close] if close > 0 else None
            after = "quoted-value" if value is not None and _credential(key, value) else "scheme" if after == "quoted" else None
        if after == "spaced":
            # $env:API_KEY = '...', @{ Authorization = 'Bearer ...' }: after a secret-named key and an
            # "=" standing alone, the next word is its value when it looks random. A readable word,
            # a pointer and a placeholder are left, as `[ $TOKEN = x ]` and `password = required` are.
            close = _closing_quote(word, 0) if word.startswith(("\"", "'")) else -1
            value = word[1:close] if close > 0 else word
            scheme, space, rest = value.partition(" ")
            kept = (word[:1] if close > 0 else "") + scheme + " " if space and scheme.upper() in _SCHEMES else ""
            value = rest if kept else value
            if _secret_key(key):
                after = "spaced-value" if value and not _readable(value) and looks_like_inline_secret(key, value) else None
            else:  # $env:MYSQL_PWD = '...': as for DB_PASS=...
                after = "spaced-value" if _password_variable(key, value) else None
        if after == "scheme":
            # `--header Authorization: Bearer VALUE` as separate words, or with "Bearer VALUE" as one.
            scheme, space, value = word.partition(" ")
            if scheme.upper() in _SCHEMES and (value.strip() or (not space and i + 1 < len(words))):
                if space:
                    out.append(scheme + " " + REDACTED)
                    found = found or (not is_reference(value) and not _PLACEHOLDER.match(value.strip()) and len(value.strip()) >= 8)
                else:
                    out.append(word)
                    state["after"], state["key"] = "next", key
                state["first"] = False
                i += 1
                continue
            after = None
        if after == "rest":
            # A header: keep a scheme word such as Bearer, hide everything after it.
            rest = words[i:]
            if len(rest) > 1 and rest[0].upper() in _SCHEMES:
                out.append(rest[0])
                rest = rest[1:]
            value = " ".join(rest)
            if len(rest) == 1 and _may_show(value, shell):
                out.append(value)
            else:
                out.append(REDACTED)
                found = found or (not is_reference(value) and not _PLACEHOLDER.match(value) and len(value) >= 8)
            out += [None] * (len(rest) - 1)
            break
        if after == "quoted-value":
            out.append(REDACTED)
            found = True
        elif after == "spaced-value":
            out.append(kept + REDACTED)
            found = True
        elif after in ("next", "userpass"):
            if _may_show(word, shell):
                out.append(word)
            elif shell and after == "next" and word in _OPERATORS:
                # A redirect or the end of the command, not a value: gh auth login --with-token < file
                out.append(word)
                _track(where, word)
                if word == "<<<":
                    state["after"], state["key"] = "next", key  # but a here-string is the value itself
            elif shell and after == "next" and (span := _substitution(words, gaps, i, 0, depth, state)):
                out.append(span[1])  # --token $(cat file)
                out += [None] * (span[0] - i)
                found = found or span[2]
                i = span[0]
            elif after == "userpass" and ":" in word:
                out.append(word.split(":", 1)[0] + ":" + REDACTED)  # curl -u name:password
                found = found or not _from_elsewhere(word.split(":", 1)[1], shell)
            elif _FLAG.match(_dashes(word)):
                # A flag where the value was expected: --no-auth --token VALUE. Whichever flag
                # the value belongs to, it must not be the one word left showing, so the flag
                # is hidden as the value it may be and the word after it is hidden as well.
                out.append(REDACTED)
                state["after"], state["key"] = "next", (word if _secret_flag(word) else key)
            else:
                out.append(REDACTED)
                found = found or looks_like_inline_secret(key, _bare(word))
        else:
            _track(where, word)
            program = where["program"]
            if word.startswith("-") and not where["secret_flag"] and _flag_about_a_secret(word):
                where["secret_flag"] = True
            if (program in _MYSQL or program == "sshpass") and word.startswith("-p") and not word.startswith("--") and len(word) > 2:
                out.append("-p" + REDACTED)  # mysql -pPASSWORD, with no space
                found = found or not _from_elsewhere(word[2:], shell)
            elif program == "curl" and len(word) > 2 and (word.startswith("--user=") or (word.startswith("-u") and not word.startswith("--"))):
                flag = "--user=" if word.startswith("--") else "-u"  # curl -uname:password
                name, colon, password = word[len(flag):].partition(":")
                if _may_show(word[len(flag):], shell):
                    out.append(word)
                else:
                    out.append(flag + (name + ":" if colon else "") + REDACTED)
                    found = found or (bool(colon) and not _from_elsewhere(password, shell))
            elif program == "curl" and (word in ("-u", "--user") or _CURL_CLUSTER.match(word)):
                out.append(word)
                state["after"] = "userpass"
            elif program == "sshpass" and word == "-p":
                out.append(word)
                state["after"], state["key"] = "next", "password"
            elif word.startswith("<<<") and where["secret_flag"]:
                # docker login --password-stdin <<< VALUE: the here-string is what the flag reads.
                value = word[3:]
                if not value:
                    out.append(word)
                    state["after"], state["key"] = "next", "password"
                elif _may_show(value, shell):
                    out.append(word)
                else:
                    out.append("<<<" + REDACTED)
                    found = found or (not is_reference(_bare(value)) and len(_bare(value)) >= 8)
            elif _secret_flag(word):
                out.append(word)
                state["after"], state["key"] = "next", word
            elif login_seen and word.lower() in ("password", "passwd"):
                out.append(word)  # netrc: machine H login U password P
                state["after"], state["key"] = "next", "password"
            elif depth < 4 and len(word) >= 2 and word[0] in "\"'" and _closing_quote(word, 0) == len(word) - 1:
                # A quoted stretch is one argument: a header, or a command line handed to a shell.
                if glued and first[i] is not None:
                    out.append(first[i])  # it reads the same whichever program it belongs to
                else:
                    inner, hit = _scrub_argument(word[1:-1], depth + 1, shell)
                    out.append(word[0] + inner + word[0])
                    found = found or hit
            elif depth < 4 and not _SCHEME.match(word) and len(_split(word)) > 3:
                # An argument that is itself several words: `sh -c "..."`, "Authorization: Bearer x".
                if glued and first[i] is not None:
                    out.append(first[i])
                else:
                    inner, hit = _scrub_argument(word, depth + 1, shell)
                    out.append(inner)
                    found = found or hit
            elif word == "=" and i and (named := _spaced_key(words[i - 1])):
                out.append(word)  # $env:API_KEY = '...', password = ... in an ini line
                state["after"], state["key"] = "spaced", named
            else:
                state["value_at"] = None
                scrubbed, hit = _scrub_word(word, state)
                at = state["value_at"]
                start = _password_variable_end(word) if "=" in word or ":" in word else 0
                if start and scrubbed.startswith(word[:start]):
                    # DB_PASS=<random>, also after a separator, $env: or a flag's "=", and
                    # "DB_PASS":"<random>": hidden to the end of the word. What the reading above
                    # found in the word, such as a key whose value is the next word, still counts.
                    scrubbed, hit, at = word[:start] + REDACTED, True, None
                span = _substitution(words, gaps, i, at, depth, state) if shell and at is not None else None
                if span:  # TOKEN=$(cat file) ./run.sh
                    scrubbed, hit = word[:at] + span[1], span[2]
                out.append(scrubbed)
                found = found or hit
                if span:
                    out += [None] * (span[0] - i)
                    i = span[0]
        login_seen = login_seen or word.lower() in ("login", "machine")
        if words[i].endswith(";") and not words[i].endswith("\\;"):
            _new_command(where)  # cd /srv; curl ...
        elif (glued and ("|" in words[i] or "&&" in words[i] or ";" in words[i]) and words[i] not in _SEPARATORS
              and (m := _GLUED.search(words[i]))):
            _new_command(where)  # cd /srv&&curl ..., cd /srv&& curl ...
            if m.group(1):
                _track(where, m.group(1))
        state["first"] = False
        i += 1

    # echo SECRET | docker login --password-stdin: the secret is what echo prints. The same for
    # a flag such as --with-token, which reads it from standard input too.
    pipe = -1
    for at, word in enumerate(words):
        if word == "|":
            pipe = at
        elif pipe >= 0 and (word.lower().endswith("stdin") or word.startswith("--with-")) and _flag_about_a_secret(word):
            start = max((k for k in range(pipe) if words[k] in ("echo", "printf")), default=-1)
            for k in range(start + 1, pipe) if start >= 0 else ():
                if not words[k].startswith("-") and not _may_show(words[k], shell) and out[k] is not None:
                    out[k] = REDACTED
                    found = found or (not is_reference(_bare(words[k])) and len(_bare(words[k])) >= 8)
            break  # one login per command line is enough to look at

    # cd /srv&&curl -u name:password, true;mysql -pPASSWORD, cd /srv&& curl ...: the walk above took
    # `/srv&&curl` and `/srv&&` for words, so it did not see curl as a command. Text with such a word
    # is read a second time, with a command starting after each separator inside or at the end of
    # a word. The second reading only adds: it is used where it hides more than the first one and
    # shows nothing that the first one hid, and nowhere else.
    joined = "".join(words) if gaps is not None and not glued and len(words) > 1 else ""  # one word has nothing after it
    if (";" in joined or "|" in joined or "&&" in joined) and _glued_start(words):
        again, hit = _scrub_sequence(words, depth, shell, gaps, first=out)
        found = found or hit
        k = 0
        while k < len(words):
            end = k + 1
            while end < len(words) and (again[end] is None or out[end] is None):
                end += 1  # one text shown for several words, as for $(...)
            once = out[k] + "".join(gaps[j] + out[j] for j in range(k + 1, end) if out[j] is not None)
            twice = again[k] + "".join(gaps[j] + again[j] for j in range(k + 1, end) if again[j] is not None)
            if twice != once and _hides_more(once, twice):
                out[k:end] = again[k:end]
            k = end
    return out, found


def _hides_more(shown: str, other: str) -> bool:
    """True when `other` is `shown` with more of it hidden: what `other` shows, `shown` shows, in order."""
    pieces = other.split(REDACTED)
    if len(pieces) == 1 or not shown.startswith(pieces[0]) or not shown.endswith(pieces[-1]):
        return False
    at, stop = len(pieces[0]), len(shown) - len(pieces[-1])
    for piece in pieces[1:-1]:
        at = shown.find(piece, at, stop)
        if at < 0:
            return False
        at += len(piece)
    return at <= stop


def _scrub_argument(text: str, depth: int, shell: bool) -> tuple[str, bool]:
    """One argument made of several words. `API_KEY=value with spaces` is hidden to its end."""
    key = _KEY_RUN.match(text)
    named = bool(key) and _secret_key(key.group(0))
    password = (not named and bool(key) and text.startswith("=", key.end())  # DB_PASS=<random> and more words
                and _password_variable_end(text[:key.end() + 302]) == key.end() + 1)
    named = named or password
    flag = bool(key) and not named and key.group(0).startswith("-") and _secret_flag(key.group(0))  # --key=value with spaces
    if key and text.startswith("=", key.end()) and (named or flag):
        value = text[key.end() + 1:]
        if not value or _may_show(value, shell):
            return text, False
        found = password or looks_like_inline_secret(key.group(0), _bare(value))
        if flag and not found and depth < 4:
            found = _scrub_level(value, depth + 1, shell)[1]  # --pass="Authorization: Bearer ..."
        return text[:key.end() + 1] + REDACTED, found
    return _scrub_level(text, depth, shell)


def _scrub_level(text: str, depth: int, shell: bool) -> tuple[str, bool]:
    """Hide credentials in free text: a hook command, a whole command line, a header."""
    parts = _split(text)
    words, found = _scrub_sequence(parts[1::2], depth, shell, parts[0::2])
    out: list[str] = []
    for space, word in zip(parts[0::2], words):
        if word is not None:
            out += [space, word]
    if len(parts) % 2 and all(w is not None for w in words):
        out.append(parts[-1])  # trailing white space
    return "".join(out), found


def scrub_text(text: str) -> str:
    """Hide secrets in shell text: a hook command, the command inside a permission rule.

    Shown in a credential's place here, and only here: $NAME and %NAME%, which a shell
    expands, a command substitution, a `*` pattern, and the word after a flag that takes no
    credential, such as --password-stdin or --token-file.
    """
    return _scrub_level(text, 0, shell=True)[0]


def text_has_credential(text: str) -> bool:
    return _scrub_level(text, 0, shell=True)[1]


_RULE = re.compile(r"^(\s*[A-Za-z_][A-Za-z0-9_]*\s*\()(.*)(\)\s*)$", re.DOTALL)


def _rule_parts(rule: str) -> tuple[str, str, str]:
    """What stands before, inside and after the brackets. A closing `:*` is the rule's own pattern."""
    m = _RULE.match(rule)
    head, body, tail = m.groups() if m else ("", rule, "")
    return (head, body[:-2], ":*" + tail) if body.endswith(":*") else (head, body, tail)


def scrub_rule(rule: str) -> str:
    """A permission rule such as Bash(curl -H "Authorization: Bearer ..." *) with secrets hidden.

    The command inside the brackets is scrubbed and the brackets are put back, so the rule
    keeps its shape. A `*` is a pattern, not a value, and stays, as does a closing `:*`.
    """
    head, body, tail = _rule_parts(rule)
    return head + scrub_text(body) + tail


def rule_has_credential(rule: str) -> bool:
    return text_has_credential(_rule_parts(rule)[1])


# ---------------------------------------------------------------- the floor: what the old code hid

# The patterns and rules scrub_args() and scrub_url() had before this module existed, kept
# word for word. They are not used to decide anything new. They say what the old code hid, so
# that the new code can be held to hiding at least that.
_OLD_SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE)",
    re.IGNORECASE,
)
_OLD_SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_OLD_LOGIN = re.compile(r"//[^/@]+@")


def _old_url_has_credential(url: str) -> bool:
    host = url.split("//", 1)[-1].split("/", 1)[0]
    query = url.split("?", 1)[1].lower() if "?" in url else ""
    return "@" in host or any(k in query for k in ("token=", "key=", "secret=", "password=", "auth="))


def _old_inline_secret(key: str, value: str) -> bool:
    v = value.strip()
    if not v or INDIRECT.match(v):
        return False
    if _OLD_SECRET_VALUE.match(v):
        return True
    return bool(_OLD_SECRET_NAME.search(key)) and len(v) >= 12 and " " not in v


def _old_decisions(args: list[str]) -> list[str | None]:
    """For each argument, what the old scrub_args() hid: "whole", "value" (after the first =) or nothing."""
    out: list[str | None] = []
    hide_next = False
    for a in args:
        if hide_next:
            out.append("whole")
            hide_next = False
            continue
        if "=" in a:
            k, _, v = a.partition("=")
            if _old_inline_secret(k, v):
                out.append("value")
                continue
        if _OLD_SECRET_VALUE.match(a):
            out.append("whole")
            continue
        if a.startswith("-") and _OLD_SECRET_NAME.search(a):
            hide_next = True
        out.append(None)
    return out


def _scrub_args(args: list[str]) -> tuple[list[str], bool]:
    args = list(args)
    words, found = _scrub_sequence(args, 0, shell=False)
    # The floor. Where the old code hid an argument, or the part after its first "=", so does
    # this, whatever the reading above concluded. A whole-value pointer is the one exception.
    for i, hidden in enumerate(_old_decisions(args)):
        if hidden is None or words[i] is None or words[i] == REDACTED:
            continue
        if hidden == "whole":
            if not is_pointer(args[i]):
                words[i] = REDACTED
        else:
            key, _, value = args[i].partition("=")
            if not is_pointer(value):
                words[i] = _scrub_level(key, 1, shell=False)[0] + "=" + REDACTED
    return [w for w in words if w is not None], found


def scrub_args(args: list[str]) -> list[str]:
    """Hide argument values that look like secrets, so a report can be shared."""
    return _scrub_args(args)[0]


def args_have_credential(command: object, args: object) -> bool:
    """True when a server's command line holds a literal credential."""
    return _scrub_args(command_parts(command, args))[1]


def plain_target(url: object, command: object, args: object) -> str:
    """A server's URL or command line as the old code showed it, for guessing what the server does.

    The guess needs the words this module hides for display: a path such as
    /stripe-payments-prod/ says what the server is. This text is for matching only and is
    never printed or stored.
    """
    if isinstance(url, str):
        return _OLD_LOGIN.sub("//", url).split("?", 1)[0]
    parts = command_parts(command, args)
    kept = [part if hidden is None else part.partition("=")[0] for part, hidden in zip(parts, _old_decisions(parts)) if hidden != "whole"]
    return " ".join(kept)


def command_parts(command: object, args: object) -> list[str]:
    """Command and arguments as text. An entry that is not text or a number is not printed."""
    def text(x: object) -> str:
        return str(x) if isinstance(x, (str, int, float)) and not isinstance(x, bool) else "<not text>"

    parts: list[str] = []
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts.extend(text(x) for x in command)
    if isinstance(args, list):
        parts.extend(text(x) for x in args)
    return parts


# ---------------------------------------------------------------- the last net


def hide_token_shapes(node: object) -> object:
    """Hide known token shapes in every string a report holds, in place.

    A token can sit where no rule expects one: a server name, a hook's event name, a folder
    name, a setting that should have been a keyword. The shapes are distinctive enough to
    hide wherever they turn up.
    """
    if isinstance(node, Enum):
        return node
    if isinstance(node, str):
        return _redact_shapes(node)[0]
    if isinstance(node, list):
        node[:] = [hide_token_shapes(x) for x in node]
    elif isinstance(node, dict):
        for k in node:
            node[k] = hide_token_shapes(node[k])
    elif is_dataclass(node):
        for f in fields(node):
            setattr(node, f.name, hide_token_shapes(getattr(node, f.name)))
    return node


def cut_shown(text: str, n: int) -> str:
    """The first n characters of a scrubbed text, for a title, with token shapes hidden first.

    Cut first, what is left of a token has no shape for the last net to find. The whole text
    is read, once: a hidden token is shorter than the token, so what follows it moves forward,
    and a token far from the cut can end up before it.
    """
    return _redact_shapes(text)[0][:n]
