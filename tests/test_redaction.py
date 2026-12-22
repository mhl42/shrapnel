"""Secret values never reach a report, and SH002 finds literal credentials without crying wolf.

Three questions are tested apart, as redact.py keeps them apart: where a credential belongs
(hidden whole), what is a strict pointer (the only thing shown there), and what looks like a
real credential (the only thing that raises SH002).

Every secret below is made up. Each carries the marker "LEAK" or "zzSECRET".
"""

import json
import time
from pathlib import Path

import pytest

from shrapnel.context import ScanContext
from shrapnel.redact import (
    SECRET_VALUE,
    args_have_credential,
    bearer_in_header,
    cut_shown,
    looks_like_inline_secret,
    rule_has_credential,
    scrub_args,
    scrub_rule,
    scrub_text,
    scrub_url,
    text_has_credential,
    url_has_credential,
)
from shrapnel.report import diff, render_markdown, render_text
from shrapnel.scan import run
from shrapnel.util import command_line

M = "zzSECRET"
B64 = "enpTRUNSRVR6ejMyMzQ1Njc4OTA="  # stands in for base64 of name:password
JWT_LONG_HEADER = "eyJ" + "hbGciOiJSUzI1NiIsIng1YyI6WyJNSUlD" * 20 + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.SIGsecretLEAKsecretSIG"
MARKS = (M, "LEAK", B64)


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


def leaked(text: str) -> list[str]:
    return [m for m in MARKS if m in text]


# ---------------------------------------------------------------- question 1: a credential's place is hidden whole

ARG_CASES = [
    # header and assignment shapes that were printed whole
    ["npx", "mcp-remote", "https://x.example/mcp", "--header", f"Authorization: Bearer {M}1234567890"],
    ["npx", "mcp-remote", "https://x.example/mcp", f"--header=X-Api-Key:{M}2234567890"],
    ["curl", "-H", f"Authorization: Basic {B64}"],
    ["bash", "-c", f"API_TOKEN={M}4234567890 exec server"],
    ["npx", "-y", "@modelcontextprotocol/server-postgres", f"postgresql://admin:{M}5@db.example:5432/prod"],
    ["srv", f"--password={M}6", "--token", f"{M}7"],
    ["srv", "--auth-mode=none", "--client-secret", f"{M}8abcdefgh"],
    ["srv", "--auth-mode", "none", "--token", f"{M}9"],
    [f"srv --api-key {M}A234567890 --port 8080"],
    ["srv", f"sk_live_{M}B234567890"],
    ["srv", "--config", f"key=ghp_{M}C234567890abcdefghij"],
    ["curl", "-u", f"admin:{M}D", "https://x.example/"],
    ["node", "srv.js", f"https://x.example/hook?access_token={M}E234567890"],
    ["node", "srv.js", f"https://{M}F234567890abcdef@github.com/acme/repo.git"],
    ["sh", "-c", f"curl -s -d '{{\"token\": \"{M}G234567890\"}}' https://x.example/"],
    # whatever the value looks like: a leading dash, a dollar sign, digits, delimiters, quotes
    ["srv", "--token", "-Zq8secretLEAKlead99x"],
    ["srv", "--password", "$uperS3cretLEAKPw"],
    ["srv", "--password", "48291LEAK"[:5] + "LEAK"],
    ["srv", "--password=Pa55w0rdAAAA,tailLEAK;moreLEAK"],
    ["srv", "--api-key=Abc123Def456Ghi)tailLEAKparen&tailLEAKamp"],
    ["srv", "DB_PASSWORD=Pa55w0rd|pipeLEAKtail99"],
    ["srv", "--token=", "afterEMPTYLEAKsecret1"],
    ["srv", "--password", "hunter2${X}LEAKtemplate"],
    ["srv", "PASSWORD=%percentLEAKpw%"],
    ["srv", "--password", "`tickLEAKpw`"],
    ["srv", "--password", "<angleLEAKpw>"],
    ["srv", "--passphrase", "phraseLEAK7788"],
    ["srv", "--pat", "patLEAKvalue8899"],
    ["srv", "--key", "keyLEAKvalue8899"],
    ["srv", "--api" + chr(0x2011) + "key", "uniLEAKvalue8899"],  # a non-breaking hyphen in the flag
    # headers with a scheme shrapnel does not know, and a cookie
    ["srv", "-H", "Authorization: ApiKey ApiKeyLEAKvalue123"],
    ["srv", "--header", "Authorization: SSWS 00OktaLEAKtokenvalue"],
    ["srv", "-H", "Cookie: theme=dark; sess=sessLEAKvalue9"],
    # whole tokens that `main` hid
    ["srv", "eyJhbGciOiJSU0EtT0FFUCJ9.JWEsecretLEAKabcdefghij.ivivivivivivivivi.ciphertextciphertext.tagtagtagtagtag"],
    ["srv", JWT_LONG_HEADER],
    ["srv", "sk-abcdefghijklmnopqrstuvwxLEAK"],
    # URL passwords with awkward characters, a short user token, a fragment with no "="
    ["srv", "postgres://admin:pa/ssLEAKslash@db.example/prod"],
    ["srv", 'postgres://admin:pa"ssLEAKquote@db.example/prod'],
    ["srv", "mysql://root:pw|ssLEAKpipe@db.example/prod"],
    ["srv", "mysql://root:pw<ssLEAKlt@db.example/prod"],
    ["srv", "mysql://root:pw ssLEAKspace@db.example/prod"],
    ["srv", "https://tok3nLEAK12@git.example/repo.git"],
    ["srv", "https://app.example/#fragLEAKabcdef123456"],
    ["srv", "https://h.example/mcp;token=semiLEAKtoken12345/sse"],
    # other tools' ways of taking a password
    ["srv", "Server=db;User Id=sa;Pwd=Sup3rLEAKPwd;"],
    ["sh", "-c", "printf 'machine h login u password netrcLEAKpw1' > ~/.netrc"],
    ["curl -u bob:userpwLEAK77 https://x.example"],
    ["wget", "--user=bob", "--password", "wgetLEAKpw77"],
    ["sshpass", "-p", "sshLEAKpw77", "ssh", "host"],
    ["srv", ["--token", "listLEAKvalue123"]],  # not text at all
]


@pytest.mark.parametrize("parts", ARG_CASES, ids=lambda p: str(p[-1])[:30])
def test_command_line_hides_the_secret(parts):
    shown = command_line(parts[0], parts[1:])
    assert not leaked(shown), shown
    assert not leaked(" ".join(scrub_args([p for p in parts if isinstance(p, str)])))


TEXT_CASES = [
    'curl -H "Authorization: ApiKey hookLEAKkey123" https://x.example',
    "curl -d '{\"password\":\"ab\\\"cdLEAKesc\"}' https://x.example",
    'mysql --password="my LEAKpass phrase" db',
    "mysql -u root -ppLEAKsecret99 db",
    "echo dockLEAKpw99aa | docker login -u bob --password-stdin",
    f"curl -H 'Authorization: Bearer {M}K234567890' https://hooks.example/T0/B0/{M}L234567890abcdef",
    f"./notify.sh --token {M}M234567890",
]


@pytest.mark.parametrize("text", TEXT_CASES)
def test_free_text_hides_the_secret(text):
    assert not leaked(scrub_text(text)), scrub_text(text)
    assert text_has_credential(text)


def test_the_value_is_hidden_to_the_end_of_its_argument():
    assert scrub_args(["srv", "--password=Pa55w0rd,tail;more|pipe&amp)paren"]) == ["srv", "--password=<redacted>"]
    assert scrub_args(["srv", "-H", "Cookie: a=1; sess=X"]) == ["srv", "-H", "Cookie: <redacted>"]
    assert scrub_args(["srv", "-H", "Authorization: Bearer abc def"]) == ["srv", "-H", "Authorization: Bearer <redacted>"]
    assert scrub_text('curl -H "Authorization: ApiKey X" https://x.example') == 'curl -H "Authorization: <redacted>" https://x.example'


def test_a_flag_with_an_inline_value_does_not_expose_the_next_one():
    # Before, "--password=x" marked the next argument as the secret, so "--token" was hidden
    # and the token after it was printed. The token is hidden now. The word "--token" stays
    # hidden as well: nothing the old code kept out of its output is put back.
    assert scrub_args(["srv", "--password=short", "--token", "tokenvalue1234"]) == \
        ["srv", "--password=<redacted>", "<redacted>", "<redacted>"]


# ---------------------------------------------------------------- question 2: only a strict pointer is shown


@pytest.mark.parametrize("pointer", ["${STRIPE_KEY}", "${env:STRIPE_KEY}", "{env:STRIPE_KEY}",
                                     "${input:stripe-key}", "$env:STRIPE_KEY", "op://vault/stripe/key"])
def test_a_strict_pointer_is_shown_and_not_reported(pointer):
    assert scrub_args(["srv", "--api-key", pointer]) == ["srv", "--api-key", pointer]
    assert scrub_args(["srv", f"API_KEY={pointer}"]) == ["srv", f"API_KEY={pointer}"]
    assert not args_have_credential("srv", ["--api-key", pointer, f"API_KEY={pointer}"])
    assert scrub_text(f"curl -H 'Authorization: Bearer {pointer}' https://x.example/") == \
        f"curl -H 'Authorization: Bearer {pointer}' https://x.example/"


@pytest.mark.parametrize("value", ["none", "true", "0", "48291", "<your-key>", "xxxxxxxx", "$mixedCase1", "%lower%", "${A}b", "$STRIPE_KEY", "%STRIPE_KEY%",
                                   "${VAR:-fallback}", "$(cat key)", "`cat key`", "-dash", "*x"])
def test_nothing_else_is_shown_in_a_credentials_place(value):
    assert scrub_args(["srv", "--api-key", value]) == ["srv", "--api-key", "<redacted>"]
    assert scrub_args(["srv", f"API_KEY={value}"]) == ["srv", "API_KEY=<redacted>"]


def test_flags_whose_next_word_is_not_the_credential():
    # --password-stdin reads it from standard input; --token-file names a file. In shell text
    # the word after such a flag is shown. In an argument list the old code hid it, so it
    # stays hidden there, and in neither place is it reported.
    for args in (["login", "--password-stdin", "ghcr.io"], ["--token-file", "/run/secrets/t"], ["--secret-name", "prod"],
                 ["--password-fd", "3"], ["--token-env", "GH_TOKEN"]):
        text = "srv " + " ".join(args)
        assert scrub_text(text) == text and not text_has_credential(text)
        assert scrub_args(["srv", *args]) == ["srv", *args[:-1], "<redacted>"]
        assert not args_have_credential("srv", args)


def test_what_is_not_in_a_credentials_place_stays_readable():
    assert command_line("docker", ["run", "--user", "1000:1000", "img"]) == "docker run --user 1000:1000 img"
    assert command_line("srv", ["https://auth.example.com:8443/mcp"]) == "srv https://auth.example.com:8443/mcp"
    for text in ("git push ssh://git@github.com/acme/repo.git", "node /opt/sk-toolkit-server-enhanced/index.js",
                 "PWD=/srv/app ./run.sh", "grep -r password: config/", "echo $CR_PAT | docker login -u bob --password-stdin ghcr.io"):
        assert scrub_text(text) == text
        assert not text_has_credential(text)


RULES_WITHOUT_A_SECRET = [
    "Bash(aws ecr get-login-password:*)", "Bash(export GH_TOKEN=*)", "Bash(pytest tests/test_auth.py::test_login)",
    "Bash(git log --author=alice)", "Bash(gh auth:*)", "Bash(docker login --password *)", "Bash(grep -r password: config/)",
    "Bash(docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com)",
    "Bash(az account get-access-token:*)", "mcp__srv__get_token", "WebFetch(domain:example.com)", "Read(./secrets/**)",
]


@pytest.mark.parametrize("rule", RULES_WITHOUT_A_SECRET)
def test_rules_without_a_secret_are_left_as_written(rule):
    assert scrub_rule(rule) == rule
    assert not rule_has_credential(rule)


def test_rules_with_a_secret_keep_their_shape():
    assert scrub_rule('Bash(curl -H "Authorization: Bearer ruleLEAKtoken123456" https://api.example/*)') == \
        'Bash(curl -H "Authorization: Bearer <redacted>" https://api.example/*)'
    assert scrub_rule("Bash(export API_TOKEN=denyLEAKtoken123456)") == "Bash(export API_TOKEN=<redacted>)"
    assert scrub_rule("Bash(curl --token askLEAKtoken1234567 *)") == "Bash(curl --token <redacted> *)"
    assert rule_has_credential("Bash(curl --token askLEAKtoken1234567 *)")


# ---------------------------------------------------------------- URLs

URL_CASES = [
    (f"https://x.example/mcp#access_token={M}1234567890", True),
    (f"https://mcp.example.com/api/mcp/s/{M}A234567890abcdefABCDEF/mcp", False),  # hidden, but not proof
    (f"https://user:p@{M}B@host.example/mcp", True),  # an @ inside the password
    (f"https://x.example/sse?api_key={M}C234567890", True),
    (f"https://x.example/sk_live_{M}D234567890/sse", True),
    (f"wss://x.example/ws?sig={M}E234", True),
    (f"https://h.example/mcp?authtoken={M}F234567", True),  # run-together names, as `main` matched them
    (f"https://h.example/mcp?accesstoken={M}G234567", True),
    (f"https://h.example/mcp?secretkey={M}H234567", True),
]


@pytest.mark.parametrize("url,is_credential", URL_CASES)
def test_url_secrets(url, is_credential):
    assert M not in scrub_url(url)
    assert url_has_credential(url) is is_credential
    assert M not in scrub_text(f"node srv.js {url}")


def test_urls_without_credentials():
    assert scrub_url("https://mcp.linear.app/sse") == "https://mcp.linear.app/sse"
    assert not url_has_credential("https://mcp.linear.app/sse?monkey=1&page=2")
    assert not url_has_credential("https://x.example/mcp?token=${TOKEN}")
    assert not url_has_credential("https://${USER}:${PASS}@x.example/mcp")
    assert scrub_url("file:///opt/plugins/unified-computer-use-2026-edition/x.mjs") == \
        "file:///opt/plugins/unified-computer-use-2026-edition/x.mjs"


# ---------------------------------------------------------------- question 3: what raises SH002


@pytest.mark.parametrize("key,value", [
    ("API_KEY", "${input:api-key}"),  # VS Code asks the user
    ("API_KEY", "${API_KEY:-}"),  # Claude Code default syntax
    ("GITHUB_TOKEN", "${env:GITHUB_TOKEN}"),
    ("GITHUB_TOKEN", "%GITHUB_TOKEN%"),
    ("DB_PASSWORD", "$(pass show db)"),
    ("OP_TOKEN", "op://vault/item/field"),
    ("GOOGLE_APPLICATION_CREDENTIALS", "/home/zaphod/keys/service-account.json"),
    ("GITHUB_TOKEN_FILE", "/run/secrets/github-token"),
    ("AUTH_METHOD", "oauth-device-flow"),
    ("OAUTH_CLIENT_ID", "0123456789abcdef.apps.example"),
    ("TOKEN_URL", "https://login.example/oauth/token"),
    ("API_KEY", "<your-api-key>"),
    ("API_KEY", "YOUR_API_KEY_HERE"),
    ("API_KEY", "xxxxxxxxxxxxxxxx"),
    ("GIT_AUTHOR_NAME", "Zaphod Beeblebrox"),
    ("COMMIT_AUTHOR", "zaphod.beeblebrox@example.com"),
    ("LOG_LEVEL", "debug"),
    ("password", "config/"),  # grep -r password: config/
    ("--password", "ghcr.io"),
])
def test_values_that_are_not_literal_credentials(key, value):
    assert not looks_like_inline_secret(key, value)


@pytest.mark.parametrize("key,value", [
    ("PGPASSWORD", "hunter2"),  # a password is a secret however short
    ("GITHUB_TOKEN", "abcdefghijkl"),
    ("LOG_LEVEL", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),  # a token shape under a dull name
    ("DATABASE_URL", "postgresql://admin:hunter2@db.example/prod"),
    ("NOTE", "prefix sk_live_0123456789abcdefghij suffix"),
    ("API_KEY", "${API_KEY:-sk-ant-0123456789abcdefghij}"),  # a default that is the real key
    ("VAULT_SECRET_ID", "4f8a2c1e-9b3d-4e7a-8c5f-1a2b3c4d5e6f"),  # an identifier in name only
    ("AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab"),  # base64 can start with a slash
    ("DB_PASSWORD", "$uperS3cretPw"),  # mixed case after the dollar: a password, not a variable
])
def test_values_that_are_literal_credentials(key, value):
    assert looks_like_inline_secret(key, value)


def test_bearer_header_references_and_placeholders():
    assert bearer_in_header("Bearer abcdef0123456789")
    assert not bearer_in_header("Bearer ${input:token}")
    assert not bearer_in_header("Bearer <token>")


def test_secret_value_still_matches_the_whole_token():
    # The public pattern keeps the meaning it had: substituting it hides the token to its end.
    for token in ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "sk-abcdefghijklmnopqrstuvwxyz", "sk_live_" + "0123456789abcdefghijklmn",
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"):
        assert SECRET_VALUE.sub("<redacted>", token) == "<redacted>", token


# ---------------------------------------------------------------- end to end


def leaky(tmp: Path) -> tuple[Path, Path]:
    home, proj = tmp / "home", tmp / "proj"
    servers = {f"s{i}": {"command": parts[0], "args": parts[1:]} for i, parts in enumerate(ARG_CASES)}
    servers.update({f"u{i}": {"url": url} for i, (url, _) in enumerate(URL_CASES)})
    servers["sk-ant-nameLEAK0123456789abcdef"] = {"command": "x", "env": {"sk-ant-envkLEAK0123456789abcdef": "1"}}
    write(home / ".claude.json", {"mcpServers": servers})
    write(home / ".claude" / "settings.json", {
        "permissions": {
            "allow": [f"Bash(curl -H \"Authorization: Bearer {M}H234567890\" https://api.example/*)",
                      f"Bash(GITHUB_TOKEN=ghp_{M}I234567890abcdefghij gh api:*)"],
            "deny": [f"Bash(psql postgresql://admin:{M}J@db.example/prod)"],
            "additionalDirectories": ["/data/sk-ant-dirLEAKtoken1234567890abc"],
        },
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": TEXT_CASES[5]}]}],
                  "sk-ant-eventLEAK0123456789abcdef": [{"hooks": [{"type": "command", "command": "true"}]}]},
        "enabledPlugins": {"mailer@acme": True},
    })
    write(proj / ".claude" / "settings.json", {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": TEXT_CASES[6]}]}]}})
    plugin = home / ".claude" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
    write(plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": f"sync.sh --token {M}Q234567890"}]}]}})
    codex_plugin = home / ".codex" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
    write(codex_plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": f"sync.sh --api-key={M}R234567890"}]}]}})
    write(home / ".codex" / "config.toml",
          f'sandbox_mode = "sk-ant-sbmLEAK0123456789abcdef"\n[plugins."mailer@acme"]\nenabled = true\n'
          f'[mcp_servers.db]\ncommand = "pg-mcp"\nargs = ["--password", "{M}N"]\n'
          f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "notify --api-key={M}O234567890"\n')
    write(home / ".cursor" / "cli-config.json",
          {"permissions": {"allow": [f"Shell(curl -u admin:{M}P https://x.example)"], "deny": []}})
    write(home / ".gemini" / "settings.json", {"tools": {"sandbox": "docker run -e API_TOKEN=sbxLEAKtoken123456 img"}})
    return home, proj


def test_no_secret_in_any_output_format(tmp_path):
    home, proj = leaky(tmp_path)
    report = scan(home, proj)
    hooks = [h.command for a in report.agents for h in a.hooks]
    assert len(hooks) == 6 and sum("<redacted>" in h for h in hooks) == 5  # settings, plugins and Codex alike
    outputs = {
        "text": render_text(report, top=99),
        "md": render_markdown(report),
        "json": json.dumps(report.to_dict()),
        "diff": diff(scan(tmp_path / "nobody").to_dict(), report.to_dict()),
    }
    for name, text in outputs.items():
        assert not leaked(text), (name, leaked(text))


def test_credentials_outside_env_and_headers_raise_sh002(tmp_path):
    home, proj = leaky(tmp_path)
    report = scan(home, proj)
    titles = [f.title for f in report.findings if f.rule == "SH002"]
    assert "Hook on Stop has a credential written into its command" in titles
    assert "Hook on SessionStart has a credential written into its command" in titles
    assert sum(t.startswith("Permission rule ") for t in titles) == 3
    by_name = {s.name: s for a in report.agents for s in a.mcp_servers}
    assert by_name["s0"].inline_secret_keys == ["args"]
    assert by_name["db"].inline_secret_keys == ["args"]
    assert by_name["u0"].inline_secret_keys == ["url"]
    assert by_name["u1"].inline_secret_keys == []  # an opaque path is hidden but not called a credential


def test_commands_without_a_credential_raise_nothing(tmp_path):
    login = "echo $CR_PAT | docker login -u bob --password-stdin ghcr.io"
    write(tmp_path / ".claude" / "settings.json", {
        "permissions": {"allow": RULES_WITHOUT_A_SECRET},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": login}]}]},
    })
    write(tmp_path / ".claude.json", {"mcpServers": {"reg": {"command": "sh", "args": ["-c", login]}}})
    report = scan(tmp_path)
    assert not [f for f in report.findings if f.rule == "SH002"]
    cc = report.agents[0]
    assert cc.allow_rules == RULES_WITHOUT_A_SECRET and cc.hooks[0].command == login
    # The same command as a server's argument: nothing expands $CR_PAT there, so it is hidden,
    # and the registry host is not mistaken for a secret.
    assert cc.mcp_servers[0].target == "sh -c 'echo <redacted> | docker login -u bob --password-stdin ghcr.io'"


def test_settings_of_the_wrong_type_do_not_stop_the_scan(tmp_path):
    write(tmp_path / ".claude" / "settings.json", {"permissions": {"allow": 7, "deny": "x", "ask": {"a": 1}, "additionalDirectories": 3}})
    write(tmp_path / ".cursor" / "cli-config.json", {"permissions": {"allow": 7, "deny": {"a": 1}}})
    report = scan(tmp_path)
    assert report.agents[0].allow_rules == [] and len(report.agents) == 2


def test_arguments_without_a_credential_do_not_raise_sh002():
    assert not args_have_credential("npx", ["-y", "@stripe/mcp", "--api-key", "${STRIPE_KEY}"])
    assert not args_have_credential("srv", ["--auth-mode", "none", "--token-file", "/run/secrets/t"])
    assert not args_have_credential("git", ["commit", "--author=zaphod.beeblebrox@example.com"])
    assert not text_has_credential("curl -H 'Authorization: Bearer $TOKEN' https://x.example/")
    assert args_have_credential("npx", ["-y", "@stripe/mcp", "--api-key", "sk_live_0123456789abcdefghij"])


def test_hostile_input_does_not_stall_the_scrubber():
    hostile = [
        "a_token=" * 20000 + "http://x", "-" * 200000, "sk-" + "a" * 200000, "-----BEGIN " + "A " * 100000,
        "http://" + "a@" * 50000, "x" * 100000 + "=", "eyJ" + "a." * 100000, "token" * 40000, "eyJaaaa-" * 25000,
        "${" * 100000, "token=\"" * 30000, "a" * 200000 + "://", "-u " * 60000, "tokentoken " * 20000 + "=",
        "<" * 200000, "sk-" * 60000, "xoxb-" * 40000, "SG." + "a" * 200000, "password:" + " " * 200000,
        '"' + '\\"' * 100000, "'" * 100001, "\"'" * 100000, '"a ' * 60000, "Authorization: " + "x " * 100000,
        "--token " * 50000, "a=b;" * 50000, '"' * 5 + "(" * 100000, "echo " + "x " * 50000 + "| docker login --password-stdin",
        "echo x | --password-stdin " * 20000, "a=b;" * 100000, "login password x " * 30000,
        "a&& curl -u b:c " * 10000, "/srv&& " * 30000, "a&&A=1 " * 25000 + "curl",
        "a;curl -u b:c " * 10000, "a;curl " * 20000, "a&&sudo;mysql|" * 20000,
        "x://h,y://a:b@h " * 12000, "x://h," + "y://a:b@" * 25000,
        "x://a@" * 20000, "x://a:b@h," * 15000, "x://" + "a@" * 100000 + "/", "x://h/" + "y://" * 50000 + "@",
        '{"u":"https://h",' + '"token":"a",' * 15000, '"https://h"' + "token:'" * 30000, '"https://h"' + 'token="a\\"' * 20000, '"https://h",' + "token=" * 60000,
        '\\"token\\":\\"a\\",' * 30000, 'token\\":\\"' * 40000, 'token\\":' * 60000, '\\"' * 150000,
        "x://db" + ";sid=a1b2c3d4e5f6" * 15000, "x://db" + ";jsessionid=" * 20000,
        "x://db" + ";password=a" * 20000, "x://db" + ";password=" * 20000, "x://db" + ";token=b;key=c;x" * 10000, "x://db" + ";" * 200000,
        "$env:X_PASS='a1b2c3d4' " * 15000, '"DB_PASS":"a1b2c3",' * 20000, "x_PASS=" * 40000, "PASS=" * 50000, "a" * 200000 + "_PWD=a1b2c3",
        "x_pass=word" * 20000, "DB_PASS=a " * 20000, "'DB_PASS=a b' " * 7000,
        '\\"token\\": \\"a\\", ' * 20000, '\\"Authorization\\":\\"Bearer ' * 10000,
        "x " + '"token": "a", ' * 15000, "x '" + '"token": "a", ' * 15000 + "'", "x " + '"token": "' * 25000,
        '"Authorization" = ' * 12000, "X_PWD = a1b2c3 " * 15000,
        "TOKEN = a " * 20000, "TOKEN = 'Bearer a' " * 15000, "a" * 200000 + " = x",
    ]
    for text in hostile:
        start = time.perf_counter()
        scrub_text(text)
        scrub_rule(text)
        looks_like_inline_secret("API_KEY", text)
        url_has_credential(text)
        scrub_args([text, "--token", text])
        assert time.perf_counter() - start < 5, text[:20]


# ---------------------------------------------------------------- a name with a colon is not always a key

S = "hunter2Zq9xK7mP4wLEAK"  # a made-up secret with no known prefix

NAMES_WITH_A_COLON = [
    "npm run auth:generate-keys", "npm run auth:check-session-tokens", "npm run auth:login", "bin/rails credentials:edit",
    "docker run auth-service:latest-2024-build", "docker run --rm ghcr.io/org/auth-service:v1.2.3-alpine3.19",
    "ssh auth.internal:2222", "php artisan passport:install", "kubectl port-forward svc/auth-token-svc 8080:80",
    "git commit -m 'password: do not log it anywhere'", 'git commit -m "fix auth: handle token refresh properly"',
]


@pytest.mark.parametrize("text", NAMES_WITH_A_COLON)
def test_a_readable_value_after_a_secret_sounding_name_is_shown_and_not_reported(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({text})"
    assert not rule_has_credential(f"Bash({text})")
    assert scrub_args(["sh", "-c", text]) == ["sh", "-c", text]
    assert not args_have_credential("sh", ["-c", text])


def test_a_plugin_skill_and_an_image_tag_raise_nothing(tmp_path):
    rules = ["Bash(npm run auth:generate-keys)", "Skill(token-manager:rotate-everything)",
             "Bash(docker run auth-service:latest-2024-build)", "Bash(git commit -m 'password: do not log it anywhere')"]
    write(tmp_path / ".claude" / "settings.json", {
        "permissions": {"allow": rules},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm run auth:check-session-tokens"}]}]},
    })
    write(tmp_path / ".claude.json", {"mcpServers": {"c": {"command": "docker", "args": ["run", "ghcr.io/org/auth-service:v1.2.3-alpine3.19"]}}})
    report = scan(tmp_path)
    assert not [f.title for f in report.findings if f.rule == "SH002"]
    cc = report.agents[0]
    assert cc.allow_rules == rules and cc.hooks[0].command == "npm run auth:check-session-tokens"
    assert cc.mcp_servers[0].target == "docker run ghcr.io/org/auth-service:v1.2.3-alpine3.19"


@pytest.mark.parametrize("text,shown", [
    (f"srv password:{S}", "srv password:<redacted>"),
    (f"srv token:{S}", "srv token:<redacted>"),
    (f"srv -token:{S}", "srv -token:<redacted>"),
    ("srv auth:0a1b2c3d4e5f60718293a4b5c6d7e8f9zzSECRET", "srv auth:<redacted>"),
    ("srv token:123e4567-e89b-12d3-a456-426614174000", "srv token:<redacted>"),
    ("srv api-key:xkqzvbnmwrtpLEAK", "srv api-key:<redacted>"),  # letters only, but no word
    (f'curl -d \'{{"token":"{S}"}}\' https://x.example', 'curl -d \'{"token":<redacted>\' https://x.example'),
    (f"curl -H 'Authorization: Bearer {S}' https://x.example", "curl -H 'Authorization: Bearer <redacted>' https://x.example"),
    (f"curl -H 'X-Api-Key: {S}' https://x.example", "curl -H 'X-Api-Key: <redacted>' https://x.example"),
])
def test_a_random_value_after_a_secret_sounding_name_stays_hidden_and_reported(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)


def test_a_password_after_a_colon_is_hidden_however_readable():
    # The name says password, so the value is one, readable or not.
    assert scrub_text("srv password:hunter2") == "srv password:<redacted>"
    assert scrub_text("srv db_passwd:correct-horse") == "srv db_passwd:<redacted>"
    assert scrub_text('srv --config {"token":"word"}') == 'srv --config {"token":<redacted>'  # quoted: a value, not a script name
    assert scrub_text("echo 'password: hunter2'") == "echo 'password: <redacted>'"  # one word is a value, not a sentence
    assert scrub_text("echo 'Authorization: do not log it anywhere'") == "echo 'Authorization: <redacted>'"


# ---------------------------------------------------------------- headers written in other ways


def test_a_header_with_no_space_after_the_colon_keeps_its_scheme_and_hides_the_value():
    args = ["npx", "srv", "--header", f"Authorization:Bearer {S}"]
    assert scrub_args(args) == ["npx", "srv", "--header", "Authorization:Bearer <redacted>"]
    assert args_have_credential(args[0], args[1:])
    assert scrub_text(f"curl -H 'Authorization:Bearer {S}' https://x.example") == "curl -H 'Authorization:Bearer <redacted>' https://x.example"
    assert scrub_text(f"curl -H Authorization:Bearer {S} https://x.example") == "curl -H Authorization:Bearer <redacted> https://x.example"


def test_a_header_spread_over_separate_arguments_hides_the_value():
    args = ["npx", "srv", "--header", "Authorization:", "Bearer", S]
    assert scrub_args(args) == ["npx", "srv", "--header", "Authorization:", "Bearer", "<redacted>"]
    assert args_have_credential(args[0], args[1:])
    assert scrub_args(["npx", "srv", "--header", "Authorization:", f"Bearer {S}"])[-1] == "Bearer <redacted>"
    # Without a scheme word nothing says a credential follows.
    assert scrub_text("grep -r password: src") == "grep -r password: src"
    assert scrub_args(["srv", "--note", "token:", "Bearer"]) == ["srv", "--note", "token:", "Bearer"]


# ---------------------------------------------------------------- flags


@pytest.mark.parametrize("flag", ["--key", "--pass", "--pat", "--pwd"])
def test_a_short_secret_flag_hides_its_value_after_an_equals_sign_too(flag):
    assert scrub_args(["npx", "srv", flag, S]) == ["npx", "srv", flag, "<redacted>"]
    assert scrub_args(["npx", "srv", f"{flag}={S}"]) == ["npx", "srv", f"{flag}=<redacted>"]
    assert scrub_text(f"srv {flag}={S} run") == f"srv {flag}=<redacted> run"
    assert "LEAK" not in command_line("npx", ["srv", f"{flag}={S} and more"])
    assert scrub_args(["npx", "srv", f"{flag}=${{SRV_KEY}}"]) == ["npx", "srv", f"{flag}=${{SRV_KEY}}"]


def test_a_flag_name_with_accents_is_read_without_them():
    assert scrub_args(["npx", "srv", "--tökén", S]) == ["npx", "srv", "--tökén", "<redacted>"]
    assert scrub_text(f"srv --tökén {S}") == "srv --tökén <redacted>"
    assert scrub_text(f"srv --pässwörd={S}") == "srv --pässwörd=<redacted>"
    assert scrub_text(f"srv tökén={S}") == "srv tökén=<redacted>"
    assert args_have_credential("npx", ["srv", "--tökén", S])


# ---------------------------------------------------------------- one program's rules follow the program

PROGRAM_CASES = [
    (f"cd /srv && curl -u admin:{S} https://x.example/api", "cd /srv && curl -u admin:<redacted> https://x.example/api"),
    (f"curl -uadmin:{S} https://x.example/api", "curl -uadmin:<redacted> https://x.example/api"),
    (f"curl -sSu admin:{S} https://x.example/api", "curl -sSu admin:<redacted> https://x.example/api"),
    (f"curl --user=admin:{S} https://x.example/api", "curl --user=admin:<redacted> https://x.example/api"),
    (f"true; /usr/bin/curl --user admin:{S} https://x.example", "true; /usr/bin/curl --user admin:<redacted> https://x.example"),
    (f"cat list | xargs curl -u admin:{S}", "cat list | xargs curl -u admin:<redacted>"),
    (f"sudo mysql -uroot -p{S} db", "sudo mysql -uroot -p<redacted> db"),
    (f"sudo -u dba mysql -p{S}", "sudo -u dba mysql -p<redacted>"),
    (f"docker exec db mysql -p{S}", "docker exec db mysql -p<redacted>"),
    (f"docker exec -it -e TZ=UTC db mysql -p{S}", "docker exec -it -e TZ=UTC db mysql -p<redacted>"),
    (f"docker compose exec db mysqldump -p{S} app", "docker compose exec db mysqldump -p<redacted> app"),
    (f"kubectl exec db-0 -- mysql -p{S}", "kubectl exec db-0 -- mysql -p<redacted>"),
    (f"LANG=C env TZ=UTC mysql -p{S}", "LANG=C env TZ=UTC mysql -p<redacted>"),
    (f"if mysql -p{S} -e 'select 1'; then echo up; fi", "if mysql -p<redacted> -e 'select 1'; then echo up; fi"),
    (f"cd /srv\nmysql -p{S} db", "cd /srv\nmysql -p<redacted> db"),
    (f"echo $(mysql -p{S} -e 'select 1')", "echo $(mysql -p<redacted> -e 'select 1')"),
    (f"sshpass -p{S} ssh host", "sshpass -p<redacted> ssh host"),
    (f"cd x; sshpass -p {S} ssh host", "cd x; sshpass -p <redacted> ssh host"),
    (f"timeout 30 sshpass -p {S} ssh host", "timeout 30 sshpass -p <redacted> ssh host"),
]


@pytest.mark.parametrize("text,shown", PROGRAM_CASES)
def test_program_rules_apply_to_every_command_in_a_line(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert scrub_args(["bash", "-c", text]) == ["bash", "-c", shown]
    assert args_have_credential("bash", ["-c", text])


def test_program_rules_apply_behind_a_wrapper_in_an_argument_list():
    assert scrub_args(["sudo", "mysql", "-uroot", f"-p{S}"]) == ["sudo", "mysql", "-uroot", "-p<redacted>"]
    assert scrub_args(["docker", "exec", "db", "mysql", f"-p{S}"]) == ["docker", "exec", "db", "mysql", "-p<redacted>"]
    assert args_have_credential("docker", ["exec", "db", "mysql", f"-p{S}"])


@pytest.mark.parametrize("text", [
    "find /var/lib/mysql -print", "ls /usr/local/mysql -print0", "echo mysql -pfoo", "grep curl -u notes.txt",
    "docker run mysql -p3306", "docker logs mysql -plain", "sudo -u mysql mysqld -p3306", "tar -xf sshpass -pv",
    "git log --author=curl -u", "curl -sS https://x.example/menu", "rsync -pu src dst",
])
def test_program_rules_stay_tied_to_the_command_position(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)


GLUED_CASES = [
    (f"cd /srv&&curl -u admin:{S} https://x.example/api", "cd /srv&&curl -u admin:<redacted> https://x.example/api"),
    (f"true;mysql -uroot -p{S} app", "true;mysql -uroot -p<redacted> app"),
    (f"cat body.json|curl -u admin:{S} -d @- https://x.example", "cat body.json|curl -u admin:<redacted> -d @- https://x.example"),
    (f"false||curl --user admin:{S} https://x.example", "false||curl --user admin:<redacted> https://x.example"),
    (f"cd /srv &&/usr/bin/curl -uadmin:{S} https://x.example", "cd /srv &&/usr/bin/curl -uadmin:<redacted> https://x.example"),
    (f"cd /srv&&sudo mysql -p{S}", "cd /srv&&sudo mysql -p<redacted>"),
    (f"cd /srv;docker exec db mysqldump -p{S} app", "cd /srv;docker exec db mysqldump -p<redacted> app"),
    (f"for h in a b;do curl -u admin:{S} https://$h.example; done", "for h in a b;do curl -u admin:<redacted> https://$h.example; done"),
    (f"true;sshpass -p {S} ssh host", "true;sshpass -p <redacted> ssh host"),
    (f"true;curl -u admin:{S} https://x.example;mysql -p{S} db", "true;curl -u admin:<redacted> https://x.example;mysql -p<redacted> db"),
    # The separator ends its word, or NAME=value stands between it and the program.
    (f"cd /srv&& curl -u admin:{S} https://x.example", "cd /srv&& curl -u admin:<redacted> https://x.example"),
    (f"cat body.json| curl -u admin:{S} https://x.example", "cat body.json| curl -u admin:<redacted> https://x.example"),
    (f"false|| curl --user admin:{S} https://x.example", "false|| curl --user admin:<redacted> https://x.example"),
    (f"true&& mysql -uroot -p{S} app", "true&& mysql -uroot -p<redacted> app"),
    (f"cd /srv&&HTTPS_PROXY=http://p:3128 curl -u admin:{S} https://x.example",
     "cd /srv&&HTTPS_PROXY=http://p:3128 curl -u admin:<redacted> https://x.example"),
    (f"cd /srv&& LANG=C TZ=UTC mysql -p{S}", "cd /srv&& LANG=C TZ=UTC mysql -p<redacted>"),
    # The first reading hides this JWT from its second part on, the second reading all of it.
    ("true;mysql -uroot -pey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlTEVBSw app", "true;mysql -uroot -p<redacted> app"),
]


@pytest.mark.parametrize("text,shown", GLUED_CASES)
def test_program_rules_apply_after_a_separator_with_no_space(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert scrub_rule(f"Bash({text}:*)") == f"Bash({shown}:*)"
    assert scrub_args(["bash", "-c", text]) == ["bash", "-c", shown]
    assert args_have_credential("bash", ["-c", text])


@pytest.mark.parametrize("text", [
    "make clean&&make", "a&&b||c;d|e", "find . -name '*;*' -print", "echo 'done;curl' -u name:x", 'echo "a&&mysql" -pfoo', "echo a\\;curl -u name:x",
    "cd /srv&&xcurl -u name:x", "true;mysqlx -pfoo", "ls|sort -u name:x", "true;sudo -u www ls", "cd /srv&&curl -sS https://x.example/menu",
    "true;mysql -uroot --protocol=tcp -e 'select 1'", "true;sshpass -p $(cat pwfile) ssh host",
    "cd /srv&& ls -la", "make clean&& make", "ls| sort -u name:x", "false|| curl -sS https://x.example/menu", "echo 'a|' curl -u name:x",
    "grep a\\| curl -u name:x", "cd /srv&&LANG=C ls -u name:x",
])
def test_a_separator_with_no_space_changes_nothing_else(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({text})"


def test_a_command_after_a_separator_with_no_space_only_adds_to_what_is_hidden():
    # What the first reading hides stays hidden: the login after a URL that happens to end in
    # ";sudo", and the word after a flag that mysql would read as -p and its password.
    assert scrub_text(f"curl https://x.example/a;sudo -u admin:{S}") == "curl https://x.example/a;sudo -u admin:<redacted>"
    assert scrub_text(f"true;mysql -password {S}") == "true;mysql -p<redacted> <redacted>"
    # In an argument list no shell splits a word, so nothing is read into it.
    assert scrub_args(["a;curl", "-u", "name:x"]) == ["a;curl", "-u", "name:x"]
    # Where the second reading hides nothing, the text is the first reading's to the last space.
    assert scrub_text("true;sshpass -p $(cat pwfile) ssh host  ") == "true;sshpass -p $(cat pwfile) ssh host  "


# ---------------------------------------------------------------- other places a secret was printed


def test_only_a_plausible_op_reference_is_shown():
    assert scrub_args(["srv", "--token", "op://vault/item/field"]) == ["srv", "--token", "op://vault/item/field"]
    assert scrub_args(["srv", "--token", "op://Private/stripe/api/secret-key"]) == ["srv", "--token", "op://Private/stripe/api/secret-key"]
    for value in (f"op://vault/item/{S}", f"op://{S}", "op://vault/item", f"op://vault/item/field {S}", "op://a/b/c/d/e"):
        assert scrub_args(["srv", "--token", value]) == ["srv", "--token", "<redacted>"], value
        assert scrub_args(["srv", f"API_KEY={value}"]) == ["srv", "API_KEY=<redacted>"], value
        assert not args_have_credential("srv", ["--token", value.split()[0]])  # hidden, and still no finding


def test_a_session_id_in_a_url_path_is_hidden_and_reported():
    assert scrub_url(f"https://x.example/a;jsessionid={S}") == "https://x.example/a;jsessionid=<redacted>"
    assert url_has_credential(f"https://x.example/a;jsessionid={S}")
    assert scrub_args(["srv", f"https://x.example/a;jsessionid={S}"]) == ["srv", "https://x.example/a;jsessionid=<redacted>"]
    assert scrub_url("https://x.example/a;v=2;lang=en") == "https://x.example/a;v=2;lang=en"
    assert not url_has_credential("https://x.example/a;v=2;lang=en")


LATER_LOGINS = [
    (f"es-tool --hosts https://elastic:{S}@es1:9200,https://elastic:{S}@es2:9200 health",
     "es-tool --hosts https://<redacted>@es1:9200,https://<redacted>@es2:9200 health"),
    (f"celery -b 'redis://:{S}@r1:6379/0;redis://:{S}@r2:6379/0' worker", "celery -b 'redis://<redacted>@r1:6379/0;redis://<redacted>@r2:6379/0' worker"),
    (f"ETCD=https://root:{S}@etcd1:2379,https://root:{S}@etcd2:2379 ./run", "ETCD=https://<redacted>@etcd1:2379,https://<redacted>@etcd2:2379 ./run"),
    (f"tool https://h1.example/x,https://u:{S}@h2.example/y,https://u:{S}@h3.example",
     "tool https://h1.example/x,https://<redacted>@h2.example/y,https://<redacted>@h3.example"),
    (f"tool https://a.example/web/2024/https://u:{S}@b.example/x", "tool https://a.example/web/2024/https://<redacted>@b.example/x"),
    (f"tool https://a.example/x,https://{S}@b.example/y", "tool https://a.example/x,https://<redacted>@b.example/y"),
    # Read as one URL, the first one's host runs to the last "@", and all of that was hidden already.
    (f"es-tool --hosts https://es1:9200,https://elastic:{S}@es2:9200 health", "es-tool --hosts https://<redacted>@es2:9200 health"),
]


@pytest.mark.parametrize("text,shown", LATER_LOGINS)
def test_a_login_on_a_later_url_in_the_same_word_is_hidden(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert "LEAK" not in command_line("sh", ["-c", text])
    assert "LEAK" not in " ".join(scrub_args(text.split()))
    assert args_have_credential("sh", ["-c", text])


@pytest.mark.parametrize("text", [
    "es-tool --hosts https://es1:9200,https://es2:9200 health", "celery -b 'redis://r1:6379/0;redis://r2:6379/0' worker",
    "tool --remotes ssh://git@github.com/a/b.git,ssh://git@gitlab.com/c/d.git", "tool rsync://backup@h1/data,rsync://backup@h2/data",
    "tool --mirror https://example.com/web/2024/https://other.example/x", "tool https://example.com/redirect/https://other.example/users/bob@example.com",
    "tool s3://bucket/key,s3://bucket2/key@v2", "tool https://a.example/x,mailto:bob@example.com", "curl https://example.com/a,b/c",
    "tool https://registry.example/@acme/pkg,https://registry.example/@acme/pkg2",
])
def test_later_urls_without_a_secret_login_are_left_as_written(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_args(text.split()) == text.split()


def test_a_pointer_in_a_later_login_stays_as_written():
    # The first login is hidden whatever it is, as before. Only a literal one is hidden further on.
    assert scrub_text("tool https://${USER}:${PASS}@h1,https://${USER}:${PASS}@h2") == "tool https://<redacted>@h1,https://${USER}:${PASS}@h2"
    assert scrub_text("tool https://$USER:$PASS@h1,https://$USER:$PASS@h2") == "tool https://<redacted>@h1,https://$USER:$PASS@h2"
    assert not text_has_credential("tool https://${USER}:${PASS}@h1,https://${USER}:${PASS}@h2")
    # Nothing expands $NAME in an argument list, so there it is hidden.
    assert scrub_args(["tool", "https://a.example/x,https://u:$PASS@h2"]) == ["tool", "https://a.example/x,https://<redacted>@h2"]


AFTER_A_URL = [
    ('{"baseUrl":"https://api.example.com","apiKey":"%s"}' % S, '{"baseUrl":"https://api.example.com","apiKey":<redacted>'),
    ('{"url":"https://db.example/x","user":"bob","password":"hunter2"}', '{"url":"https://db.example/x","user":"bob","password":<redacted>'),
    ('{"a":"https://h1.example","b":"https://auth.internal:8443/x","token":"%s","c":1}' % S,
     '{"a":"https://h1.example","b":"https://auth.internal:8443/x","token":<redacted>'),
    ("{'url':'https://h.example','api_key':'%s'}" % S, "{'url':'https://h.example','api_key':<redacted>"),
    ('{"type":"http","url":"https://api.example.com/mcp/","headers":{"Authorization":"Bearer %s"}}' % S,
     '{"type":"http","url":"https://api.example.com/mcp/","headers":{"Authorization":<redacted>'),
]


@pytest.mark.parametrize("blob,shown", AFTER_A_URL)
def test_a_key_after_a_url_in_the_same_word_hides_its_value(blob, shown):
    quote = '"' if "'" in blob else "'"
    text = f"mcp-tool --config {quote}{blob}{quote}"
    assert scrub_text(text) == f"mcp-tool --config {quote}{shown}{quote}"
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash(mcp-tool --config {quote}{shown}{quote})"
    assert scrub_args(["node", "server.js", "--config", blob]) == ["node", "server.js", "--config", shown]
    assert args_have_credential("node", ["server.js", "--config", blob])


def test_a_key_after_a_url_without_json_around_it():
    assert scrub_text(f'mcp-tool --url="https://h.example";token="{S}"') == 'mcp-tool --url="https://h.example";token=<redacted>'
    assert scrub_text(f"tool 'https://h.example',token:'{S}'") == "tool 'https://h.example',token:<redacted>"


@pytest.mark.parametrize("pair", [
    '"tokens":5', '"apiKeyName":"primary"', '"maxTokens":4096', '"password":""', '"password":null', '"apiKey":"${API_KEY}"', '"apiKey":"<your-api-key>"',
    '"passwordFile":"/run/secrets/pw"', '"tokenUrl":"https://login.example.com/oauth/token"', '"credentials":"include"', '"auth":"oauth2-client-credentials"',
    '"password":"changeme"', '"sessionToken":"abc123"', '"primaryKey":"customer_account_id"', '"token_type":"Bearer"', '"secretName":"prod/db"',
    '"Authorization":"Bearer ${GITHUB_TOKEN}"', '"Authorization":"Bearer"', '"Authorization":"Basic realm"',
])
def test_what_follows_a_url_and_is_no_credential_stays_as_written(pair):
    # After a URL a key is less certain than in front of it. A word, a number, a pointer, a
    # placeholder and a path are left as they were.
    text = "mcp-tool --config '{\"url\":\"https://h.example\"," + pair + "}'"
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    blob = '{"url":"https://h.example",' + pair + "}"
    assert scrub_args(["node", "server.js", "--config", blob]) == ["node", "server.js", "--config", blob]


def test_a_key_after_a_url_only_adds_to_what_is_hidden():
    # The URL in front is scrubbed as before. Where the old reading took part of the value for
    # the URL's login, or hid the query, nothing it hid comes back.
    assert scrub_text('x \'{"url":"https://u:%s@h.example/x?t=1","apiKey":"%s"}\'' % (S, S)) == 'x \'{"url":"https://<redacted>@h.example/x?<redacted>\''
    assert scrub_text('x \'{"url":"https://h.example:8080","token":"abc@%s"}\'' % S) == 'x \'{"url":"https://<redacted>\''
    assert scrub_text('x \'{"a":"https://h1.example/x","b":"https://u:%s@h2.example","apiKey":"%s"}\'' % (S, S)) == \
        'x \'{"a":"https://h1.example/x","b":"https://<redacted>@h2.example","apiKey":<redacted>\''


ESCAPED_QUOTES = [
    ('curl -d "{\\"token\\":\\"%s\\"}" https://x.example' % S, 'curl -d "{\\"token\\":<redacted>" https://x.example'),
    ('curl -d "{\\"user\\":\\"bob\\",\\"password\\":\\"hunter2\\"}" https://x.example', 'curl -d "{\\"user\\":\\"bob\\",\\"password\\":<redacted>" https://x.example'),
    ('mcp-tool --config "{\\"url\\":\\"https://h.example\\",\\"apiKey\\":\\"%s\\"}"' % S, 'mcp-tool --config "{\\"url\\":\\"https://h.example\\",\\"apiKey\\":<redacted>"'),
    ('mcp-tool --config "{\\"apiKey\\":\\"%s\\",\\"url\\":\\"https://h.example\\"}"' % S, 'mcp-tool --config "{\\"apiKey\\":<redacted>"'),
]


@pytest.mark.parametrize("text,shown", ESCAPED_QUOTES)
def test_a_key_between_escaped_quotes_hides_its_value(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert scrub_args(["sh", "-c", text]) == ["sh", "-c", shown]
    assert args_have_credential("sh", ["-c", text])


@pytest.mark.parametrize("pair", [
    '"tokens":5', '"apiKeyName":"primary"', '"maxTokens":4096', '"password":""', '"password":null', '"apiKey":"${API_KEY}"', '"apiKey":"<your-api-key>"',
    '"passwordFile":"/run/secrets/pw"', '"tokenUrl":"https://login.example.com/oauth/token"', '"credentials":"include"', '"auth":"oauth2-client-credentials"',
    '"password":"changeme"', '"sessionToken":"abc123"', '"primaryKey":"customer_account_id"', '"token_type":"Bearer"', '"secretName":"prod/db"',
])
def test_what_stands_between_escaped_quotes_and_is_no_credential_stays_as_written(pair):
    text = 'curl -d "{' + pair.replace('"', '\\"') + '}" https://x.example'
    assert scrub_text(text) == text
    assert not text_has_credential(text)


def test_a_token_shape_in_front_of_a_key_between_escaped_quotes_is_hidden_too():
    shaped = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    text = 'curl -d "{\\"id\\":\\"%s\\",\\"token\\":\\"%s\\"}"' % (shaped, S)
    assert scrub_text(text) == 'curl -d "{\\"id\\":\\"<redacted>\\",\\"token\\":<redacted>"'


JDBC = "jdbc:sqlserver://db:1433;databaseName=app"


@pytest.mark.parametrize("params,shown", [
    (f";user=sa;password={S}", ";user=sa;password=<redacted>"),
    (f";user=sa;password={S};encrypt=true", ";user=sa;password=<redacted>"),  # to the end: a password may hold a semicolon
    (";user=sa;password=hunter2", ";user=sa;password=<redacted>"),
    (f";accessToken={S}", ";accessToken=<redacted>"),
    (f";user=sa;password=Ab3/{S}", ";user=sa;password=<redacted>"),  # a slash ends the host, not the password
    (f";user=sa;password={S}?x#y", ";user=sa;password=<redacted>"),
    # A session id or a signature that looks random, and a password named on its own.
    (";jsessionid=8F14E45FCEEA467FA9B62F3C1E1B7D11", ";jsessionid=<redacted>"),
    (f";sid={S}", ";sid=<redacted>"),
    (";user=sa;pwd=hunter2", ";user=sa;pwd=<redacted>"),
])
def test_a_credential_in_the_parameters_after_a_urls_host_is_hidden(params, shown):
    text = f'java -jar app.jar "--url={JDBC}{params}"'
    assert scrub_text(text) == f'java -jar app.jar "--url={JDBC}{shown}"'
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f'Bash(java -jar app.jar "--url={JDBC}{shown}")'
    assert scrub_args(["java", "-jar", "srv.jar", f"--url={JDBC}{params}"]) == ["java", "-jar", "srv.jar", f"--url={JDBC}{shown}"]
    assert args_have_credential("java", ["-jar", "srv.jar", f"--url={JDBC}{params}"])
    assert looks_like_inline_secret("JDBC_URL", JDBC + params)


@pytest.mark.parametrize("params", [
    "", ";encrypt=true;trustServerCertificate=false", ";authentication=ActiveDirectoryIntegrated", ";authentication=ActiveDirectoryServicePrincipal",
    ";keyStoreAuthentication=JavaKeyStorePassword;keyStoreLocation=/etc/keys/store.jks", ";loginTimeout=30;sessionTimeout=30", ";user=sa;password=${DB_PASSWORD}",
    ";user=sa;password=", ";applicationName=token-service", ";accessToken=${TOKEN}", ";privateKey=/etc/keys/x.pem", ";user=sa;password=changeme", ";key=primary",
    ";secretKeyRef=db-credentials", ";passwordless=true", ";tokenCacheSize=100",
    ";SID=ORCL", ";sig=v2", ";sessionId=8f14e45f-ceea-467f-a9b6-2f3c1e1b7d11", ";pwd=${DB_PWD}", ";pwd=",
])
def test_parameters_after_a_urls_host_that_hold_no_credential_stay_as_written(params):
    text = f"java -jar app.jar --url={JDBC}{params}"
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_args(text.split()) == text.split()
    assert not looks_like_inline_secret("JDBC_URL", JDBC + params)


def test_parameters_after_the_host_of_a_server_url():
    assert scrub_url(f"https://mcp.example.com;password={S}/mcp") == "https://mcp.example.com;password=<redacted>"
    assert scrub_url(f"https://mcp.example.com;password=Ab3/{S}/mcp") == "https://mcp.example.com;password=<redacted>"
    assert url_has_credential(f"https://mcp.example.com;password={S}/mcp")
    assert scrub_url(f"https://mcp.example.com;jsessionid={S}/mcp") == "https://mcp.example.com;jsessionid=<redacted>"
    assert url_has_credential(f"https://mcp.example.com;jsessionid={S}/mcp")
    assert scrub_url("https://mcp.example.com;v=2;lang=en/mcp") == "https://mcp.example.com;v=2;lang=en/mcp"
    assert not url_has_credential("https://mcp.example.com;v=2;lang=en/mcp")
    assert scrub_text("curl https://h.example;echo done") == "curl https://h.example;echo done"
    # A login in front of the host is hidden as before.
    assert scrub_text(f"x jdbc:sqlserver://sa:{S}@db;password={S}") == "x jdbc:sqlserver://<redacted>@db;password=<redacted>"


@pytest.mark.parametrize("text,shown", [
    (f"MYSQL_PWD={S} mysqldump app", "MYSQL_PWD=<redacted> mysqldump app"),
    (f"DB_PASS={S} ./run.sh", "DB_PASS=<redacted> ./run.sh"),
    (f"env SMTP_PASS='{S}' node mail.js", "env SMTP_PASS=<redacted> node mail.js"),
    (f"ansible-playbook site.yml -e ansible_become_pass={S}", "ansible-playbook site.yml -e ansible_become_pass=<redacted>"),
    (f"docker run -e dbPass={S} img", "docker run -e dbPass=<redacted> img"),
    ("cd /srv && REDIS_PASS=123e4567-e89b-12d3-a456-426614174000 ./run.sh", "cd /srv && REDIS_PASS=<redacted> ./run.sh"),
    ("DB_PASS=Kq7vR2xW ./run.sh", "DB_PASS=<redacted> ./run.sh"),  # eight letters and digits, two of them digits
    ("MYSQL_PWD=Zq9xK7mP4w/T2vB8nR5cL mysqldump app", "MYSQL_PWD=<redacted> mysqldump app"),  # a slash, but no word in front of it
    (f'tool "DB_PASS={S} and more"', 'tool "DB_PASS=<redacted>"'),
    # The name need not start the word: after a separator, $env:, a flag and its "=", or in quotes before a colon.
    (f"cd /srv&&DB_PASS={S} ./run.sh", "cd /srv&&DB_PASS=<redacted> ./run.sh"),
    (f"$env:DB_PASS='{S}'; ./run.ps1", "$env:DB_PASS=<redacted> ./run.ps1"),
    (f"docker run --env=DB_PASS={S} img", "docker run --env=DB_PASS=<redacted> img"),
    (f"docker run -eDB_PASS={S} img", "docker run -eDB_PASS=<redacted> img"),
    (f"set MYSQL_PWD={S}&& mysql app", "set MYSQL_PWD=<redacted> mysql app"),
    (f"tool '{{\"DB_PASS\":\"{S}\"}}'", "tool '{\"DB_PASS\":<redacted>'"),
])
def test_a_random_value_under_a_name_that_ends_in_pass_or_pwd_is_hidden(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert "LEAK" not in " ".join(scrub_args(["sh", "-c", text]))
    assert args_have_credential("sh", ["-c", text])


def test_what_else_a_word_with_a_pass_or_pwd_value_holds_still_counts():
    # A key later in the word still reports its credential, and still hides the word after it.
    assert scrub_text(f"deploy TWO_PASS={S};maxTokens={S}") == "deploy TWO_PASS=<redacted>"
    assert text_has_credential(f"deploy TWO_PASS={S};maxTokens={S}")
    assert scrub_text(f"node x.js ORIG_PWD={S};TOKEN= {S} deploy") == "node x.js ORIG_PWD=<redacted> <redacted> deploy"
    # Only the value up to the first space is read: here it is a word.
    assert scrub_args(["sh", "-c", "TWO_PASS=bob ./run.sh --id 8f14e45fceea467fa9b62f3c1e1b7d11"]) == \
        ["sh", "-c", "TWO_PASS=bob ./run.sh --id 8f14e45fceea467fa9b62f3c1e1b7d11"]


def test_a_random_value_under_a_name_that_ends_in_pass_or_pwd_is_hidden_in_an_argument_list():
    assert scrub_args(["env", f"DB_PASS={S}", "node", "x.js"]) == ["env", "DB_PASS=<redacted>", "node", "x.js"]
    assert scrub_args(["docker", "run", "-e", f"MYSQL_PWD={S}", "img"]) == ["docker", "run", "-e", "MYSQL_PWD=<redacted>", "img"]
    # As the whole string after sh -c, it is hidden to its end, as API_KEY=... is there.
    assert scrub_args(["sh", "-c", f"DB_PASS={S} ./run.sh"]) == ["sh", "-c", "DB_PASS=<redacted>"]
    assert scrub_args(["sh", "-c", f"API_KEY={S} ./run.sh"]) == ["sh", "-c", "API_KEY=<redacted>"]


PASS_FOLDERS_AND_NUMBERS = [
    # A folder under PWD, however random its parts: absolute, from home, relative, on a drive.
    "ORIG_PWD=/app/releases/3f2a1b9 ./deploy.sh", "BUILD_PWD=/workspace/3f2a1b9/src make", "CI_PROJECT_PWD=/builds/acme/web-app/3f2a1b9c ./ci.sh",
    "SRC_PWD=/nix/store/0c7jgw2b3yq4q3x5z6l9k8m7n6p5r4s3-hello-2.12 ./run.sh", "TMP_PWD=/private/var/folders/xz/2k3j4h5g6f7d8s9a0gn/T ./run.sh",
    "DEPLOY_PWD=~/deploy/3f2a1b9c4d ./run.sh", "OUTPUT_PWD=C:\\build\\3f2a1b9 run.cmd", "OUTPUT_PWD=C:build3f2a1b9 run.cmd",
    "BUILD_PWD=workspace/3f2a1b9/src make", "cd /srv&&BUILD_PWD=/workspace/3f2a1b9 make", "$env:BUILD_PWD='C:\\w\\3f2a1b9'",
    # A number, a word with a digit or two, a version.
    "LAST_PASS=1734789600 ./run.sh", "RENDER_PASS=GBuffer2 ./render.sh", "SHADER_PASS=pass_0x1F ./render.sh", "OCR_PASS=v2.1.0-rc3 ./ocr.sh",
    "MIN_PASS=0.95 pytest", "HASH_PASS=sha256 ./hash.sh", "TEST_PASS=PASSED ./ci.sh",
]


@pytest.mark.parametrize("text", [
    "PWD=/srv/app ./run.sh", "OLDPWD=/tmp ./run.sh", "make PASS=1", "BYPASS=true ./run.sh", "COMPASS_HOME=/x ./run.sh", "PASSENGER_ENV=prod ./run.sh",
    "FIRST_PASS=1 ./encode.sh", "TWO_PASS=true ffmpeg -i in.mp4 out.mp4", "CI_PASS=false ./ci.sh", "NUM_PASS=3 make", "GIT_ASKPASS=/usr/bin/true git fetch",
    "OLD_PWD=/srv/app ./run.sh", "TMP_PWD=/tmp/tmp.k8Zx9Qa2 ./run.sh", "SCRIPT_PWD=. ./run.sh", "BASE_PWD=relative/dir ./run.sh", "RENDER_PASS=depth ./render.sh",
    "MYSQL_PWD=$MYSQL_PWD mysqldump app", "DB_PASS=${DB_PASS} ./run.sh", "DB_PASS= ./run.sh", "SAVED_PWD=$(pwd) ./run.sh", "echo $DB_PASS",
] + PASS_FOLDERS_AND_NUMBERS)
def test_a_name_that_ends_in_pass_or_pwd_with_a_count_a_word_a_folder_or_a_pointer_stays_as_written(text):
    # Only a random value is taken for a password there: three letters and three digits or
    # more, in no word or version. A readable one is left as it is, as after a name and a colon.
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({text})"


@pytest.mark.parametrize("text", PASS_FOLDERS_AND_NUMBERS)
def test_a_folder_or_a_number_under_a_pass_or_pwd_name_stays_as_written_after_sh_c(text):
    assert scrub_args(["sh", "-c", text]) == ["sh", "-c", text]
    assert not args_have_credential("sh", ["-c", text])


@pytest.mark.parametrize("text", [
    "WORK_PWD=$HOME/builds/3f2a1b9c ./run.sh", "TMP_PWD=$TMPDIR/tmp.k8Zx9Qa2 ./run.sh", "ORIG_PWD=$PWD/sub/3f2a1b9c ./x.sh",
    "BUILD_PWD=$(pwd)/out/3f2a1b9 make", "BUILD_PWD=`pwd`/out/3f2a1b9 make", "cd /srv && WORK_PWD=${HOME}/w/8f14e45f ./deploy.sh",
    '$env:BUILD_PWD = "$env:TEMP\\3f2a1b9c"; ./build.ps1', "BUILD_PWD=%USERPROFILE%\\build\\3f2a1b9c run.cmd",
    "OUT_PWD=Build/3f2a1b9c make", "OUT_PWD=out\\3f2a1b9c make",
])
def test_a_folder_that_starts_with_a_variable_or_is_relative_under_a_pwd_name_stays_as_written(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({text})"
    argv = ["env", *text.split()]
    assert scrub_args(argv) == argv
    assert not args_have_credential(argv[0], argv[1:])


def test_a_folder_under_a_pwd_name_stays_as_written_in_an_argument_list():
    for args in (["env", "BUILD_PWD=/workspace/3f2a1b9/src", "make"], ["docker", "run", "-e", "ORIG_PWD=/app/releases/3f2a1b9", "img"],
                 ["env", "LAST_PASS=1734789600", "node", "x.js"]):
        assert scrub_args(args) == args
        assert not args_have_credential(args[0], args[1:])


@pytest.mark.parametrize("blob,shown", [
    ('{"user": "bob", "password": "%s"}' % S, '{"user": "bob", "password": <redacted>'),
    ('{"user": "bob", "password": "hunter2", "db": "app"}', '{"user": "bob", "password": <redacted> "db": "app"}'),
    ('{"url": "https://x.example", "apiKey": "%s"}' % S, '{"url": "https://x.example", "apiKey": <redacted>'),
    ("{'user': 'bob', 'token': '%s'}" % S, "{'user': 'bob', 'token': <redacted>"),
    ('{"x": 1, "headers": {"Authorization": "Bearer %s"}}' % S, '{"x": 1, "headers": {"Authorization": <redacted>'),
])
def test_a_quoted_key_with_its_value_after_a_space_hides_the_value(blob, shown):
    quote = '"' if "'" in blob else "'"
    text = f"curl -d {quote}{blob}{quote} https://x.example"
    assert scrub_text(text) == f"curl -d {quote}{shown}{quote} https://x.example"
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash(curl -d {quote}{shown}{quote} https://x.example)"
    assert scrub_args(["node", "server.js", "--config", blob]) == ["node", "server.js", "--config", shown]
    assert args_have_credential("node", ["server.js", "--config", blob])


@pytest.mark.parametrize("text", [
    "grep -r \"password\": src", "grep password: file", "echo \"token\": \"refresh\"", "jq '.a, \"token\": \"x\"' f",
    "curl -d '{\"user\": \"bob\", \"tokens\": 5}' https://x.example", "curl -d '{\"a\": 1, \"apiKeyName\": \"primary\"}' https://x.example",
    "curl -d '{\"user\": \"bob\", \"password\": \"\"}' https://x.example", "curl -d '{\"user\": \"bob\", \"password\": null}' https://x.example",
    "curl -d '{\"user\": \"bob\", \"token\": \"${TOKEN}\"}' https://x.example", "curl -d '{\"user\": \"bob\", \"auth\": \"none\"}' https://x.example",
    "curl -d '{\"user\": \"bob\", \"passwordFile\": \"/run/secrets/pw\"}' https://x.example", "curl -d '{\"x\": 1, \"credentials\": \"include\"}' https://x.example",
    "curl -d '{\"x\": 1, \"maxTokens\": 4096, \"model\": \"m\"}' https://x.example", "curl -d '{\"x\": 1, \"apiKey\": \"<your-api-key>\"}' https://x.example",
    "curl -d '{\"x\": 1, \"token_type\": \"Bearer\"}' https://x.example", "curl -d '{\"x\": 1, \"password\": \"changeme\"}' https://x.example",
    "curl -d '{\"x\": 1, \"primaryKey\": \"customer_account_id\"}' https://x.example", "curl -d '{\"x\": 1, \"secretName\": \"prod/db\"}' https://x.example",
    "curl -d '{\"x\": 1, \"sessionToken\": \"abc123\"}' https://x.example", "echo 'x, \"auth\": \"oauth2-client-credentials\"'",
])
def test_a_quoted_key_with_a_value_that_is_no_credential_stays_as_written(text):
    # As after a name and a colon in one word: a word, a number, a pointer, a placeholder and a
    # path are left as they were.
    assert scrub_text(text) == text
    assert not text_has_credential(text)


def test_an_empty_argument_after_a_quoted_key_is_read_as_any_other():
    args = ["node", "x.js", "a", '"password":', ""]
    assert scrub_args(args) == args
    assert not args_have_credential(args[0], args[1:])


@pytest.mark.parametrize("text,shown", [
    ('curl -d "{\\"token\\": \\"%s\\"}" https://x.example' % S, 'curl -d "{\\"token\\": <redacted>" https://x.example'),
    ('curl -d "{\\"user\\": \\"bob\\", \\"password\\": \\"%s\\"}" https://x.example' % S,
     'curl -d "{\\"user\\": \\"bob\\", \\"password\\": <redacted>" https://x.example'),
    # Between escaped quotes "Bearer <token>" is split at its space too.
    ('curl -d "{\\"headers\\":{\\"Authorization\\":\\"Bearer %s\\"}}" https://x.example' % S,
     'curl -d "{\\"headers\\":{\\"Authorization\\":\\"Bearer <redacted>" https://x.example'),
    ('curl -d "{\\"Authorization\\": \\"Bearer %s\\"}" https://x.example' % S, 'curl -d "{\\"Authorization\\": \\"Bearer <redacted>" https://x.example'),
    ('tool --config "{\\"url\\":\\"https://h.example\\",\\"headers\\":{\\"Authorization\\":\\"Bearer %s\\"}}"' % S,
     'tool --config "{\\"url\\":\\"https://h.example\\",\\"headers\\":{\\"Authorization\\":\\"Bearer <redacted>"'),
])
def test_a_key_between_escaped_quotes_with_its_value_after_a_space_hides_the_value(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert scrub_args(["sh", "-c", text]) == ["sh", "-c", shown]
    assert args_have_credential("sh", ["-c", text])


@pytest.mark.parametrize("text", [
    'curl -d "{\\"tokens\\": 5}" https://x.example', 'curl -d "{\\"token\\": \\"${TOKEN}\\"}" https://x.example',
    'curl -d "{\\"password\\": \\"\\"}" https://x.example', 'curl -d "{\\"apiKeyName\\": \\"primary\\"}" https://x.example',
    'curl -d "{\\"Authorization\\":\\"Bearer ${GITHUB_TOKEN}\\"}" https://x.example', 'curl -d "{\\"auth\\": \\"Bearer\\"}" https://x.example',
    'curl -d "{\\"Authorization\\": \\"Bearer $TOKEN\\"}" https://x.example', 'curl -d "{\\"auth\\": \\"Bearer token\\"}" https://x.example',
])
def test_a_key_between_escaped_quotes_with_a_value_after_a_space_that_is_no_credential_stays_as_written(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)


@pytest.mark.parametrize("text,shown", [
    (f"$env:API_KEY = '{S}'; node server.js", "$env:API_KEY = <redacted> node server.js"),
    (f'$token = "{S}"; node x.js', "$token = <redacted> node x.js"),
    (f"irm https://x.example -Headers @{{ Authorization = 'Bearer {S}' }}", "irm https://x.example -Headers @{ Authorization = 'Bearer <redacted> }"),
    (f"echo 'password = {S}' > app.ini", "echo 'password = <redacted>' > app.ini"),
    (f"echo 'api_key = {S}' >> .env", "echo 'api_key = <redacted>' >> .env"),
    # A name in quotes, as in a PowerShell table, and a name that ends in PASS or PWD.
    (f'$h = @{{ "Authorization" = "Bearer {S}" }}; irm https://x.example -Headers $h',
     '$h = @{ "Authorization" = "Bearer <redacted> }; irm https://x.example -Headers $h'),
    (f"$h = @{{ 'X-Api-Key' = '{S}' }}", "$h = @{ 'X-Api-Key' = <redacted> }"),
    (f"$env:MYSQL_PWD = '{S}'; mysqldump app", "$env:MYSQL_PWD = <redacted> mysqldump app"),
])
def test_a_random_value_after_a_secret_named_key_and_an_equals_sign_with_spaces_is_hidden(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert "LEAK" not in " ".join(scrub_args(["pwsh", "-Command", text]))
    assert args_have_credential("pwsh", ["-Command", text])


def test_a_command_after_a_hidden_value_with_spaces_round_the_equals_sign_is_still_followed():
    assert scrub_text(f"$env:API_KEY = '{S}'; curl -u admin:{S} https://x.example") == "$env:API_KEY = <redacted> curl -u admin:<redacted> https://x.example"


@pytest.mark.parametrize("text", [
    '[ "$API_KEY" = "" ]', '[ "$1" = "--token" ]', 'test "$AUTH" = "none"', "if [ $TOKEN = x ]; then echo y; fi", "$env:API_KEY = $null",
    "$env:API_KEY = ''", "$token = Get-Secret api", "$env:TOKEN_FILE = 'C:\\secrets\\token.txt'", "$headers = @{ Accept = 'application/json' }",
    "@{ Authorization = $auth }", "@{ Authorization = \"Bearer $token\" }", "echo 'token = 5'", "echo 'password = required' > policy.ini",
    "echo 'auth = none' >> app.ini", "echo 'tokens = 4096'", "git config credential.helper = store", "x = 1", "let token = await getToken()",
    "echo 'the token = the one from the dashboard'", "echo 'api_key = ${API_KEY}'", "echo 'password = <your-password>'", "$env:PWD = 'C:\\srv\\app'",
    "echo 'secret = changeme'", "psql -c \"select * from t where token = 'x'\"", "$env:GITHUB_TOKEN = $env:GH_TOKEN", "echo 'apiKeyName = primary'",
    "echo 'password = hunter2' > app.ini", '[ "$DB_PASS" = "" ]', "$env:BUILD_PWD = 'C:\\w\\3f2a1b9'", "$env:LAST_PASS = 1734789600",
    "@{ 'Accept' = 'application/json' }", '@{ "Authorization" = "Bearer $token" }', "$env:DB_PASS = 'hunter2'",
])
def test_a_secret_named_key_and_an_equals_sign_with_spaces_and_no_random_value_stays_as_written(text):
    # Only a random value is taken for a credential there: a readable one, a pointer, a
    # placeholder and a path are left as they are, so a plain-word password is printed.
    assert scrub_text(text) == text
    assert not text_has_credential(text)


def test_an_empty_argument_after_a_secret_named_key_and_an_equals_sign_is_read_as_any_other():
    args = ["pwsh", "-c", "$env:API_KEY", "=", ""]
    assert scrub_args(args) == args
    assert not args_have_credential(args[0], args[1:])


def test_a_header_table_spread_over_an_argument_list_keeps_its_scheme_and_hides_the_value():
    args = ["pwsh", "-c", "irm", "https://x.example", "-Headers", "@{", "Authorization", "=", f"Bearer {S}", "}"]
    assert scrub_args(args) == args[:-2] + ["Bearer <redacted>", "}"]
    assert args_have_credential(args[0], args[1:])


def test_a_here_string_for_a_flag_that_reads_standard_input_is_hidden():
    assert scrub_text(f"docker login -u me --password-stdin ghcr.io <<< {S}") == "docker login -u me --password-stdin ghcr.io <<< <redacted>"
    assert scrub_text(f"docker login -u me --password-stdin ghcr.io <<<{S}") == "docker login -u me --password-stdin ghcr.io <<<<redacted>"
    assert text_has_credential(f"docker login -u me --password-stdin ghcr.io <<< {S}")
    assert scrub_text('docker login --password-stdin ghcr.io <<< "$CR_PAT"') == 'docker login --password-stdin ghcr.io <<< "$CR_PAT"'
    assert scrub_text(f"printf '%s' {S} | gh auth login --with-token") == "printf <redacted> <redacted> | gh auth login --with-token"
    assert scrub_text("wc -l <<< some-words-here") == "wc -l <<< some-words-here"  # no secret flag, no secret


# ---------------------------------------------------------------- what is shown is not garbled


def test_a_command_substitution_is_a_pointer_and_is_shown_whole():
    for text in ("TOKEN=$(cat t) ./run.sh", "TOKEN=`cat t` ./run.sh", 'TOKEN="$(cat ~/.token)" ./run.sh', "export GH_TOKEN=$(gh auth token); gh pr list",
                 "TOKEN=$(vault read -field=token secret/x) ./deploy.sh", "srv --token $(cat t) --port 80", "srv --token ${SRV_TOKEN} --port 80"):
        assert scrub_text(text) == text
        assert not text_has_credential(text)
        assert scrub_rule(f"Bash({text})") == f"Bash({text})"
    # The command inside it is scrubbed like any other.
    assert scrub_text(f"TOKEN=$(curl -u admin:{S} https://x.example) ./run.sh") == "TOKEN=$(curl -u admin:<redacted> https://x.example) ./run.sh"
    assert text_has_credential(f"TOKEN=$(curl -u admin:{S} https://x.example) ./run.sh")
    assert scrub_text("TOKEN=$(echo sk-ant-substLEAK0123456789abcdef) ./run.sh") == "TOKEN=$(echo <redacted>) ./run.sh"
    # One that does not close is not a pointer, and nothing expands one in an argument list.
    assert "LEAK" not in scrub_text(f"TOKEN=$({S} ./run.sh")
    assert scrub_args(["srv", "--token", "$(cat t)"]) == ["srv", "--token", "<redacted>"]
    assert scrub_args(["srv", "API_KEY=$(cat t)"]) == ["srv", "API_KEY=<redacted>"]


def test_a_redirect_is_not_a_value():
    assert scrub_text("gh auth login --with-token < tok") == "gh auth login --with-token < tok"
    assert scrub_text("srv --token | tee log") == "srv --token | tee log"
    assert scrub_text(f"srv --token <<< {S}") == "srv --token <<< <redacted>"
    assert scrub_args(["srv", "--token", "<"]) == ["srv", "--token", "<redacted>"]  # an argument list has no redirects


def test_a_rule_keeps_its_closing_pattern():
    assert scrub_rule(f"Bash(mysql -uroot -p{S}:*)") == "Bash(mysql -uroot -p<redacted>:*)"
    assert scrub_rule(f"Bash(curl -u admin:{S}:*)") == "Bash(curl -u admin:<redacted>:*)"
    assert scrub_rule(f"Bash(GH_TOKEN={S} gh api:*)") == "Bash(GH_TOKEN=<redacted> gh api:*)"
    assert scrub_rule(f"Bash(export API_KEY={S}:*)") == "Bash(export API_KEY=<redacted>:*)"
    assert rule_has_credential(f"Bash(mysql -uroot -p{S}:*)")


# ---------------------------------------------------------------- a text that is cut

SHAPED = "gh" + "p_" + "Zq7xK9mP4wT2" + "vB8nR5cL1hD3" + "Jf6gY0sWe2Uk"  # made up, with the shape of a GitHub token


@pytest.mark.parametrize("pad", range(0, 45, 4))
def test_a_text_cut_inside_a_token_shows_none_of_it(tmp_path, pad):
    # A finding's title holds the first 60 characters of a hook command or a rule, and a prompt
    # hook is listed by its first 80. A token in a host name, after a URL in the same word or in
    # front of a secret key is left to the last pass over the report, and after a cut what is
    # left of it has no shape for that pass to find. `pad` moves the token through the cut.
    out = "o" * pad + "ut"
    commands = [f"notify -o {out} --cfg '{{\"u\":\"https://x.example\",\"t\":\"{SHAPED}\"}}'", f"curl -o {out} -s --retry 2 https://{SHAPED}.example/health",
                f"notify -o {out} '{{\"id\":\"{SHAPED}\",\"token\":\"abc\"}}'", f"curl -o {out} -u {SHAPED}:x https://x.example"]
    prompt = f"Before you stop, write {out} and check that {{\"api\":\"https://api.example\",\"key\":\"{SHAPED}\"}} still works."
    home, proj = tmp_path / "home", tmp_path / "proj"
    write(proj / ".claude" / "settings.json", {
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": c} for c in commands] + [{"type": "prompt", "prompt": prompt}]}]},
        "permissions": {"allow": [f"Bash(curl -o {out} -u admin:{S} https://{SHAPED}.example)"]},
    })
    write(home / ".codex" / "config.toml", 'model = "x"\n')
    write(proj / ".codex" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": commands[1]}]}]}})
    write(home / ".gemini" / "settings.json", {"tools": {"allowed": [f"run_shell_command(curl -o {out} -u admin:{S} https://{SHAPED}.example)"]}})
    report = scan(home, proj)
    titles = [f.title for f in report.findings]
    assert sum(t.startswith("Repository hook on Stop runs ") for t in titles) == 6
    assert any(t.startswith("Permission rule ") for t in titles) and any(t.startswith("tools.allowed entry ") for t in titles)
    for text in (render_text(report, top=99), render_markdown(report), json.dumps(report.to_dict())):
        assert SHAPED[:8] not in text


@pytest.mark.parametrize("pad", [0, 30, 59])
def test_a_token_that_starts_before_the_cut_is_hidden_wherever_its_shape_shows(pad):
    late = "sk-" + "a" * 200 + "7" + "b" * 20  # its digit, which makes it a token, comes 204 characters in
    text = " " * pad + late + " and more" * 10000
    assert cut_shown(text, 60) == (" " * pad + "<redacted>" + " and more" * 10)[:60]
    assert cut_shown(" " * pad + SHAPED + " and more", 80) == " " * pad + "<redacted> and more"


@pytest.mark.parametrize("filler", [0, 6, 10])
def test_a_long_token_hidden_before_the_cut_pulls_no_part_of_another_into_the_title(tmp_path, filler):
    # A hidden token is shorter than the token, so what follows it moves forward. Here a made-up
    # JWT of 420 characters is hidden, and a token that started 440 characters in is then inside
    # the first 60. It is hidden too, as the whole text is read before the cut.
    jwt = "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "J" + ("a1B2c3D4e5F6g7H8" * 22)[:330] + "." + ("Q7rT9uV1wX3yZ5" * 6)[:65] + "x" * filler
    command = "notify '{\"a\":\"" + jwt + "\",\"b\":\"" + SHAPED + "\",\"token\":\"abc\"}'"
    assert SHAPED[:8] not in cut_shown(scrub_text(command), 60)
    home, proj = tmp_path / "home", tmp_path / "proj"
    write(proj / ".claude" / "settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})
    write(home / ".claude" / "settings.json", {})
    report = scan(home, proj)
    assert any(f.title.startswith("Repository hook on Stop runs ") for f in report.findings)
    for text in (render_text(report, top=99), render_markdown(report), json.dumps(report.to_dict())):
        assert SHAPED[:8] not in text


# ---------------------------------------------------------------- time


def test_time_grows_in_step_with_the_input():
    # Eight times the words may take eight times as long, not sixty-four. The bound is loose
    # so that a busy machine does not fail it, and still far from what a quadratic walk gives.
    def seconds(text: str) -> float:
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            scrub_text(text)
            best = min(best, time.perf_counter() - start)
        return best

    for unit in ("--password-stdin ", "TOKEN=$(a ", "auth:a:", "mysql -pa ; ", "x <<< ", "x;curl -u a:b "):
        small, large = seconds(unit * 3_000), seconds(unit * 24_000)
        assert large < small * 28 + 0.05, (unit, small, large)


@pytest.mark.parametrize("command", [
    'curl -u "$A:$B" https://x.example', "curl -u $A:$B https://x.example", 'curl -u "admin:${PW}" https://x.example',
    'curl -u "admin:$(cat pwfile)" https://x.example', 'curl -u"$A:$B" https://x.example', "curl --user=admin:$PW https://x.example",
    'mysql -p"$PW" app', "mysql -p$PW app", 'mysqldump -p"${PW}" app', 'sshpass -p"$PW" ssh host', "cd /srv&&mysql -p$PW app",
])
def test_a_password_passed_through_a_variable_is_hidden_and_not_reported(command):
    assert "<redacted>" in scrub_text(command)
    assert not text_has_credential(command)


@pytest.mark.parametrize("command", [
    # single quotes expand nothing, a mixed-case name may be a password, and more than a variable is a literal
    "mysql -p'$PW' app", "curl -u 'admin:$pw' https://x.example", 'mysql -p"$ecr3tPw" app', 'mysql -p"$PW"abc123 app',
    'curl -u "admin:${PW}x9Zk2" https://x.example', "curl -u $A:hunter2hunter2 https://x.example",
])
def test_a_literal_password_next_to_a_variable_is_still_reported(command):
    assert "<redacted>" in scrub_text(command)
    assert text_has_credential(command)


def test_an_argument_list_expands_only_braces():
    assert not args_have_credential("mysql", ["-p${PW}", "app"])
    assert args_have_credential("mysql", ["-p$PW", "app"])
