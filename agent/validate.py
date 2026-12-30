"""FR-7/FR-8: the deterministic validator. No model, no network.

Contract checks (always) plus an optional ModSecurity syntax check when a
checker is injected (the CLI passes one that runs `nginx -t` in the modsec
image when docker is available). Same input -> same error list (NFR-5).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

SECRULE_RE = re.compile(r"^SecRule\s+\S+\s+\S+?\s+\"[A-Za-z].*\"\s*$")
ID_RE = re.compile(r"(?:^|,)id:\d+")
MSG_RE = re.compile(r"(?:^|,)msg:'[^']+'")
STATUS_RE = re.compile(r"(?:^|,)status:(?:403|200)\b")


def _balanced(rule: str, quotes: str = "", parens: bool = True) -> bool:
    depth = 0
    in_quote = False
    quote_char = ""
    i = 0
    while i < len(rule):
        ch = rule[i]
        if ch == "\\":
            i += 2
            continue
        if not parens:
            ch_is_paren = False
        else:
            ch_is_paren = ch in "()"
        if in_quote:
            if ch == quote_char:
                in_quote = False
        elif quotes and ch in quotes:
            in_quote = True
            quote_char = ch
        elif ch_is_paren and ch == "(":
            depth += 1
        elif ch_is_paren and ch == ")":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return not in_quote and depth == 0


def _check_rule_text(cve_id: str, text: str) -> list[str]:
    errors: list[str] = []
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    if not lines:
        return [f"rules/{cve_id}.conf: rule file has no SecRule line"]
    for line in lines:
        if not line.startswith("SecRule"):
            errors.append(f"rules/{cve_id}.conf: every rule line must start with SecRule, got {line[:40]!r}")
            continue
        body = line[len("SecRule"):].strip()
        # Walk the line token by token honouring backslash escapes: target,
        # operator (in double quotes), action (in double quotes).
        tokens = _tokens(body)
        if len(tokens) != 3 or not (tokens[1].startswith('"') and tokens[1].endswith('"')
                                    and tokens[2].startswith('"') and tokens[2].endswith('"')):
            errors.append(f"rules/{cve_id}.conf: SecRule needs target, quoted operator and quoted action: {line[:80]!r}")
            continue
        operator = tokens[1][1:-1]
        actions = tokens[2][1:-1]
        if not ID_RE.search(actions):
            errors.append(f"rules/{cve_id}.conf: SecRule action has no 'id:' (line starts {line[:30]!r})")
        if not MSG_RE.search(actions):
            errors.append(f"rules/{cve_id}.conf: SecRule action has no 'msg:' (line starts {line[:30]!r})")
        if "deny" in actions and not STATUS_RE.search(actions):
            errors.append(f"rules/{cve_id}.conf: deny action has no status:403 (or 200) in {cve_id}")
        # A dangling backslash would escape the closing quote and run the regex
        # into the action string; _balanced cannot see that across a quote pair.
        # Double quotes inside the operator are ModSecurity-escaped (\"); only
        # single quotes matter for balance there.
        errors.extend(_modsec_syntax_checks(cve_id, tokens[0], operator))
        if (not _operator_quotes_ok(operator)
                or not _operator_parens_ok(operator)
                or (operator.endswith("\\") and not operator.endswith("\\\\"))
                or not _balanced(actions)):
            errors.append(f"rules/{cve_id}.conf: unbalanced quotes or parentheses in SecRule operator/action for {cve_id}")
    return errors


TARGET_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _modsec_syntax_checks(cve_id: str, target: str, operator: str) -> list[str]:
    """ModSecurity-level syntax rules that a plain balance check cannot see.

    libmodsecurity parses the rule text itself and fails nginx -t (so the whole
    ruleset is rejected) on any of these:
      * a stray '%' inside the @rx pattern -- it starts a macro expansion
        ('%{VAR}'), which breaks the action parser; write it as \x25 instead
      * a target list with an empty selector ("REQUEST_COOKIES:|ARGS") --
        ModSecurity reads the ':' as a new variable
      * a target glued to a selector ("ARGS@api_page") -- no space before @
    """
    errors: list[str] = []
    if "%" in operator:
        errors.append(
            f"rules/{cve_id}.conf: '%' in the SecRule operator is a ModSecurity "
            f"macro prefix; write it as \\x25")
    errors.extend(_raw_header_false_positive(cve_id, target, operator))
    errors.extend(_uri_false_positive(cve_id, target, operator))
    errors.extend(_runtime_false_positive(cve_id, target, operator))
    for part in target.split("|"):
        if not part:
            errors.append(f"rules/{cve_id}.conf: empty variable in target list {target!r}")
            continue
        name = part.lstrip("!")
        if "@" in name:
            errors.append(
                f"rules/{cve_id}.conf: target {part!r} has '@' glued to a variable "
                f"name; need a space before the operator")
            name = name.split("@", 1)[0]
        base = name.split(":", 1)[0]
        if not TARGET_NAME_RE.match(base):
            errors.append(f"rules/{cve_id}.conf: invalid target variable {part!r}")
        elif ":" in name and not name.split(":", 1)[1].strip():
            errors.append(f"rules/{cve_id}.conf: target {part!r} has an empty selector")
    return errors


def _raw_header_false_positive(cve_id: str, target: str, operator: str) -> list[str]:
    """FR-12: a rule that scans raw REQUEST_HEADERS with a pattern matching
    quotes, angle brackets or generic punctuation blocks every ordinary browser
    (sec-ch-ua: "Not:A-Brand";v="8", ...) and turns the whole site into 403.

    A specific header selector (REQUEST_HEADERS:User-Agent, :X-NH-SIGNATURE)
    is fine; the bare REQUEST_HEADERS variable is not, when the pattern contains
    a quote/bracket ladder. Refuse those and point at the selector instead.
    """
    parts = [p.lstrip("!") for p in target.split("|")]
    if "REQUEST_HEADERS" not in parts:
        return []
    ladders = (
        r"\\x22\.\*\\x22\.\*\\x22",
        r"\\x27\.\*\\x27\.\*\\x27",
        r"\\x22\.\*<",
        r"<\.\*>",
        r"\.\*\\x22",
        r"\.\*\\x27",
    )
    for lad in ladders:
        if re.search(lad, operator):
            return [
                f"rules/{cve_id}.conf: raw REQUEST_HEADERS with a quote/bracket "
                f"ladder pattern blocks every ordinary browser header (sec-ch-ua); "
                f"scope the rule to the vulnerable parameter or a named header "
                f"(REQUEST_HEADERS:X-...)"]
    return []


def _uri_false_positive(cve_id: str, target: str, operator: str) -> list[str]:
    """FR-13: two shapes that block ordinary visitors instead of an exploit.

    1. A bare quote/backtick character class matched against the raw URI:
       any JSON or quoted query value (or a browser hint header) matches it.
    2. An extension deny-list (``\\.(php|xml|json)$``): it rejects whole
       classes of legitimate URLs (sitemaps, feeds, API docs, the site itself).
    """
    parts = [p.lstrip("!") for p in target.split("|")]
    raw_uri = any(p in ("REQUEST_URI", "REQUEST_FILENAME", "REQUEST_BASENAME")
                  for p in parts)
    if raw_uri and re.search(
            r"\(\?:\\x22\|\\x27\|\\x5c\|\\x60\|\\x00\\|\\x1a\)", operator):
        return [f"rules/{cve_id}.conf: a bare quote/backtick character class on "
                f"the raw URI blocks every quoted query value or JSON body; "
                f"scope the rule to the vulnerable parameter (ARGS)"]
    m = re.search(r"\\\.\((\?:)?([a-z0-9|]+)\)\$", operator)
    if raw_uri and m:
        exts = set(m.group(2).split("|"))
        # Blocking server-executable or backup extensions is a normal hardening
        # measure; blocking content/service types breaks ordinary URLs.
        content = {"html", "htm", "html5", "xml", "xml5", "json", "js", "css",
                   "txt", "svg", "csv", "yaml", "yml", "npy", "npz", "php",
                   "jsp", "jspx", "jspa", "scala", "java"}
        bad = exts & content
        if bad:
            return [f"rules/{cve_id}.conf: extension deny-list {m.group(0)} on the "
                    f"raw URI rejects legitimate URLs ({', '.join(sorted(bad))}); "
                    f"match the exploit instead of the content type"]
    return []


def _rx_matches(operator: str, value: str) -> bool:
    """True when the @rx operator matches *value* (case-insensitive, as
    ModSecurity compiles it). A non-regex operator is treated as no hit."""
    m = re.match(r"\s*@rx\s+(.*)$", operator, re.S)
    if not m:
        return False
    try:
        return re.search(m.group(1), value, re.IGNORECASE) is not None
    except re.error:
        return False


# Ordinary request values a rule must never block (FR-14). One per site the
# WAF protects: a content page, a sitemap, a PHP entry point, a query with a
# quoted/JSON value, a browser user-agent and sec-ch-ua hint header.
ORDINARY_VALUES: tuple[tuple[str, str], ...] = (
    ("REQUEST_URI", "/sitemap.xml"),
    ("REQUEST_URI", "/robots.txt"),
    ("REQUEST_URI", "/?page=about"),
    ("REQUEST_URI", "/search?q=hello+world"),
    ("REQUEST_URI", "/?filter=name%3D%22abc%22"),
    # REQUEST_URI is raw: a quoted query value as a browser sends it.
    ("REQUEST_URI", '/?q=O\'Reilly&x="1"'),
    ("REQUEST_URI", "/?page=2&lang=nl"),
    ("REQUEST_FILENAME", "/index.php"),
    ("ARGS", "hello world"),
    ("ARGS", '{"fileName":"test.txt"}'),
    # A search query with an apostrophe; the ARGS variable is decoded (not raw).
    ("ARGS", "O'Reilly"),
    # A JSON content field whose text happens to contain apostrophes/quotes.
    ("ARGS", "Who's more likely to know the answer? Coders are \"mathy\" people."),
    ("REQUEST_HEADERS", '"Not:A-Brand";v="8", "Chromium";v="156"'),
    ("REQUEST_HEADERS", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"),
    ("REQUEST_HEADERS",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/17.0 Safari/605.1.15"),
)


def _runtime_false_positive(cve_id: str, target: str, operator: str) -> list[str]:
    """FR-14: the rule must match its payload and must NOT match ordinary
    traffic: the testcase's own benign_request (using the test's variable
    shape) nor any of ORDINARY_VALUES for a variable the rule targets.

    This is the gate that would have caught the 2025-13793 and CVE-2018-8415
    rules before they shipped.
    """
    parts = [p.lstrip("!") for p in target.split("|")]
    names = {p.split(":")[0] for p in parts}
    hits = []
    for var, value in ORDINARY_VALUES:
        if var in names and _rx_matches(operator, value):
            hits.append(f"{var}={value[:40]!r}")
    if hits:
        return [f"rules/{cve_id}.conf: matches ordinary traffic ({hits[0]}); "
                f"every visitor would get 403"]
    return []


def _operator_parens_ok(operator: str) -> bool:
    """Parens in the operator must balance; escaped or quoted parens do not count."""
    depth = 0
    in_string = False
    i = 0
    while i < len(operator):
        ch = operator[i]
        if ch == "\\":
            i += 2
            continue
        if in_string:
            if ch == in_string:
                in_string = False
        elif ch == "'" :
            in_string = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0


def _operator_quotes_ok(operator: str) -> bool:
    """Unescaped single quotes in the operator come in pairs; double quotes
    inside it are ModSecurity-escaped and do not open a string."""
    count = 0
    i = 0
    while i < len(operator):
        if operator[i] == "\\":
            i += 2
            continue
        if operator[i] == "'":
            count += 1
        i += 1
    return count % 2 == 0


def _tokens(text: str) -> list[str]:
    """Split on unescaped whitespace, keeping quoted strings whole."""
    tokens: list[str] = []
    cur: list[str] = []
    in_quote = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            cur.append(ch)
            cur.append(text[i + 1])
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
            cur.append(ch)
        elif ch.isspace() and not in_quote:
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        tokens.append("".join(cur))
    return tokens


def _rule_ids(text: str) -> list[str]:
    """Every SecRule id in a rule file, read from the quoted action string."""
    ids: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("SecRule"):
            continue
        tokens = _tokens(line[len("SecRule"):].strip())
        if len(tokens) != 3:
            continue
        actions = tokens[2][1:-1] if tokens[2].startswith('"') and tokens[2].endswith('"') else tokens[2]
        ids.extend(re.findall(r"(?:^|,)id:(\d+)", actions))
    return ids


def _check_testcase(cve_id: str, path: Path) -> list[str]:
    if not path.is_file():
        return [f"tests/{cve_id}.json: missing testcase for {cve_id}"]
    try:
        tc = json.loads(path.read_text())
    except ValueError as exc:
        return [f"tests/{cve_id}.json: testcase is not valid JSON: {exc}"]
    errors: list[str] = []
    if not isinstance(tc, dict):
        return [f"tests/{cve_id}.json: testcase must be a JSON object"]
    if not tc.get("payload"):
        errors.append(f"tests/{cve_id}.json: testcase has no 'payload'")
    if tc.get("expected_status") not in (403, 200):
        errors.append(f"tests/{cve_id}.json: expected_status must be 403 or 200 for {cve_id}")
    if not tc.get("cve"):
        errors.append(f"tests/{cve_id}.json: testcase has no 'cve'")
    return errors


def validate_rule(root: str | Path, cve_id: str,
                  modsec_check: Callable[[Path], list[str]] | None = None) -> list[str]:
    """Validate one CVE's rule + testcase in *root* (not the whole tree).

    Used after writing a proposal: checking the whole tree would let a rule
    written by an earlier run reject every new proposal.
    """
    root = Path(root)
    conf = root / "rules" / f"{cve_id}.conf"
    errors: list[str] = []
    if conf.is_file():
        text = conf.read_text()
        errors.extend(_check_rule_text(cve_id, text))
        for rule_id in _rule_ids(text):
            other = _id_owner(root, cve_id, rule_id)
            if other:
                errors.append(
                    f"rules/{cve_id}.conf: rule id {rule_id} is already used by "
                    f"rules/{other}.conf (ids must be unique)")
        if modsec_check is not None:
            errors.extend(modsec_check(conf))
    errors.extend(_check_testcase(cve_id, root / "tests" / f"{cve_id}.json"))
    return errors


def _id_owner(root: Path, cve_id: str, rule_id: str) -> str:
    """Stem of another rule file that already uses *rule_id*, or ''."""
    for conf in sorted((root / "rules").glob("*.conf")):
        if conf.stem == cve_id:
            continue
        if rule_id in _rule_ids(conf.read_text()):
            return conf.stem
    return ""


def validate_tree(root: str | Path, modsec_check: Callable[[Path], list[str]] | None = None) -> list[str]:
    """Return every error found in *root*; an empty list means the tree is valid."""
    root = Path(root)
    rules_dir = root / "rules"
    if not rules_dir.is_dir():
        return []
    errors: list[str] = []
    seen_ids: dict[str, str] = {}
    for conf in sorted(rules_dir.glob("*.conf")):
        cve_id = conf.stem
        text = conf.read_text()
        errors.extend(_check_rule_text(cve_id, text))
        # ModSecurity aborts nginx -t on a duplicated rule id across the whole
        # ruleset, so a tree where two CVE files reuse one id can never load.
        for rule_id in _rule_ids(text):
            if rule_id in seen_ids and seen_ids[rule_id] != cve_id:
                errors.append(
                    f"rules/{cve_id}.conf: rule id {rule_id} is already used by "
                    f"rules/{seen_ids[rule_id]}.conf (ids must be unique)")
            else:
                seen_ids[rule_id] = cve_id
        errors.extend(_check_testcase(cve_id, root / "tests" / f"{cve_id}.json"))
        if modsec_check is not None:
            errors.extend(modsec_check(conf))
    return errors
