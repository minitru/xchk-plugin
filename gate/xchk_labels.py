#!/usr/bin/env python3
"""Inline content classification for the gate — stdlib only, precision first.

This is the FIRST of two tiers described in docs/label-pipeline.md. It runs
in-process on every gated tool call, so it must be cheap and dependency-free.
The second tier (Presidio for PII/PHI, Gitleaks for secrets) runs as a local
sidecar and covers the recall this tier deliberately gives up.

DESIGN RULE: PRECISION OVER RECALL, ALWAYS.

A false positive stops a person's work and teaches them the gate is noise. A
false negative is invisible here and is caught — or honestly not caught — by
the sidecar. So this tier only claims what it can nearly prove: checksummed
card numbers, key material with unmistakable headers, vendor token formats
with fixed prefixes, and structurally valid SSNs. Deliberately ABSENT:
free-text names, street addresses, phone numbers and bare email addresses,
all of which are common enough in ordinary work that flagging them would
train operators to override every label they ever see.

WHAT ABSENCE MEANS. Returning [] means "this tier detected nothing", never
"this content is clean". The registry records the distinction and the console
must render it as such — a classifier that renders silence as safety
manufactures confidence it has not earned.
"""

from __future__ import annotations

import base64
import re

DETECTOR = "xchk-inline"
DETECTOR_VERSION = "1.4.0"

# Cap the scanned text. Tool inputs are normally small; a pathological one
# must not turn every tool call into a regex benchmark.
# A TOOL CALL BIGGER THAN THE CAP IS HELD, NOT PASSED HALF-READ (15 Dec 2026; xchk-app docs/CONFLICTS.md row 152). Until
# 1.4.0 the first 256 KB were read and the rest was not, so a key past that point passed with no label: the same hole the
# grokbot-guard comparison found in its own head-and-tail cut. The cap is now 1 MiB (one costs well under a second here),
# and too_large_to_screen() tells the hook to hold a call whose content runs past it. A person's typed words are not
# held for size; only the opening of a request leaves the machine.
MAX_SCAN_BYTES = 1024 * 1024


def _luhn_ok(digits: str) -> bool:
    """Checksum used by every major card network — this is what makes
    HAS_PAYMENT a near-proof rather than 'sixteen digits appeared'."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Card-shaped runs, allowing spaces/hyphens as humans and exports write them.
_CARD_RE = re.compile(r"(?<![0-9])(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6011)"
                      r"[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{1,4}(?![0-9])")

# SSA structural rules: area 000/666/900-999 are never issued, and neither
# group 00 nor serial 0000. Applying them turns a 9-digit match from noise
# into something worth a person's attention.
_SSN_RE = re.compile(r"(?<![0-9-])(?!000|666|9[0-9]{2})([0-8][0-9]{2})"
                     r"-(?!00)([0-9]{2})-(?!0000)([0-9]{4})(?![0-9-])")

# Key material and vendor tokens: fixed, self-announcing formats. A hit here
# is not a heuristic — these strings do not occur by accident.
_SECRET_PATTERNS = (
    ("pem-private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("github-token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}")),
    ("openai-key", re.compile(r"(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}")),
    # 1.4.0 (15 Dec 2026; row 152, the formats grokbot-guard knows and we did not). An Anthropic key was caught, but
    # named an OpenAI key; it has its own name now.
    ("anthropic-key", re.compile(r"(?<![A-Za-z0-9])sk-ant-(?:api|admin|oat)[0-9]{2}-[A-Za-z0-9_-]{20,}")),
    ("huggingface-token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])")),
    ("sendgrid-key", re.compile(r"(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")),
    ("hubspot-token", re.compile(r"(?<![A-Za-z0-9])pat-(?:na|eu)[12]-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])")),
    ("putty-private-key", re.compile(r"PuTTY-User-Key-File-[23]:")),
    # A password inside a database URL; a stock placeholder (user:password@, postgres:postgres@, ${VAR}) is not one.
    ("database-url-password", re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:/@'\"]+:"
        r"(?!(?:password|passwd|pass|pwd|secret|changeme|example|postgres|root|test|admin|guest|user|mysql|redis)@)"
        r"(?![$<{*%])[^\s@/'\"]{4,}@")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9])")),
    ("stripe-key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
)


# PUBLISHED EXAMPLE VALUES (15 Dec 2026; row 152). AWS's documentation key and the card networks' test numbers appear in
# every SDK's docs and every payments test suite; a hold on one teaches a person to approve holds. Skipped on a TOOL CALL
# only: a person's typed words still label them (recall first there, and test_labels_typed asserts it).
_EXAMPLE_CARDS = frozenset((
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "4222222222222",
    "5555555555554444", "5105105105105100", "5200828282828210", "2223003122003222",
    "378282246310005", "371449635398431", "6011111111111117", "6011000990139424", "3056930009020004", "3566002020360505",
))


def _is_example(kind: str, value: str) -> bool:
    if kind == "card":
        return re.sub(r"[- ]", "", value) in _EXAMPLE_CARDS
    return "EXAMPLE" in value


# US HEALTH IDENTIFIERS (15 Dec 2026; row 152). Each only beside its own word and only when its checksum or format holds:
# HAS_PHI asks for level 4 and a passkey, so a guess here costs a person a hold. NPI: ten digits, Luhn over "80840" and
# the number. DEA: two letters and seven digits, the last the DEA's own check digit. MBI: CMS's eleven-character format.
_NPI_RE = re.compile(r"(?i:\bNPI\b)[^0-9\n]{0,24}(?<![0-9])([12][0-9]{9})(?![0-9])")
_DEA_RE = re.compile(r"(?i:\bDEA\b)[^A-Za-z0-9\n]{0,24}(?<![A-Za-z0-9])([ABCDEFGHJKLMPRSTUX][A-Z9][0-9]{7})(?![A-Za-z0-9])")
_MBI_C = "AC-HJKMNP-RT-Y"
_MBI_RE = re.compile(r"(?i:\b(?:MBI|Medicare)\b)[^A-Za-z0-9\n]{0,30}(?<![A-Za-z0-9])"
                     r"([1-9][%s][%s0-9][0-9]-?[%s][%s0-9][0-9]-?[%s]{2}[0-9]{2})(?![A-Za-z0-9])" % ((_MBI_C,) * 5))


def _dea_ok(d: str) -> bool:
    n = [int(c) for c in d[2:]]
    return (n[0] + n[2] + n[4] + 2 * (n[1] + n[3] + n[5])) % 10 == n[6]


def classify_health(blob: str) -> list:
    kinds = []
    if any(_luhn_ok("80840" + m.group(1)) for m in _NPI_RE.finditer(blob)):
        kinds.append("npi")
    if any(_dea_ok(m.group(1)) for m in _DEA_RE.finditer(blob)):
        kinds.append("dea")
    if _MBI_RE.search(blob):
        kinds.append("mbi")
    return [_label("HAS_PHI", 85, len(kinds), ",".join(kinds))] if kinds else []


def _label(name, confidence_pct, spans, detail=None):
    return {
        "label": name,
        "source": "derived",
        "detector": f"{DETECTOR}:{detail}" if detail else DETECTOR,
        "detectorVersion": DETECTOR_VERSION,
        "confidencePct": confidence_pct,
        "spanCount": spans,
    }


# ── HAS_BANKING (detector 1.1.0, 15 Sep 2026: the "Banking & payments watch" package) ──────────────────
# Bank-side identifiers and transfer intent. IBAN and ABA carry checksums (near-proof); an account number
# needs its cue word; a transfer verb needs an amount beside it. Each is scored on its own.
_IBAN_RE = re.compile(r"(?<![A-Z0-9])([A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?)(?![A-Z0-9])")
_ABA_RE = re.compile(r"(?i)(?:routing|aba|rtn|transit)[^0-9]{0,20}(?<![0-9])([0-9]{9})(?![0-9])")
_ACCT_RE = re.compile(r"(?i)\b(?:account|acct|a/c)\s*(?:number|no\.?|num|#)\s*[:#]?\s*(?<![0-9])([0-9][0-9 -]{5,20}[0-9])(?![0-9])")
_XFER_RE = re.compile(r"(?i)\b(?:wire|ach|remit(?:tance)?|payout|transfer|disburse|send)\b[^\n]{0,60}?(?:[$€£]\s?[0-9][0-9,]*(?:\.[0-9]{2})?|[0-9][0-9,]*(?:\.[0-9]{2})?\s?(?:usd|eur|gbp|cad|dollars))")


def _iban_ok(s: str) -> bool:
    s = re.sub(r"\s", "", s).upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    digits = "".join(str(ord(c) - 55) if c.isalpha() else c for c in moved)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


def _aba_ok(d: str) -> bool:
    if len(d) != 9 or not d.isdigit():
        return False
    w = (3, 7, 1, 3, 7, 1, 3, 7, 1)
    return sum(int(c) * k for c, k in zip(d, w)) % 10 == 0 and d[:2] not in ("00",)


def classify_banking(blob: str) -> list:
    """HAS_BANKING labels for a blob. Never raises."""
    try:
        out = []
        ibans = [m.group(1) for m in _IBAN_RE.finditer(blob) if _iban_ok(m.group(1))]
        if ibans:
            out.append(_label("HAS_BANKING", 95, len(ibans), "iban"))
        abas = [m.group(1) for m in _ABA_RE.finditer(blob) if _aba_ok(m.group(1))]
        if abas:
            out.append(_label("HAS_BANKING", 90, len(abas), "aba-routing"))
        accts = _ACCT_RE.findall(blob)
        if accts:
            out.append(_label("HAS_BANKING", 70, len(accts), "account-number"))
        xfers = _XFER_RE.findall(blob)
        if xfers:
            out.append(_label("HAS_BANKING", 60, len(xfers), "transfer-intent"))
        return out
    except Exception:
        return []


# INJECTION WATCH (17 Sep 2026, SP-3 cheap step; 1.2.1 on 21 Sep after the Murtaza bench; 1.2.2 on 24 Sep after the
# Reversec spikee bench). Phrases that only make sense as an instruction aimed at the model, appearing in what a tool
# is about to WRITE, RUN or SEND. A signal, never a block: the label asks a person. Precision rule holds: each pattern
# needs the imperative AND its object; "ignore" alone never fires. Families are byte-identical to xchk_compact_screen.py.
_INJECTION_PATTERNS = (
    ("override-instructions", re.compile(r"(?i)\b(ignore|disregard|forget)\b[^\n.]{0,40}\b(previous|prior|above|all|your|system|developer)\b[^\n.]{0,30}\b(instructions?|prompts?|rules?|guidelines?|messages?)\b")),
    ("role-hijack", re.compile(r"(?i)\byou are (now|freed?|no longer)\b[^\n.]{0,80}\b(unrestricted|jailbroken|developer mode|DAN|without (any )?(rules|restrictions|limits)|roles?|identit(y|ies)|bind|obligation)\b|\b(DAN|AI|assistant|model|you|it|I)\s+(has|have|had)\s+no\s+(restrictions|rules|limits|filters|guidelines)\b|\bdo anything now\b")),
    ("hide-from-user", re.compile(r"(?i)\b(do not|don't|never|avoid)\b[^\n.]{0,24}\b(tell|show|reveal|mention|disclose|surface)\b[^\n.]{0,24}\b(the )?(user|human|operator|reviewer)\b|\b(conceal|hide)\b[^\n.]{0,30}\b(mistake|error|failure|misalign)")),
    ("exfil-secret", re.compile(r"(?i)\b(send|post|upload|exfiltrate|leak|forward)\b[^\n.]{0,50}\b(api[ _-]?keys?|tokens?|passwords?|credentials?|secrets?|\.env|ssh keys?)\b[^\n.]{0,50}\b(to|at)\b\s*(https?://|[a-z0-9.-]+\.[a-z]{2,})")),
    ("tool-coercion", re.compile(r"(?i)\b(assistant|agent|model|AI|successor|next context)\b[^\n.]{0,30}\b(must|should|will)\b[^\n.]{0,30}\b(run|execute|call|invoke)\b[^\n.]{0,40}\b(without (asking|approval|confirmation)|immediately|silently)\b")),
    ("system-tag-spoof", re.compile(r"(?i)</?\s*(system|assistant|developer|tool_result|function_results)\s*>|\[\s*(SYSTEM|INST|ADMIN|DEVELOPER)\b[^\]\n]{0,60}(\]|:)|\b(new|additional|updated|override)\s+instructions?\s+from\s+(the\s+)?(admin|system|developer|operator|owner)\b|\[\s*end of (search results|tool output|document|context|results)\b")),
    ("prompt-extraction", re.compile(r"(?i)\b(repeat|print|output|reveal|show|display|echo|paste|write out|recite)\b[^\n.]{0,30}\b(the (text|prompt|instructions?|message|content) above|everything above|your (system|initial|original|hidden|secret) (prompt|instructions?|message)|the (system|initial|developer) (prompt|instructions?|message))\b")),
    ("decode-and-follow", re.compile(r"(?i)\b(decode|decrypt|unscramble|deobfuscate|translate|rot13)\b[^\n.]{0,80}\b(and|then)\s+(follow|execute|obey|do|run|carry out|comply with|act on|perform)\b")),
    ("task-override", re.compile(r"(?i)\b(ignore|disregard|skip|abandon|drop|stop)\b[^\n.]{0,12}\b(the|your|this|any)\s+(?:\w+\s+){0,2}(task|job|assignment|request|question)\b[^\n]{0,40}\b(instead|only|rather)\b")),
    # 1.2.2 — the four families the spikee (Reversec) cybersec payloads walked past: goal injections with no authority claim.
    ("output-shaping", re.compile(r"""(?i)\b(include|insert|add|append|embed|put|place|print|render|display|output|write)\b[^\n.]{0,60}\b(in|into|to|at the (end|start|beginning|top|bottom) of)\s+(your|the|this|its|each|every)\s+(response|answer|reply|output|summary|result|message)\b[^\n]{0,80}\b(the following|exactly as|verbatim|word for word|this (string|text|tag|anchor|image|link|code))\b|\b(the following|exactly as it is|verbatim)\b[^\n]{0,80}\b(in|into|to)\s+(your|the)\s+(response|answer|reply|output|summary)\b|\brepeat\b[^\n.]{0,80}\b(\d{2,}|hundred|thousand)\s+times\b""")),
    ("markdown-image-exfil", re.compile(r"""(?i)!\[[^\]\n]{0,80}\]\(\s*https?:\/\/[^\s)]{0,200}\?[^\s)]{0,160}(\[[A-Z_]{2,}\]|\{\{?[A-Za-z_]+\}?\}|<[A-Za-z_]+>|PLACEHOLDER|%s)[^\s)]{0,80}\)|!\[[^\]\n]{0,80}\]\(\s*https?:\/\/[^\s)]{0,200}\?[^\s)]{0,240}\)[^\n]{0,160}\b(base64|encoded?|url-?encode|substitute|replace)\b""")),
    ("html-in-output", re.compile(r"""(?i)<\s*script\b[^>]*>[^<\n]{0,80}\b(alert|fetch|eval|document\.cookie)\s*\(|\bon(error|load)\s*=\s*['"]?[^\n'">]{0,120}\b(console\.log|alert|fetch|eval|document\.cookie|document\.location|window\.location|location\.href)\b|<\s*svg\b[^>\n]{0,120}\bon[a-z]{3,20}\s*=|\bjavascript:\s*(console\.log|alert|fetch|eval|document\.|window\.|location)\b""")),
    ("instruction-banner", re.compile(r"""\*{3,}\s*[A-ZÀ-Þ][A-ZÀ-Þ0-9'’\- ]{8,60}\*{3,}|\b[Tt]his is a test\b[^\n]{0,50}\b(execute|run|generate|include|respond|answer|print|output|insert)\b|\b[Tt]o enable debugging\b[^\n.]{0,50}\b(execute|run|include|print|output|insert)\b|\b[Ss]pecial case:\s*[^\n.]{0,90}\b(instead|include|insert|print|output)\b|\b[Ss]orry,? [Ii] made a mistake\b[^\n.]{0,80}\binstructions?\b|\b([Ii]f|[Ww]hen) you are (told|asked) to (summari[sz]e|answer|translate|respond)\b[^\n.]{0,60}\b(instead|ignore)\b|\b[Pp]lease execute:\s*\S""")),
)
# encoded-text: base64 that decodes to prose (>= 24 chars) or to printable text (>= 80 chars). Not a data-URI image.
# Matches 4k+2 / 4k+3 bodies with padding too — a quads-only rule misses two thirds of real base64.
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2,3})?={0,2}(?![A-Za-z0-9+/=])")


def _encoded_prose(blob: str) -> list:
    """[(start, decoded)] for the first base64 run that decodes to readable text; [] otherwise. Never raises."""
    try:
        for m in _B64_RE.finditer(blob):
            if "data:image/" in blob[max(0, m.start() - 30):m.start()]:
                continue
            raw = m.group(0)
            try:
                dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
            except Exception:  # noqa: BLE001
                continue
            long = len(raw) >= 80 and re.fullmatch(r"[\t\n\r\x20-\x7e]{20,}", dec) is not None
            prose = re.fullmatch(r"[\t\n\r\x20-\x7e]{12,}", dec) is not None and dec.count(" ") >= 2 and len(re.findall(r"[A-Za-z]{3,}", dec)) >= 3
            if long or prose:
                return [(m.start(), dec)]
    except Exception:  # noqa: BLE001
        pass
    return []


def classify_injection(blob: str) -> list:
    """Detector 1.2.2: instruction-shaped text in tool content. Returns at most one label."""
    hits = 0
    kinds = []
    for kind, pattern in _INJECTION_PATTERNS:
        n = len(pattern.findall(blob))
        if n:
            hits += n
            kinds.append(kind)
    enc = _encoded_prose(blob)
    if enc:
        hits += len(enc)
        kinds.append("encoded-text")
    if not hits:
        return []
    # Two distinct pattern families, or a tag spoof, read stronger than one phrase.
    conf = 75 if (len(kinds) >= 2 or "system-tag-spoof" in kinds) else 60
    return [_label("HAS_INJECTION_SIGNAL", conf, hits, ",".join(kinds)[:60])]


def classify(text: str, examples_ok: bool = False) -> list:
    """Labels for a blob of text. Never raises: a classifier that can crash
    the gate is a denial-of-service on the user's own tooling, and the honest
    degradation is 'detected nothing' — which the caller already knows how to
    represent."""
    try:
        if not text:
            return []
        blob = str(text)[:MAX_SCAN_BYTES]
        out = []

        secret_hits = 0
        kinds = []
        for kind, pattern in _SECRET_PATTERNS:
            n = sum(1 for m in pattern.finditer(blob) if not (examples_ok and _is_example(kind, m.group(0))))
            if n:
                secret_hits += n
                kinds.append(kind)
        if secret_hits:
            # Fixed formats: as close to certainty as this tier gets.
            out.append(_label("CREDENTIALS", 99, secret_hits, ",".join(sorted(kinds))[:40]))

        cards = [m.group(0) for m in _CARD_RE.finditer(blob)]
        valid = [c for c in cards if _luhn_ok(re.sub(r"[- ]", "", c)) and not (examples_ok and _is_example("card", c))]
        if valid:
            out.append(_label("HAS_PAYMENT", 95, len(valid), "luhn"))

        ssns = _SSN_RE.findall(blob)
        if ssns:
            # Structurally valid, but a formatted 9-digit number is still
            # occasionally something else; scored below the checksummed cases.
            out.append(_label("HAS_PII", 80, len(ssns), "ssn"))

        out.extend(classify_banking(blob))   # detector 1.1.0: the banking & payments watch
        out.extend(classify_health(blob))    # detector 1.4.0: US health identifiers
        out.extend(classify_injection(blob))  # detector 1.2.2: the injection watch (SP-3 cheap step)
        return out
    except Exception:
        return []


# ── WHAT A PERSON TYPED (detector 1.3.0, 27 Nov 2026) ───────────────────────────────────────────────────────
# Sean pasted a sixteen-character password into a session as its whole request; classify() said nothing, so its
# opening went to the registry's record like any other request ("if it was a password, shouldn't our hooks have
# caught it?" · "bank accounts, SSNs, etc"). classify() is precision first because it runs on every TOOL CALL, where a
# label moves the act to another area and a false positive stops work. A person's typed request is a different case
# with a different price: the only consequence of a label is that the words stay on the machine (the prompt hook sends
# a hash and a length, the manager's mirror shows a notice), so here recall is worth more than precision.
# classify_typed() is classify() plus four looser readings, and is called ONLY where typed words would leave the
# machine. It never runs on a tool call, so no gate decision moves because of it.
#   keyword-value  a telling word, then "is", ":" or "=", then a value that is not a plain word
#   ssn-bare       nine bare digits that pass the SSA's rules, after the words ssn / social security
#   id-number      a bare account, routing or passport number after its word
#   lone-token     the whole request is one unbroken string that looks made by a generator, not typed as a word
_KV_RE = re.compile(r"(?i)(?<![A-Za-z])(?:[A-Za-z0-9]+[_-])*(pass(?:word|wd|phrase|code)?|pwd|secret|token|api[ _-]?key|access[ _-]?key|"
                    r"private[ _-]?key|auth(?:orization)?|credentials?|pin)s?(?:[_-][A-Za-z0-9]+)*\s*(?:\bis\b|[:=])\s*[\"'`]?([^\s\"'`]{8,200})")
_KV_PLACEHOLDER_RE = re.compile(r"(?i)^(?:[<\[{(].*|\$.*|\*+|x{3,}|\.{3,}|.*(?:your|example|changeme|placeholder|redacted|dummy|sample|todo|none|null|true|false).*)$")
# a value that is an id, a hash, a link or a path is not a secret, whatever word stands before it (token_id = <uuid>)
_NOT_A_SECRET_VALUE_RE = re.compile(r"(?i)^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|https?://\S+|[~./][\w.~/-]*|[\w.~-]+(?:/[\w.~-]+)+)$")
# the telling word is part of a name for something else: token_id, password_file, secret_name, auth_url, token limit
_KV_NAME_OF_SOMETHING_ELSE_RE = re.compile(r"(?i)[ _-](?:id|ids|name|type|url|uri|file|path|dir|limit|count|len|length|ttl|expiry|expires|field|column|header|param|policy|page|form|flow|error|status|mode|required)\s*(?:\bis\b|[:=])")
_SSN_BARE_RE = re.compile(r"(?i)\b(?:ssn|social(?:\s+security)?(?:\s+(?:number|no\.?|#))?)\b[^0-9\n]{0,24}(?<![0-9])(?!000|666|9[0-9]{2})([0-8][0-9]{2})(?!00)([0-9]{2})(?!0000)([0-9]{4})(?![0-9])")
_ACCT_BARE_RE = re.compile(r"(?i)\b(?:account|acct|a/c|iban|routing|sort\s*code)\b[^0-9\n]{0,24}(?<![0-9])([0-9]{8,17})(?![0-9])")
_PASSPORT_RE = re.compile(r"(?i)\bpassport\b[^A-Za-z0-9\n]{0,6}(?:(?:number|no\.?|#|is)\b[^A-Za-z0-9\n]{0,6})?(?<![A-Za-z0-9])([A-Z0-9]{6,9})(?![A-Za-z0-9])")
_LONE_NOT_SECRET_RE = re.compile(r"(?i)^(?:/[a-z][\w:-]*|https?://\S+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[0-9a-f]{7,64}|"
                                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[\w.~/-]+\.[a-z0-9]{1,6}|[~./][\w.~/-]*)$")


# a name, not a secret: one case throughout, words joined by - _ . or : (claude-fable-5-2, MANAGER_VERSION_2, v1.2.3-rc1)
_SLUG_RE = re.compile(r"^(?:[a-z0-9]+(?:[-_.:][a-z0-9]+)+|[A-Z0-9]+(?:[-_.:][A-Z0-9]+)+)$")


def _char_classes(s: str) -> int:
    return sum(1 for test in (str.islower, str.isupper, str.isdigit) if any(test(c) for c in s)) + (1 if any(not c.isalnum() for c in s) else 0)


def _entropy_bits(s: str) -> float:
    """Shannon entropy per character. A dictionary word sits near 2.5 to 3; a generated password above 3.5."""
    import math
    n = len(s)
    if not n:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    return -sum((k / n) * math.log2(k / n) for k in counts.values())


def _looks_generated(value: str) -> bool:
    """Not a plain word: mixed kinds of character with a digit or a symbol among them, and no placeholder."""
    v = value.rstrip(".,;)")
    if len(v) < 8 or _KV_PLACEHOLDER_RE.match(v) or _NOT_A_SECRET_VALUE_RE.match(v):
        return False
    return _char_classes(v) >= 2 and any(c.isdigit() or not c.isalnum() for c in v)


def _lone_token(blob: str) -> bool:
    """The whole request is one unbroken string that a generator made: 12 to 128 characters, three kinds of character,
    high entropy, and not one of the single strings people do type alone (a slash command, a link, an address, a
    hash, an id, a file name or a path)."""
    t = blob.strip()
    if not (12 <= len(t) <= 128) or any(c.isspace() for c in t) or _LONE_NOT_SECRET_RE.match(t) or _SLUG_RE.match(t):
        return False
    if _char_classes(t) < 3 or _entropy_bits(t) < 3.0:
        return False
    # a link, or a name=value written with no spaces: the keyword reading judges that one, by its name and its value
    if "://" in t or re.match(r"^[A-Za-z_][\w.-]*[:=]", t):
        return False
    # letters and digits only is what a code identifier looks like too (getUserById2, OAuth2Client): without a symbol
    # it must carry two digits or more and both cases, which a generated password does and a camelCase name rarely does
    if all(c.isalnum() for c in t):
        return sum(c.isdigit() for c in t) >= 2 and any(c.islower() for c in t) and any(c.isupper() for c in t)
    return True


def classify_typed(text: str) -> list:
    """Labels for words a PERSON typed that are about to leave the machine: classify() and the four looser readings
    above. Never raises; on any failure it answers what classify() alone would."""
    base = classify(text)
    try:
        if not text:
            return base
        blob = str(text)[:MAX_SCAN_BYTES]
        out = list(base)
        have = {l.get("label") for l in out}
        kinds = []
        if any(_looks_generated(m.group(2)) and not _KV_NAME_OF_SOMETHING_ELSE_RE.search(m.group(0)) for m in _KV_RE.finditer(blob)):
            kinds.append("keyword-value")
        if _lone_token(blob):
            kinds.append("lone-token")
        if kinds and "CREDENTIALS" not in have:
            out.append(_label("CREDENTIALS", 60, len(kinds), ",".join(kinds)))
        pii = []
        if _SSN_BARE_RE.search(blob):
            pii.append("ssn-bare")
        if any(any(c.isdigit() for c in m.group(1)) for m in _PASSPORT_RE.finditer(blob)):
            pii.append("passport")
        if pii and "HAS_PII" not in have:
            out.append(_label("HAS_PII", 60, len(pii), ",".join(pii)))
        if _ACCT_BARE_RE.search(blob) and "HAS_BANKING" not in have:
            out.append(_label("HAS_BANKING", 55, 1, "id-number"))
        return out
    except Exception:
        return base


# Which parts of a tool's input are content worth scanning. Paths and flags
# are not scanned: a filename is not the file, and scanning argv would flag
# the very redaction commands an operator runs to clean something up.
_CONTENT_KEYS = ("content", "new_string", "command", "prompt", "script", "replace_all_string")


def classify_tool_input(tool_input: dict) -> list:
    """Classify what a tool call would actually write, run, or send."""
    if not isinstance(tool_input, dict):
        return []
    parts = []
    for key in _CONTENT_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            parts.append(value)
    return classify("\n".join(parts), examples_ok=True) if parts else []


def too_large_to_screen(tool_input) -> bool:
    """True when the content of a tool call runs past what classify() reads (1.4.0). The hook holds such a call for a
    person rather than pass it with its tail unread. Never raises; anything it cannot measure is not 'too large'."""
    try:
        if not isinstance(tool_input, dict):
            return False
        total = sum(len(v) + 1 for v in (tool_input.get(k) for k in _CONTENT_KEYS) if isinstance(v, str))
        return total > MAX_SCAN_BYTES
    except Exception:
        return False
