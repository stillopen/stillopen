"""DNS over HTTPS: the questions the email and domain checks need, asked of one public resolver, and its answers
read the same way whichever resolver gave them.

Both resolvers answer JSON to a GET: Cloudflare at https://cloudflare-dns.com/dns-query (which answers 400 without
the header accept: application/dns-json) and Google at https://dns.google/resolve. Status is the rcode (0 NOERROR,
2 SERVFAIL, 3 NXDOMAIN), Question names what was asked and Answer holds {name, type, TTL, data} records. A name
with no record of the type asked is Status 0 with no Answer key at all. A CNAME chain arrives as type-5 hops before
the records, and the rcode belongs to the last name, so a CNAME whose target does not exist is Status 3 with the
CNAME in Answer. Zones signed online may answer a name that does not exist with Status 0 and nothing (RFC 9824,
compact denial), so "no answer" never proves that a name is free: only Status 3 does.

answer() turns one resolver answer into the row snapshot.py keeps and the checks read:
{"name", "type", "status", "answer": [{"name", "type", "data"}]}, with names in lower case without the final dot,
types by name ("TXT", or "TYPE99" for one this module does not know), TXT data unquoted and joined (Cloudflare sends
quoted strings, Google joined text; RFC 7208, 3.3) and TTLs dropped.

gather() decides what to ask, one question at a time and at most MAX_QUERIES in all: the TXT records of each mail
domain and its _dmarc name, the SPF include and redirect targets in turn until the count passes ten lookups, CNAME
and A for each hostname, the SOA of the registrable domain a CNAME chain ends in when the chain does not resolve
(and, when that domain does not exist, the SOA of its top-level domain; never for a local top-level domain),
and CAA at each apex, then at each host and each parent up to the apex (a certificate authority reads the first CAA
record set on that climb, so a host's own records come before its apex's).
"""
import collections
import http.client
import json
import re
import socket
import ssl
import threading
from urllib.parse import quote, urlsplit


def error_kind(exc):
    """The name an error is reported by. Python 3.9's socket.timeout is its own class, named "timeout"; from 3.10 it
    is TimeoutError, so a timeout is named TimeoutError on every version."""
    return "TimeoutError" if isinstance(exc, socket.timeout) else type(exc).__name__

RESOLVERS = {"cloudflare": "https://cloudflare-dns.com/dns-query", "google": "https://dns.google/resolve"}
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
_TYPE_NAMES = {number: name for name, number in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_QUERIES = 120
MAX_LOOKUPS = 10        # SPF's limit on DNS lookups (RFC 7208, 4.6.4)
MAX_BODY = 256 * 1024
DEADLINE = 30.0     # seconds for one question, connecting and reading the answer included
USER_AGENT = "stillopen-dnslookup/0.1 (read-only)"
# Public suffixes of two labels, under which the registrable domain has three: the common second-level suffixes of
# country domains. A name under a suffix missing here gets a registrable domain one label too short, which exists,
# so a check that relies on it asks rather than passes. Read from the Public Suffix List
# (https://publicsuffix.org/list/public_suffix_list.dat) on 7 December 2026.
SECOND_LEVEL = frozenset((
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz",
    "co.za", "org.za", "net.za", "ac.za", "gov.za",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "co.in", "net.in", "org.in", "co.il", "org.il", "co.id", "co.th", "in.th",
    "com.br", "net.br", "org.br", "com.mx", "com.ar", "com.co", "com.pe", "com.uy",
    "com.cn", "net.cn", "org.cn", "com.hk", "com.sg", "com.tw", "com.my", "com.ph", "com.vn", "com.pk",
    "com.tr", "com.ua", "com.pl", "com.eg", "com.sa", "com.ng", "co.ke", "co.tz", "co.ug",
    "co.at", "or.at", "ac.at", "gv.at", "com.es", "org.es", "nom.es", "gob.es", "edu.es",
    "com.gr", "org.gr", "net.gr", "edu.gr", "gov.gr", "co.hu", "org.hu", "com.ro", "org.ro",
))
# The labels countries give their second-level public suffixes. A registrable domain of two labels that is one of
# them under a country's two-letter domain (co.zw, com.xx) may be a suffix the list above does not hold, so a name
# under it may belong to anyone (maybe_suffix): the list can be incomplete without a check passing for it.
_SUFFIX_LABELS = frozenset(("ac", "co", "com", "edu", "gob", "gov", "govt", "go", "gv", "or", "org", "net", "ne",
                            "nom", "ltd", "plc", "mil", "sch", "asn", "id", "in", "int", "nic", "biz", "info", "gen",
                            "firm", "web", "priv", "gouv", "asso", "me"))
# Top-level domains that are not in public DNS and never will be: reserved by RFC 2606 and 6761 (test, invalid,
# localhost), for local networks (local, RFC 6762; home.arpa, RFC 8375; internal, ICANN 2024; alt, RFC 9476; onion,
# RFC 7686), and the names private networks use that ICANN will not delegate (corp, home, mail) or that are common
# there (lan, intranet, private, localdomain). No one can register a name under them.
LOCAL_TLDS = frozenset(("localhost", "local", "test", "invalid", "internal", "lan", "home", "corp", "mail", "intranet",
                        "private", "localdomain", "alt", "arpa", "onion"))
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_SPF = re.compile(r"(?i)^v=spf1(?:\s|$)")
_DMARC = re.compile(r"(?i)^v\s*=\s*DMARC1\s*(?:;|$)")
_TERM = re.compile(r"(?i)^([+\-~?]?)([a-z][a-z0-9_.-]*)(?:[:/](.*))?$")
_MODIFIER = re.compile(r"(?i)^([a-z][a-z0-9_.-]*)=(.*)$")
DNS_MECHANISMS = ("include", "a", "mx", "ptr", "exists")


class Stop(Exception):
    """No more questions can be asked: the limit, the budget, or a resolver that cannot be reached."""


class Failed(Exception):
    """One question got no usable answer; the message says why, never what was sent."""


def normal_name(name):
    """A name as the rows hold it: lower case, without the final dot. Not text: ""."""
    return name.strip().lower().rstrip(".") if isinstance(name, str) else ""


def valid_name(name):
    """True for a DNS name of two labels or more that a resolver can be asked about (letters, digits, - and _)."""
    name = normal_name(name)
    labels = name.split(".")
    return (0 < len(name) <= 253 and len(labels) >= 2 and all(_LABEL.match(label) for label in labels)
            and not labels[-1].isdigit())


def registrable(name):
    """The domain someone registers for a name: its last two labels, or three under a SECOND_LEVEL suffix."""
    labels = normal_name(name).split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def maybe_suffix(domain):
    """True when a registrable domain may itself be a public suffix SECOND_LEVEL does not hold: two labels, the
    first one countries use for their suffixes (co, com, org, ac, gov and the like), under a two-letter country
    domain."""
    labels = normal_name(domain).split(".")
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SUFFIX_LABELS


def tld(name):
    """A name's top-level domain: "app.acme.example" -> "example"."""
    return normal_name(name).rsplit(".", 1)[-1]


def public_tld(name):
    """False for a name under a top-level domain public DNS never holds (LOCAL_TLDS)."""
    return tld(name) not in LOCAL_TLDS


def under(name, domain):
    """True when name is domain or a name below it."""
    name, domain = normal_name(name), normal_name(domain)
    return name == domain or name.endswith("." + domain)


def climb(name, apex):
    """The names a certificate authority reads CAA at for `name`: the name, then each parent down to `apex`."""
    name, apex = normal_name(name), normal_name(apex)
    if not under(name, apex):
        return [name]
    names = [name]
    while names[-1] != apex:
        names.append(names[-1].split(".", 1)[1])
    return names


def type_name(value):
    """A record type by name: 16 or "16" or "txt" -> "TXT"; one this module does not know -> "TYPE<n>"."""
    if isinstance(value, bool):
        raise Failed("a record type is not true or false")
    if isinstance(value, int):
        return _TYPE_NAMES.get(value, "TYPE%d" % value)
    if isinstance(value, str):
        text = value.strip().upper()
        if text.isascii() and text.isdigit():
            return type_name(int(text))
        if text in TYPES or re.match(r"^TYPE[0-9]+$", text):
            return text
    raise Failed("a record type is missing or not one a resolver gives")


def txt_text(data):
    """A TXT record's text. Quoted strings (Cloudflare, and the presentation format) are unquoted, their escapes read
    (\\" and \\\\, and \\DDD for a byte) and joined with no space between them, as SPF and DMARC read them (RFC 7208,
    3.3). Text that does not start with a quote (Google) is already joined."""
    data = data.strip()
    if not data.startswith('"'):
        return data
    out, index = bytearray(), 0
    while index < len(data):
        if data[index] != '"':
            index += 1
            continue
        index += 1
        while index < len(data) and data[index] != '"':
            char = data[index]
            if char == "\\" and index + 1 < len(data):
                digits = data[index + 1:index + 4]
                if len(digits) == 3 and digits.isascii() and digits.isdigit():
                    out.append(int(digits) & 0xFF)
                    index += 4
                    continue
                char = data[index + 1]
                index += 1
            out.extend(char.encode("utf-8"))
            index += 1
        index += 1
    return out.decode("utf-8", errors="replace")


def caa(data):
    """(flags, tag, value) of a CAA record: '0 issue "letsencrypt.org"' -> (0, "issue", "letsencrypt.org"). The
    generic form RFC 3597 defines ('\\# 22 00 05 69 73 73 75 65 ...') is read too. None when it is neither."""
    text = data.strip()
    if text.startswith("\\#"):
        try:
            raw = bytes.fromhex("".join(text.split()[2:]))
            length = raw[1]
            return raw[0], raw[2:2 + length].decode("ascii").lower(), raw[2 + length:].decode("utf-8", "replace")
        except (ValueError, IndexError):
            return None
    parts = text.split(None, 2)
    if len(parts) < 2 or not (parts[0].isascii() and parts[0].isdigit()):
        return None
    value = parts[2].strip() if len(parts) == 3 else ""
    if value.startswith('"'):
        value = txt_text(value)
    return int(parts[0]), parts[1].lower(), value


def answer(data):
    """One resolver answer (a JSON object, Cloudflare's shape or Google's) as a row. Raises Failed when it is not
    one."""
    if not isinstance(data, dict):
        raise Failed("an answer is a JSON object")
    status = data.get("Status")
    if not isinstance(status, int) or isinstance(status, bool):
        raise Failed("the answer has no Status")
    question = data.get("Question")
    if isinstance(question, list) and question:
        question = question[0]
    if not isinstance(question, dict) or not normal_name(question.get("name")):
        raise Failed("the answer does not say what was asked (Question)")
    records = data.get("Answer", [])
    if not isinstance(records, list):
        raise Failed("the answer's Answer is not a list")
    kept = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("data"), str):
            raise Failed("a record in the answer has no data")
        kind = type_name(record.get("type"))
        value = record["data"]
        if kind == "TXT":
            value = txt_text(value)
        elif kind in ("CNAME", "NS"):
            value = normal_name(value)
        kept.append({"name": normal_name(record.get("name")), "type": kind, "data": value})
    return {"name": normal_name(question["name"]), "type": type_name(question.get("type")), "status": status,
            "answer": kept}


def records(row, kind):
    """The data of the records of one type in a row."""
    return [item["data"] for item in row["answer"] if item["type"] == kind]


Chain = collections.namedtuple("Chain", "hops end status addresses")


class Table:
    """The rows of one reading, by (name, type)."""

    def __init__(self, rows):
        self.rows = collections.OrderedDict()
        for row in rows:
            self.rows[(normal_name(row["name"]), row["type"])] = row

    def get(self, name, kind):
        return self.rows.get((normal_name(name), kind))

    def names(self, kind):
        """The names asked about with this type, in the order asked."""
        return [name for name, asked in self.rows if asked == kind]

    def found(self, name, kind):
        """The data of the records of `kind` at `name`, [] for none, or None when the question was not asked or
        the resolver could not answer it (a status other than NOERROR and NXDOMAIN)."""
        row = self.get(name, kind)
        if row is None or row["status"] not in (0, 3):
            return None
        return records(row, kind)

    def chain(self, name):
        """The CNAME chain from name, read from its A answer: Chain(hops [(from, to)], the name it ends at, the
        answer's status, the addresses at the end). None when A was not asked."""
        row = self.get(name, "A")
        if row is None:
            return None
        links = {item["name"]: item["data"] for item in row["answer"] if item["type"] == "CNAME"}
        hops, current = [], normal_name(name)
        while current in links and len(hops) < 16:
            hops.append((current, links[current]))
            current = links[current]
        return Chain(hops, current, row["status"], records(row, "A"))


def snapshot_table(snapshot):
    """The Table of a DNS snapshot (snapshots/dns.json), or None when there is none. Rows that are not in the shape
    snapshot.py writes are left out, so a check says it could not read them rather than reading them wrongly."""
    if not isinstance(snapshot, dict):
        return None
    rows = (snapshot.get("items") or {}).get("answers")
    if not isinstance(rows, list):
        return None
    kept = []
    for row in rows:
        if not (isinstance(row, dict) and isinstance(row.get("name"), str) and isinstance(row.get("type"), str)
                and isinstance(row.get("status"), int) and isinstance(row.get("answer"), list)):
            continue
        if all(isinstance(item, dict) and all(isinstance(item.get(key), str) for key in ("name", "type", "data"))
               for item in row["answer"]):
            kept.append(row)
    return Table(kept)


def spf_records(texts):
    """The SPF records (v=spf1) among a name's TXT texts."""
    return [text for text in texts if _SPF.match(text.strip())]


def dmarc_records(texts):
    """The DMARC records (v=DMARC1) among a _dmarc name's TXT texts."""
    return [text for text in texts if _DMARC.match(text.strip())]


def spf_terms(record):
    """The terms of an SPF record: ("mechanism", qualifier, name, value) and ("modifier", "", name, value), names in
    lower case, the qualifier "+" when none is written."""
    terms = []
    for word in record.split()[1:]:
        modifier = _MODIFIER.match(word)
        if modifier and ":" not in modifier.group(1):
            terms.append(("modifier", "", modifier.group(1).lower(), modifier.group(2)))
            continue
        match = _TERM.match(word)
        if match:
            terms.append(("mechanism", match.group(1) or "+", match.group(2).lower(), match.group(3) or ""))
        else:
            terms.append(("unknown", "", word, ""))
    return terms


Walk = collections.namedtuple("Walk", "lookups missing macros ptr all_qualifier decided_by invalid broken loops")
_EVERY_ADDRESS = re.compile(r"(?:^|/)0$")


def _every_sender(mechanism, value):
    """True for a term that matches every sender: ip4, ip6, a or mx with a prefix length of 0, such as
    ip4:0.0.0.0/0, ip6:::/0 or a/0."""
    return mechanism in ("ip4", "ip6", "a", "mx") and bool(_EVERY_ADDRESS.search(value))


def spf_walk(domain, lookup):
    """Follow a domain's SPF record through its include and redirect targets, as an evaluation for a sender that no
    record lists goes (RFC 7208, 4.6).

    lookup(name) gives the TXT row of a name, or None when it is not in hand. Returns Walk:
    - lookups: the DNS lookups that evaluation needs (include, a, mx, ptr, exists and redirect, up to the term that
      ends each record), counted every time a record is evaluated, so an include reached twice counts twice (4.6.4);
    - missing: the targets not in hand; macros: the targets written with a macro (not followed); ptr: whether the
      domain's own record uses ptr;
    - all_qualifier: that evaluation's result: "+", "-", "~" or "?", the qualifier of the first term that matches
      every sender (`all`, an include whose own evaluation passes every sender, or an address range of length 0),
      "?" when nothing does (4.7), or None when it is not known; decided_by: that term as written ("all" for an
      `all`), or None;
    - invalid: the include and redirect terms whose target is not a domain name (include:192.0.2.10, a single
      label), a syntax error that ends the check in permerror;
    - broken: (term, why) for each include and redirect target that does not hold exactly one SPF record: one that
      does not exist, has none or has two ends the check in permerror (5.2, 6.1), so a target that finds nothing (a
      void lookup, 4.6.4) is one already;
    - loops: the include and redirect terms that lead back to a record the evaluation is still in, whose lookups
      never end (permerror). Only the targets being evaluated count: a target reached again elsewhere is evaluated
      again.
    Targets are followed until the count passes MAX_LOOKUPS."""
    state = {"lookups": 0, "ptr": False}
    found = {"missing": [], "macros": [], "invalid": [], "broken": [], "loops": []}
    stack = []

    def note(kind, item):
        if item not in found[kind]:
            found[kind].append(item)

    def follow(term, value):
        name = normal_name(value)
        if "%" in name:
            note("macros", name)
            return None
        if not valid_name(name):
            note("invalid", term)
            return None
        if name in stack:
            note("loops", term)
            return None
        if state["lookups"] > MAX_LOOKUPS:
            return None
        return evaluate(name, term)

    def evaluate(name, term=None):
        """(qualifier, deciding term) for a sender the record does not list, or None when it is not known."""
        row = lookup(name)
        if row is None or row["status"] not in (0, 3):
            note("missing", name)
            return None
        texts = records(row, "TXT") if row["status"] == 0 else []
        spf = spf_records(texts)
        if len(spf) != 1:
            if term is not None:
                note("broken", (term, "does not exist" if row["status"] == 3 else
                                "has %d SPF records" % len(spf) if spf else "has no SPF record"))
            return None
        stack.append(name)
        try:
            return ending(spf[0], term is None)
        finally:
            stack.pop()

    def ending(record, root):
        words = record.split()[1:]
        terms = spf_terms(record)
        for word, (kind, qualifier, mechanism, value) in zip(words, terms):
            if kind != "mechanism":
                continue
            if mechanism == "all":
                return qualifier, "all"
            if mechanism in DNS_MECHANISMS:
                state["lookups"] += 1
            if mechanism == "ptr" and root:
                state["ptr"] = True
            if _every_sender(mechanism, value):
                return qualifier, word
            if mechanism == "include":
                result = follow(word, value)
                if result is not None and result[0] == "+":
                    return qualifier, word
        redirect = next(((word, value) for word, (kind, _qualifier, key, value) in zip(words, terms)
                         if kind == "modifier" and key == "redirect"), None)
        if redirect is None:
            return "?", None
        state["lookups"] += 1
        return follow(*redirect)

    result = evaluate(normal_name(domain)) or (None, None)
    return Walk(state["lookups"], found["missing"], found["macros"], state["ptr"], result[0], result[1],
                found["invalid"], found["broken"], found["loops"])


def dmarc_tags(record):
    """A DMARC record's tags: {"p": "none", ...}, names in lower case."""
    tags = {}
    for part in record.split(";"):
        name, sep, value = part.partition("=")
        if sep:
            tags.setdefault(name.strip().lower(), value.strip())
    return tags


class _Asker:
    """gather()'s questions: each asked once, at most `limit`. A name that is not one is never asked, and counts as
    tried, so a loop that waits for its answer ends."""

    def __init__(self, ask, limit):
        self.ask, self.limit = ask, limit
        self.rows, self.tried, self.refused = [], {}, set()

    def put(self, name, kind):
        name = normal_name(name)
        key = (name, kind)
        top = kind == "SOA" and bool(_LABEL.match(name)) and not name.isdigit()     # a top-level domain's SOA
        if not (valid_name(name) or top):
            self.refused.add(key)
            return None
        if key in self.tried:
            return self.tried[key]
        if len(self.tried) >= self.limit:
            raise Stop("the limit of %d questions was reached" % self.limit)
        self.tried[key] = None
        row = self.ask(name, kind)
        if row is not None:
            self.tried[key] = row
            self.rows.append(row)
        return row

    def lookup(self, name):
        return self.tried.get((normal_name(name), "TXT"))

    def asked(self, name):
        key = (normal_name(name), "TXT")
        return key in self.tried or key in self.refused


def gather(hosts, mail, ask, limit=MAX_QUERIES):
    """Ask what the checks need about the hosts and the mail domains, most useful first.

    ask(name, type) gives the row, or None when that question failed; it may raise Stop to end the reading.
    Returns (rows in the order asked, why it stopped early or None)."""
    asker = _Asker(ask, limit)
    own = {registrable(name) for name in list(hosts) + list(mail)}
    try:
        for domain in mail:
            asker.put(domain, "TXT")
            asker.put("_dmarc." + domain, "TXT")
            if registrable(domain) != normal_name(domain):
                asker.put("_dmarc." + registrable(domain), "TXT")
        for domain in mail:
            while True:
                walk = spf_walk(domain, asker.lookup)
                new = [name for name in walk.missing if not asker.asked(name)]
                if not new or walk.lookups > MAX_LOOKUPS:
                    break
                for name in new:
                    asker.put(name, "TXT")
        for host in hosts:
            asker.put(host, "CNAME")
            asker.put(host, "A")
            chain = Table(asker.rows).chain(host)
            if chain is not None and chain.hops and normal_name(chain.end).endswith(".azurewebsites.net"):
                # App Service's domain verification ID, which keeps another subscription from taking the host
                asker.put("asuid." + normal_name(host), "TXT")
            if chain is None or not chain.hops or chain.addresses or not public_tld(chain.end):
                continue
            base = registrable(chain.end)
            if base in own and not maybe_suffix(base):
                continue
            row = asker.put(base, "SOA")
            if row is not None and row["status"] == 3:
                asker.put(tld(base), "SOA")
        for apex in sorted({registrable(host) for host in hosts}):
            asker.put(apex, "CAA")
            for host in hosts:
                if under(host, apex):
                    for name in climb(host, apex)[:-1]:
                        asker.put(name, "CAA")
    except Stop as stop:
        return asker.rows, str(stop)
    return asker.rows, None


class Resolver:
    """A DoH resolver asked with GET, one question at a time, over the standard library's HTTP client."""

    def __init__(self, url, timeout=10.0):
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ValueError("a resolver is an https:// address")
        self.url, self.scheme, self.host, self.port = url, parts.scheme, parts.hostname, parts.port
        self.path = parts.path or "/"
        self.timeout = timeout

    def path_for(self, name, kind):
        return "%s?name=%s&type=%s" % (self.path, quote(normal_name(name), safe="._-"), kind)

    def fetch(self, name, kind):
        """(the resolver's answer as JSON, its row). Raises Stop when the resolver cannot be reached and Failed
        when it answers something that is not an answer to this question."""
        port = self.port or (443 if self.scheme == "https" else 80)     # never read from an IPv6 address's last group
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
        cut, response, failure = [], None, None
        timer = threading.Timer(DEADLINE, _cut, args=(conn, cut))     # one deadline for the whole question
        timer.daemon = True
        try:
            timer.start()
            conn.request("GET", self.path_for(name, kind), headers={"accept": "application/dns-json",
                                                                    "User-Agent": USER_AGENT})
            response = conn.getresponse()
            body = response.read(MAX_BODY + 1)
            status = response.status
        except (OSError, http.client.HTTPException) as exc:
            failure = "%s could not be reached (%s)" % (self.host, error_kind(exc))
        finally:
            timer.cancel()
            if response is not None:
                response.close()
            conn.close()
        if cut:
            raise Stop("%s took more than %d seconds to answer" % (self.host, DEADLINE))
        if failure is not None:
            raise Stop(failure)
        return checked(self.host, status, body, name, kind)


def _cut(conn, flag):
    """The deadline passed: close the connection under the question, so a slow answer ends."""
    flag.append(True)
    if conn.sock is not None:
        try:
            conn.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def checked(host, status, body, name, kind):
    """(data, row) for a resolver's HTTP answer to one question, or Failed saying why not."""
    if status != 200:
        raise Failed("%s answered HTTP %d" % (host, status))
    if len(body) > MAX_BODY:
        raise Failed("%s sent more than %d KB" % (host, MAX_BODY // 1024))
    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise Failed("%s did not answer JSON" % host)
    row = answer(data)
    if row["name"] != normal_name(name) or row["type"] != kind:
        raise Failed("%s answered another question" % host)
    return data, row
