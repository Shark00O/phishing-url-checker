import ipaddress
import re
import unicodedata
from html.parser import HTMLParser
from urllib.parse import urlparse

import tldextract

from .brands import (
    BRAND_WORDS,
    FREE_SITES,
    LINK_BRANDS,
    OFFICIAL_ENDINGS,
    OFFICIAL_SITES,
    SHARED_PAGES,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)

# common ways people fake a brand with look-alike characters
MISSPELLINGS = [
    "paypa1",
    "amaz0n",
    "g00gle",
    "microsofft",
    "app1e",
    "netf1ix",
    "payp4l",
    "amaz0n-secure",
    "goog1e",
    "faceb00k",
    "whatsap",
]

PRESSURE_WORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "confirm",
    "account",
    "suspended",
    "blocked",
    "urgent",
    "act now",
    "today only",
    "kyc",
    "pan",
    "aadhaar",
    "aadhar",
    "upi",
    "otp",
    "refund",
    "prize",
    "won",
    "delivery failed",
    "account closed",
    "deactivated",
]

ACTION_WORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "support",
    "account",
    "signin",
    "wallet",
    "kyc",
    "confirm",
    "reset",
    "helpdesk",
]

# These brands also sit inside ordinary words: pineapple, taxis, scholarship, tuber.
# They count only as a word of their own or joined to one of these endings.
BRAND_ENDINGS = "|".join(
    [
        *ACTION_WORDS,
        *("app", "bank", "cabs", "card", "care", "customer", "eats", "help", "id"),
        *("india", "money", "net", "offer", "online", "pay", "refund", "reward"),
    ]
)
BRAND_PATTERNS = {
    word: re.compile(rf"(?<![a-z]){word}(?:{BRAND_ENDINGS}|s?(?![a-z]))")
    for word in ("apple", "axis", "ola", "uber")
}
for word in ("angelone", "gpay", "groww", "insta", "jio"):
    BRAND_PATTERNS[word] = re.compile(rf"(?<![a-z]){word}(?:{BRAND_ENDINGS}|(?![a-z]))")
BRAND_PATTERNS["sbi"] = re.compile(r"(?<![a-z])sbi|sbi(?![a-z])")
BRAND_PATTERNS["bank"] = re.compile(r"(?<![a-z])(?:net)?bank(?!rupt)|bank(?![a-z])")

LINK_WORDS = BRAND_WORDS + LINK_BRANDS
# Ordinary words cannot show that a domain copies a brand, so name the company.
GENERIC_NAMES = {"apple", "axis", "bank", "ola", "uber"}
COPIED_NAMES = [word for word in LINK_WORDS if word not in GENERIC_NAMES]
COPIED_NAMES += ["appleid", "axisbank", "olacabs"]

# common misspellings used by the spelling check in the other checkers
SPELLING_MISTAKES = [
    "recieve",
    "occured",
    "seperate",
    "beleive",
    "calender",
    "definately",
    "verifry",
    "acount",
    "urgen",
    "plese",
]

# characters that hide things: zero width, direction override, invisible marks
HIDDEN_CHARS = [
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2060",
    "\ufeff",
]


# A full link, or a bare one such as sbi-kyc.xyz/login that phones also make clickable.
TEXT_LINK = re.compile(
    r"""(?P<full>(?:https?://|www\.)[^\s<>"']+)"""
    r"""|(?<![\w.@/-])(?P<host>(?:[a-z0-9-]+\.)+[a-z]{2,24})(?![\w@-])(?P<page>[/?][^\s<>"']*)?""",
    re.IGNORECASE,
)
# notes.zip and main.py are far more often file names than sites.
FILE_ENDINGS = {"zip", "mov", "md", "py", "sh", "rs", "pl", "ps"}


def is_bare_link(match):
    host = match["host"]
    ending = host.rsplit(".", 1)[-1]
    if host.lower() in URL_SHORTENERS:
        return True
    if not suffixes(host).suffix:
        return False
    if not ending.islower() and not host.isupper():
        return False  # a missing space: "I am home.In the evening"
    if match["page"]:
        return True
    name = site_name(host.lower()).split(".")[0]
    return ending.lower() not in FILE_ENDINGS and (
        len(name) >= 5
        or re.search(r"[-0-9]", name) is not None
        or bool(mentioned(host, LINK_WORDS))
    )


def plain_links(text):
    links = []
    for match in TEXT_LINK.finditer(text):
        if match["full"] or is_bare_link(match):
            link = match[0].rstrip(".,;:!?*]}\u0964\u2026\u201d\u2019")
            links.append(link if "(" in link else link.rstrip(").,"))
    return links


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.text = []
        self.unseen = ""
        self.href = ""
        self.caption = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.handle_endtag("a")
            self.href = (dict(attrs).get("href") or "").strip()
        elif tag in ("script", "style", "title"):
            self.unseen = tag

    def handle_data(self, data):
        if self.unseen:
            return
        self.text.append(data)
        if self.href:
            self.caption.append(data)
        else:
            self.links.extend((None, url) for url in plain_links(data))

    def handle_endtag(self, tag):
        if tag == self.unseen:
            self.unseen = ""
        if tag == "a" and self.href:
            self.links.append(("".join(self.caption).strip(), self.href))
            self.href = ""
            self.caption.clear()


def read_markup(text):
    # Return the links and the words a reader sees.
    if not re.search(
        r"<(?:a|p|br|div|span|table|html|body|style)\b", text, re.IGNORECASE
    ):
        return [(None, url) for url in plain_links(text)], text
    parser = _LinkParser()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        # Treat malformed markup as pasted text.
        return [(None, url) for url in plain_links(text)], text
    parser.handle_endtag("a")
    return parser.links, " ".join(parser.text)


def extract_links(text):
    # Return (shown text, destination) for anchors and (None, URL) for plain links.
    return read_markup(text)[0]


LOOK_ALIKES = str.maketrans(
    "\u0430\u0432\u0435\u043a\u043c\u043d\u043e\u0440\u0441\u0442\u0443\u0445\u0456\u0455"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0406\u0405",
    "abekmhopctyxisABEKMHOPCTYXIS",
    "".join(HIDDEN_CHARS),
)


def plain_text(text):
    """Undo tricks that hide words: styled or Cyrillic letters, invisible marks, O.T.P."""
    text = unicodedata.normalize("NFKC", text.replace("\u2122", " "))
    text = text.translate(LOOK_ALIKES)
    text = re.sub(r"[^\x00-\x7f\D]", lambda m: str(unicodedata.digit(m[0])), text)
    return re.sub(r"\b[o0][ .-]?t[ .-]?p\b", "otp", text, flags=re.IGNORECASE)


def analyze_links(text, checker=None):
    links = extract_links(text)
    score = checker or check_url
    return links, [score(href) for _, href in links]


def check_text_links(text):
    return analyze_links(text)[1]


suffixes = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, extra_suffixes=("bank.in",)
)


def site_name(host):
    # sbi.co.in is one site. Suffixes missing from the list use the last two labels.
    return suffixes(host).top_domain_under_public_suffix or ".".join(
        host.split(".")[-2:]
    )


def official_site(host):
    site = site_name(host)
    return site in OFFICIAL_SITES or site.endswith(OFFICIAL_ENDINGS)


def is_official(host):
    # the owner's own pages, not a form or site that a stranger made on them
    return official_site(host) and host not in SHARED_PAGES


def free_name(host):
    # the name a customer picked on a free website service, or "" if there is none
    labels = host.split(".")
    for i in range(max(1, len(labels) - 4), len(labels) - 1):
        if ".".join(labels[i:]) in FREE_SITES:
            return ".".join(labels[:i]).removeprefix("www.")
    return ""


def copied_brand(host):
    # a company name in a registered domain that the company is not known to own
    if official_site(host):
        return ""
    site = site_name(host)
    if site in FREE_SITES or site.split(".")[0] in {*LINK_WORDS, *REAL_NAMES}:
        return ""
    return next(iter(mentioned(site.rsplit(".", 1)[0], COPIED_NAMES)), "")


def mentioned(text, words=BRAND_WORDS):
    # the listed words a text names, skipping brands found inside ordinary words
    lower = text.lower()
    return [
        word
        for word in words
        if (
            BRAND_PATTERNS[word].search(lower)
            if word in BRAND_PATTERNS
            else word in lower
        )
    ]


def browser_url(url):
    # Browsers read a backslash before ? or # as a slash, so it ends the host name.
    url = url.strip()
    head = re.match(r"[^?#]*", url)[0]
    fixed = re.sub(
        r"^(https?):/*", r"\1://", head.replace("\\", "/"), flags=re.IGNORECASE
    )
    return fixed + url[len(head) :]


def decoy_text(url):
    # Return (text posing as the site, what hides it) from https://decoy@real or
    # https://real\decoy. The browser ignores the decoy.
    url = url.strip()
    if re.match(r"mailto:", url, re.IGNORECASE) or re.fullmatch(
        r"(?!www\.)[^\s/\\:@?#]+@[^\s/\\:@?#]+", url, re.IGNORECASE
    ):
        return "", ""  # an ordinary email address
    shown = re.sub(r"^[a-z][a-z0-9+.-]*:(?=[/\\])", "", url, flags=re.IGNORECASE)
    shown = re.split(r"[/?#]", shown.lstrip("/\\"), maxsplit=1)[0]
    real, slash, after = shown.partition("\\")
    if slash:
        return after, "a backslash"
    return real.rpartition("@")[0], "an @ symbol"


def names_a_site(text):
    return bool(mentioned(text, LINK_WORDS)) or any(
        suffixes(name.strip(".")).top_domain_under_public_suffix
        for name in re.findall(r"[\w.-]+", text)
    )


MAX_HOST = 253  # the longest name a browser can look up


def link_host(url):
    try:
        url = browser_url(url)
        if "://" not in url and not url.startswith("//"):
            url = "//" + url
        host = (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return host if len(host) <= MAX_HOST else ""


def has_short_link(links):
    return any(link_host(href) in URL_SHORTENERS for _, href in links)


def has_brand_action_link(links):
    return any(brand_plus_action(link_host(href)) for _, href in links)


def has_hidden_link(links):
    return any(
        shown
        and link_host(href)
        and not plain_links(shown)
        and re.search(
            r"\b(click here|verify here|tap to claim)\b", shown, re.IGNORECASE
        )
        for shown, href in links
    )


def get_band(score):
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def looks_like_ip(domain):
    # Browsers also read 0x7f.0.0.1 and 2130706433 as an IP address.
    if re.fullmatch(r"0x[0-9a-f]*|\d+", domain.rsplit(".", 1)[-1]):
        return True
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def check_combo(asks_secret, risky_link, urgent):
    # true when a message asks for a secret, has a risky link and pushes urgency
    return asks_secret and risky_link and urgent


def word_pattern(words):
    return re.compile(
        r"\b(?:" + "|".join(map(re.escape, words)) + r")\b", re.IGNORECASE
    )


URGENCY = word_pattern(
    [
        "act now",
        "urgent",
        "today only",
        "click now",
        "immediately",
        "final notice",
        "account blocked",
        "verify now",
        "act fast",
        "blocked",
        "suspended",
        "account closed",
        "deactivated",
        "delivery failed",
        "account will close today",
        "electricity will cut",
        "parcel held",
        "upi refund",
        "claim prize",
    ]
)
# In a chat, prize and won are news, not pressure.
PRESSURE = word_pattern([w for w in PRESSURE_WORDS if w not in ("prize", "won")])
INDIAN_TERMS = ("kyc", "pan", "aadhaar", "aadhar", "upi", "otp")
# Short words that also sit inside longer ones, such as company, occupied and wonder.
WHOLE_WORDS = (*INDIAN_TERMS, "won")
WHOLE_PRESSURE = word_pattern(WHOLE_WORDS)
URL_PRESSURE_WORDS = [word for word in PRESSURE_WORDS if word not in WHOLE_WORDS]
URL_SECRET = word_pattern(["otp", "password", "pin", "cvv", "bank login"])
CREDENTIALS = {
    *("otp", "password", "upi pin", "atm pin", "mpin", "cvv", "card number"),
    "bank login",
}
COMBO_SECRETS = {"otp", "password", "pin", "upi pin", "pan", "aadhaar", "aadhar"}
SECRET = word_pattern(sorted(CREDENTIALS | COMBO_SECRETS, key=len, reverse=True))
REQUEST_VERB = re.compile(
    r"\b(?:(never|do not|don't|don't ever|do not ever)\s+)?"
    r"(?:enter|send|share|provide|type|give|submit|confirm|fill|needs?|reply with|tell|asks? for|what is|what's)\b",
    re.IGNORECASE,
)
CONTACT_NUMBER = re.compile(r"(?<!\d)\+?\d(?:[ -]?\d){7,14}(?!\d)")
# Toll-free numbers, and the 1600 series kept for banks and government offices.
SERVICE_NUMBER = re.compile(r"0?1(?:800|860)\d{4,7}|0?160\d{7}")
CALLBACK = re.compile(
    r"\b(?:call|dial|ring|phone|contact)(?:\s+(?:back|us|me|at|on|this|number)){0,5}\s*[:-]?\s*$",
    re.IGNORECASE,
)
OFFICIAL_BYPASS = [
    "do not call the official",
    "do not use the official",
    "instead of the app",
]


# Hindi and Hinglish put the verb last: "OTP bhejo", "OTP kisi ko na batayein".
HINDI_SECRET = re.compile(
    r"(?<![a-z])(?:otp|password|(?:upi |atm |m)?pin(?! ?code)|cvv|card number)(?![a-z])"
    r"|ओटीपी|पासवर्ड|(?:यूपीआई |एटीएम )?पिन(?! ?कोड)|सीवीवी"
)
HINDI_ASK = re.compile(
    r"(?<![a-z])(?:bhej|bata|(?:share|send|enter|forward|submit) kar|de ?do|dijiye|daal|dalo"
    r"|daliye|bol ?do|boliye)|भेज|बता|(?:शेयर|साझा|दर्ज) कर|दीजि|डाल|बोल"
)
HINDI_NOT = re.compile(
    r"(?<![a-z])(?:na|nah?in?(?! toh?\b)|mat|kabhi|never|don'?t|do not)(?![a-z])"
    r"|(?<![\u0900-\u097f])(?:न|ना|नहीं(?! तो)|मत|कभी)(?![\u0900-\u097f])"
)
BANK_TALK = re.compile(r"bank|upi|atm|card|khata|account|बैंक|यूपीआई|एटीएम|कार्ड|खात")
SECRET_NAMES = {"ओटीपी": "otp", "पासवर्ड": "password", "सीवीवी": "cvv"}
# A delivery message gives you the code: "Share OTP 1234 with the delivery agent".
CODE_GIVEN = re.compile(
    r"\botp\W{0,3}(?:is\W{0,3})?\d{4,8}\b|\b\d{4,8} is (?:the |your )?(?:\w+ ){0,3}otp\b"
)


def requested_in_hindi(text):
    for clause in re.split(r"[.!?;,\n\u0964]", text):
        for term in HINDI_SECRET.finditer(clause):
            window = clause[max(0, term.start() - 40) : term.end() + 60]
            ask = HINDI_ASK.search(window)
            if ask and not HINDI_NOT.search(
                window[max(0, ask.start() - 30) : ask.start()]
            ):
                name = SECRET_NAMES.get(term[0], term[0])
                if "पिन" in name or name == "pin":
                    name = "upi pin" if BANK_TALK.search(text) else "pin"
                yield name


def requested_secrets(text):
    text = text.lower()
    asked = set(requested_in_hindi(text))
    for clause in re.split(r"[.!?;,\n]", text.replace("’", "'")):
        for term in SECRET.finditer(clause):
            before = clause[max(0, term.start() - 100) : term.start()]
            after = clause[term.end() : term.end() + 24]
            verbs = list(REQUEST_VERB.finditer(before))
            if verbs:
                verb = verbs[-1]
                if (
                    not verb[1]
                    and not re.match(r"\s+only\b", after)
                    and re.fullmatch(r"(?:[\s-]+\w+){0,8}\s*", before[verb.end() :])
                ):
                    asked.add(term[0])
            if re.match(r"\s+(?:(?:is|are)\s+)?(?:required|needed|requested)\b", after):
                asked.add(term[0])
    if "otp" in asked and CODE_GIVEN.search(text):
        asked.remove("otp")
    return asked


def has_pressure(text):
    return bool(PRESSURE.search(text) or URGENCY.search(text))


def callback_numbers(text):
    for match in CONTACT_NUMBER.finditer(text):
        before = text[max(0, match.start() - 60) : match.start()]
        digits = re.sub(r"\D", "", match[0])
        if CALLBACK.search(before) and not SERVICE_NUMBER.fullmatch(digits):
            yield digits


def add_text_combos(result, text, asked, risky_link, has_contact):
    if check_combo(bool(asked & CREDENTIALS), risky_link, bool(URGENCY.search(text))):
        result["score"] += 15
        result["reasons"].append(
            "It asks for a secret, has a risky link, and pushes you to act fast, all together."
        )
    if has_contact and asked & COMBO_SECRETS and mentioned(text):
        result["score"] += 10
        result["reasons"].append(
            "It uses a brand name, a link or number, and asks for a secret together."
        )


def edit_distance_one(a, b):
    # true if a can become b with one letter added, removed or changed
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1 :]


def edit_distance_at_most(a, b, limit):
    # true if a can become b within limit single letter changes
    # (insert, delete or replace), using a small edit distance table
    if abs(len(a) - len(b)) > limit:
        return False
    if a == b:
        return True
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(cur) > limit:
            return False
        prev = cur
    return prev[-1] <= limit


# letters people replace with digits to fake a brand
DIGIT_SWAPS = {"l": "1", "o": "0", "s": "5", "i": "1", "e": "3", "a": "4"}


# Too short or too common to guess a typo from: cola, band, tank.
NO_TYPO_CHECK = {"ola", "bank"}
# Real names that are a small edit away from a listed brand.
REAL_NAMES = {"amazing", "axios", "insta360", "kodak", "kotaku"}


def is_close_to_brand(label, brand_list=None):
    # true if a domain label looks like a fake of a real brand: the same letters
    # reordered, 1 letter off (2 for longer brands) or letters swapped for digits
    if brand_list is None:
        brand_list = BRAND_WORDS
    compact = label.lower().replace("-", "")
    clean = re.sub(r"[0-9]", "", compact)
    if len(compact) < 4 or clean in brand_list or compact in REAL_NAMES:
        return False
    for brand in brand_list:
        if brand in NO_TYPO_CHECK:
            continue
        limit = 2 if len(brand) > 5 else 1
        if len(clean) >= 4 and (
            sorted(clean) == sorted(brand) or edit_distance_at_most(clean, brand, limit)
        ):
            return True
        if len(compact) == len(brand) and all(
            char == letter or char == DIGIT_SWAPS.get(letter)
            for char, letter in zip(compact, brand)
        ):
            return True
    return False


def brand_plus_action(host):
    # Search the hostname labels before the suffix.
    host = host.lower().rstrip(".")
    if is_official(host):
        return False
    text = host.rsplit(".", 1)[0]
    for brand in mentioned(text, LINK_WORDS):
        others = text.replace(brand, " ")
        if any(action in others for action in ACTION_WORDS):
            return True
    return False


MESSAGE_NOT_LINK = "This looks like a message, not a link. Paste it in the Message tab."


def check_url(url):
    result = {
        "url": url.strip() if isinstance(url, str) else "",
        "score": 0,
        "band": "Low",
        "reasons": [],
        "is_valid": True,
    }
    if not result["url"]:
        result["is_valid"] = False
        result["reasons"] = ["No URL entered."]
        return result

    text = result["url"]
    first, *more = text.split()
    if more and "." not in first and "://" not in first:
        result["is_valid"] = False
        result["reasons"] = [MESSAGE_NOT_LINK]
        return result
    # no scheme: treat as https for parsing
    parse_url = browser_url(text)
    if parse_url.startswith("//"):
        parse_url = "https:" + parse_url
    elif "://" not in parse_url:
        parse_url = "https://" + parse_url

    try:
        parsed = urlparse(parse_url)
    except ValueError:
        result["is_valid"] = False
        result["reasons"] = ["This does not look like a normal URL."]
        return result

    host = (parsed.hostname or "").lower().rstrip(".")
    if re.search(r"[\s<>\"'(){}|^`,;!*=]", host):
        result["is_valid"] = False
        result["reasons"] = [MESSAGE_NOT_LINK]
        return result
    numeric = "://" in text and looks_like_ip(host)
    if not host or len(host) > MAX_HOST or ("." not in host and not numeric):
        result["is_valid"] = False
        result["reasons"] = ["This does not look like a normal URL with a domain."]
        return result

    path_query = parsed.path + ("?" + parsed.query if parsed.query else "")

    site = site_name(host)
    subdomains = host.removesuffix(site).rstrip(".").split(".") if host != site else []
    official = is_official(host)

    if parse_url.lower().startswith("http://"):
        result["score"] += 15
        result["reasons"].append("Uses http, not https.")

    if looks_like_ip(host):
        result["score"] += 30
        result["reasons"].append("Uses an IP address instead of a domain name.")

    if host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host):
        result["score"] += 25
        result["reasons"].append("Domain uses punycode or look-alike characters.")

    decoy, hidden_by = decoy_text(text)
    if decoy or parsed.username is not None:
        result["score"] += 25
        result["reasons"].append(f"Has {hidden_by}, which can hide the real site.")
        if names_a_site(decoy):
            result["score"] += 35
            result["reasons"].append(
                "The address pretends to be another site. It really opens " + host + "."
            )
    elif "@" in parsed.query + parsed.fragment and not official:
        # Phishing links often carry the victim's address. A profile path such as
        # youtube.com/@name is normal.
        result["score"] += 25
        result["reasons"].append("Has an email address or @ symbol after the page.")

    # brand word in subdomain, path or query but not in the main domain
    # The words of a news headline in a path are not a sign: /paytm-kyc-news-today.
    pages = [part for part in parsed.path.split("/") if part.count("-") < 3]
    outside_text = " ".join([*subdomains, *pages, parsed.query])
    for word in mentioned(outside_text, LINK_WORDS):
        if word not in site and not official:
            result["score"] += 25
            result["reasons"].append(
                "A brand or bank name appears outside the main domain."
            )
            break

    label = host.removeprefix("www.").split(".", 1)[0]
    if official_site(host):
        pass  # a real brand site cannot be a typo of itself
    elif any(fake in host for fake in MISSPELLINGS):
        result["score"] += 30
        result["reasons"].append("Domain looks like a misspelled brand name.")
    elif is_close_to_brand(label) or (
        # netfiix-billing.com copies the brand in one part of its name
        "-" in label
        and any(len(part) > 5 and is_close_to_brand(part) for part in label.split("-"))
    ):
        result["score"] += 30
        result["reasons"].append("Domain is a close typo of a real brand name.")
    else:
        # Check the label before the suffix if the first typo check missed.
        far_label = site.split(".")[0]
        end_tld = host.rsplit(".", 1)[-1]
        if far_label in LINK_WORDS:
            if end_tld not in ("com", "org", "net", "in", "gov", "edu"):
                result["score"] += 20
                result["reasons"].append(
                    "Uses a real brand name with an unusual ending."
                )
        elif far_label != label and is_close_to_brand(far_label):
            result["score"] += 20
            result["reasons"].append("Domain is a close typo of a real brand name.")

    # v2.1: brand word mixed with an action word in the domain or subdomain
    if brand_plus_action(host):
        result["score"] += 25
        result["reasons"].append(
            "Domain uses a brand name with login, verify or secure words."
        )

    copied = copied_brand(host)
    if copied:
        result["score"] += 30
        result["reasons"].append(
            f"Uses the name {copied} but is not one of its official sites I know."
        )

    customer = free_name(host)
    if customer or host in SHARED_PAGES:
        result["score"] += 15
        result["reasons"].append(
            "Made on a free website service. Banks and government offices do not use one."
        )
    if (len(customer) >= 20 and customer.count("-") >= 2) or len(
        re.findall(r"\d", customer)
    ) >= 4:
        result["score"] += 15
        result["reasons"].append("The site name looks machine made.")

    if len(subdomains) > 3:
        result["score"] += 15
        result["reasons"].append("Has a lot of subdomains.")

    if host in URL_SHORTENERS:
        result["score"] += 15
        result["reasons"].append("Uses a URL shortener, so the real site is hidden.")

    if len(text) > 100:
        result["score"] += 10
        result["reasons"].append("URL is very long.")

    if host.count("-") >= 3:
        result["score"] += 15
        result["reasons"].append(
            "Domain uses a lot of hyphens or numbers to look like a brand."
        )
    else:
        for word in mentioned(host, LINK_WORDS):
            if re.search(r"[-0-9]", host.replace(word, "")) and any(
                c.isdigit() for c in host
            ):
                result["score"] += 15
                result["reasons"].append(
                    "Domain uses a lot of hyphens or numbers to look like a brand."
                )
                break

    url_words = " ".join([host, "/".join(pages), parsed.query]).lower()
    pressure = any(word in url_words for word in URL_PRESSURE_WORDS) or bool(
        WHOLE_PRESSURE.search(url_words)
    )
    if pressure:
        result["score"] += 10
        result["reasons"].append(
            "Uses words that push you to log in or verify an account."
        )

    decoded_path = path_query
    if (
        "%" in decoded_path
        or re.search(r"/(?!(?:19|20)\d\d/)\d{4,}", path_query)
        or "//" in parsed.path.lstrip("/")
    ):
        result["score"] += 10
        result["reasons"].append("URL has encoding or redirect tricks.")

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        result["score"] += 10
        result["reasons"].append("Uses a top level domain often seen in spam links.")

    # hidden check 14: look-alike letters from another alphabet
    if any("\u0370" <= c <= "\u04ff" for c in host):
        result["score"] += 25
        result["reasons"].append(
            "Domain uses look-alike letters from another alphabet."
        )

    # hidden check 15: hidden or invisible characters
    if any(c in HIDDEN_CHARS for c in text):
        result["score"] += 25
        result["reasons"].append("URL has hidden characters.")

    # hidden check 16: real domain hidden at the far right, brand early in subdomains
    if len(subdomains) > 2 and any(
        word not in site for word in mentioned(" ".join(subdomains), LINK_WORDS)
    ):
        result["score"] += 15
        result["reasons"].append(
            "The real domain is hidden at the end of a long address."
        )

    # hidden check 17: path ends in a file that can run a program
    if re.search(r"\.(exe|scr|bat|js|cmd|hta|jar|msi|vbs)$", parsed.path.lower()):
        result["score"] += 20
        result["reasons"].append("Link ends in a file that can run a program.")
    if re.search(r"\.(apk|apks|xapk)$", parsed.path.lower()):
        result["score"] += 30
        result["reasons"].append(
            "Link downloads an Android app from outside the Play Store."
        )

    # hidden check 18 is handled together with the typo check above

    # hidden check 19: port number used to hide where the URL goes
    try:
        if parsed.port is not None:
            result["score"] += 15
            result["reasons"].append(
                "URL uses a port or login trick to hide where it goes."
            )
    except ValueError:
        pass

    # combo check: secret ask plus risky link signs plus pressure words
    has_risky_sign = len(result["reasons"]) > int(pressure)
    if check_combo(
        bool(URL_SECRET.search(url_words)),
        has_risky_sign,
        bool(URGENCY.search(url_words.replace("-", " "))),
    ):
        result["score"] += 15
        result["reasons"].append(
            "It asks for a secret, has a risky link, and pushes you to act fast, all together."
        )

    result["score"] = min(result["score"], 100)

    if result["score"] == 0:
        result["reasons"].append(
            "No strong phishing signs found in the URL text. This does not prove the site is safe."
        )

    result["band"] = get_band(result["score"])
    return result
