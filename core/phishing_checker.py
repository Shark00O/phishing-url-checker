import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

# short list, not complete
SUSPICIOUS_TLDS = [
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "loan",
    "buzz",
    "cam",
    "rest",
    "quest",
    "sbs",
    "lat",
    "mom",
    "xin",
    "vip",
]

# short list, keyword check only, does not prove a site is fake
BRAND_WORDS = [
    "paypal",
    "amazon",
    "google",
    "microsoft",
    "apple",
    "instagram",
    "facebook",
    "netflix",
    "whatsapp",
    "flipkart",
    "paytm",
    "phonepe",
    "hdfc",
    "sbi",
    "icici",
    "axis",
    "kotak",
    "zomato",
    "swiggy",
    "ola",
    "uber",
    "bank",
]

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

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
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


SHORTENER_NAMES = "|".join(map(re.escape, URL_SHORTENERS))
PLAIN_URL = re.compile(
    rf"""(?:https?://|www\.)[^\s<>"']+|(?<![\w.@/-])(?:{SHORTENER_NAMES})(?![\w.-])(?:/[^\s<>"']*)?""",
    re.IGNORECASE,
)


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.href = ""
        self.caption = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.handle_endtag("a")
            self.href = (dict(attrs).get("href") or "").strip()

    def handle_data(self, data):
        if self.href:
            self.caption.append(data)
        else:
            self.links.extend((None, url) for url in PLAIN_URL.findall(data))

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append(("".join(self.caption).strip(), self.href))
            self.href = ""
            self.caption.clear()


def extract_links(text):
    # Return (shown text, destination) for anchors and (None, URL) for plain links.
    if not re.search(r"<a\b", text, re.IGNORECASE):
        return [(None, url) for url in PLAIN_URL.findall(text)]
    parser = _LinkParser()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        # Treat malformed markup as pasted text.
        return [(None, url) for url in PLAIN_URL.findall(text)]
    parser.handle_endtag("a")
    return parser.links


def analyze_links(text, checker=None):
    links = extract_links(text)
    score = checker or check_url
    return links, [score(href) for _, href in links]


def check_text_links(text):
    return analyze_links(text)[1]


def link_host(url):
    try:
        if "://" not in url and not url.startswith("//"):
            url = "//" + url
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def has_short_link(links):
    return any(link_host(href) in URL_SHORTENERS for _, href in links)


def has_brand_action_link(links):
    return any(brand_plus_action(link_host(href)) for _, href in links)


def has_hidden_link(links):
    return any(
        shown
        and link_host(href)
        and not PLAIN_URL.search(shown)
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
PRESSURE = word_pattern(PRESSURE_WORDS)
INDIAN_TERMS = ("kyc", "pan", "aadhaar", "aadhar", "upi", "otp")
INDIAN_PRESSURE = word_pattern(INDIAN_TERMS)
URL_PRESSURE_WORDS = [word for word in PRESSURE_WORDS if word not in INDIAN_TERMS]
URL_SECRET = word_pattern(["otp", "password", "pin", "cvv", "bank login"])
CREDENTIALS = {"otp", "password", "upi pin", "cvv", "bank login"}
COMBO_SECRETS = {"otp", "password", "pin", "upi pin", "pan", "aadhaar", "aadhar"}
SECRET = word_pattern(sorted(CREDENTIALS | COMBO_SECRETS, key=len, reverse=True))
REQUEST_VERB = re.compile(
    r"\b(?:(never|do not|don't|don't ever|do not ever)\s+)?"
    r"(?:enter|send|share|provide|type|give|submit|needs?|reply with|tell|asks? for|what is|what's)\b",
    re.IGNORECASE,
)
CONTACT_NUMBER = re.compile(r"(?<!\d)\+?\d(?:[ -]?\d){7,14}(?!\d)")
CALLBACK = re.compile(
    r"\b(?:call|dial|ring|phone|contact)(?:\s+(?:back|us|me|at|on|this|number)){0,5}\s*[:-]?\s*$",
    re.IGNORECASE,
)
OFFICIAL_BYPASS = [
    "do not call the official",
    "do not use the official",
    "instead of the app",
]


def requested_secrets(text):
    asked = set()
    for clause in re.split(r"[.!?;,\n]", text.lower().replace("’", "'")):
        for term in SECRET.finditer(clause):
            before = clause[max(0, term.start() - 100) : term.start()]
            after = clause[term.end() : term.end() + 24]
            verbs = list(REQUEST_VERB.finditer(before))
            if verbs:
                verb = verbs[-1]
                if not verb[1] and re.fullmatch(
                    r"(?:[\s-]+\w+){0,5}\s*", before[verb.end() :]
                ):
                    asked.add(term[0])
            if re.match(r"\s+(?:(?:is|are)\s+)?(?:required|needed|requested)\b", after):
                asked.add(term[0])
    return asked


def has_pressure(text):
    return bool(PRESSURE.search(text) or URGENCY.search(text))


def callback_numbers(text):
    for match in CONTACT_NUMBER.finditer(text):
        before = text[max(0, match.start() - 60) : match.start()]
        if CALLBACK.search(before):
            yield re.sub(r"\D", "", match[0])


def add_text_combos(result, text, asked, risky_link, has_contact):
    if check_combo(bool(asked & CREDENTIALS), risky_link, bool(URGENCY.search(text))):
        result["score"] += 15
        result["reasons"].append(
            "It asks for a secret, has a risky link, and pushes you to act fast, all together."
        )
    lower = text.lower()
    if (
        has_contact
        and asked & COMBO_SECRETS
        and any(brand in lower for brand in BRAND_WORDS)
    ):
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


def is_close_to_brand(label, brand_list=None):
    # true if a domain label looks like a fake of a real brand:
    # 1 or 2 letters off, or the brand with letters swapped for digits
    if brand_list is None:
        brand_list = BRAND_WORDS
    compact = label.lower().replace("-", "")
    clean = re.sub(r"[0-9]", "", compact)
    if len(compact) < 4 or clean in brand_list:
        return False
    for brand in brand_list:
        if len(clean) >= 4 and edit_distance_at_most(clean, brand, 2):
            return True
        if len(compact) == len(brand) and all(
            char == letter or char == DIGIT_SWAPS.get(letter)
            for char, letter in zip(compact, brand)
        ):
            return True
    return False


def brand_plus_action(host):
    # Search the hostname labels before the suffix.
    text = host.lower().rstrip(".").rsplit(".", 1)[0]
    for brand in BRAND_WORDS:
        if brand in text:
            others = text.replace(brand, " ")
            for action in ACTION_WORDS:
                if action in others:
                    return True
    return False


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
    # no scheme: treat as https for parsing
    parse_url = text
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
    if not host or "." not in host:
        result["is_valid"] = False
        result["reasons"] = ["This does not look like a normal URL with a domain."]
        return result

    path_query = parsed.path + ("?" + parsed.query if parsed.query else "")

    if text.lower().startswith("http://"):
        result["score"] += 15
        result["reasons"].append("Uses http, not https.")

    if looks_like_ip(host):
        result["score"] += 30
        result["reasons"].append("Uses an IP address instead of a domain name.")

    if host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host):
        result["score"] += 25
        result["reasons"].append("Domain uses punycode or look-alike characters.")

    if "@" in text:
        result["score"] += 25
        result["reasons"].append("Has an @ symbol, which can hide the real site.")

    # brand word in subdomain, path or query but not in the main domain
    outside = host.split(".")[0:-2] + [parsed.path.lower(), parsed.query.lower()]
    outside_text = " ".join(outside)
    main_domain = " ".join(host.split(".")[-2:])
    for word in BRAND_WORDS:
        if word in outside_text and word not in main_domain:
            result["score"] += 25
            result["reasons"].append(
                "A brand or bank name appears outside the main domain."
            )
            break

    label = host.removeprefix("www.").split(".", 1)[0]
    if any(fake in host for fake in MISSPELLINGS):
        result["score"] += 30
        result["reasons"].append("Domain looks like a misspelled brand name.")
    elif is_close_to_brand(label):
        result["score"] += 30
        result["reasons"].append("Domain is a close typo of a real brand name.")
    else:
        # Check the label before the suffix if the first typo check missed.
        # An exact brand also scores here outside the six suffixes below.
        far_label = host.split(".")[-2] if host.count(".") >= 1 else host
        end_tld = host.rsplit(".", 1)[-1]
        if (
            far_label in BRAND_WORDS
            and end_tld
            not in [
                "com",
                "org",
                "net",
                "in",
                "gov",
                "edu",
            ]
            or far_label != label
            and is_close_to_brand(far_label)
        ):
            result["score"] += 20
            result["reasons"].append("Domain is a close typo of a real brand name.")

    # v2.1: brand word mixed with an action word in the domain or subdomain
    if brand_plus_action(host):
        result["score"] += 25
        result["reasons"].append(
            "Domain uses a brand name with login, verify or secure words."
        )

    subdomains = host.split(".")[:-2]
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
        for word in BRAND_WORDS:
            if (
                word in host
                and re.search(r"[-0-9]", host.replace(word, ""))
                and any(c.isdigit() for c in host)
            ):
                result["score"] += 15
                result["reasons"].append(
                    "Domain uses a lot of hyphens or numbers to look like a brand."
                )
                break

    url_words = host + " " + path_query.lower()
    pressure = any(word in url_words for word in URL_PRESSURE_WORDS) or bool(
        INDIAN_PRESSURE.search(url_words)
    )
    if pressure:
        result["score"] += 10
        result["reasons"].append(
            "Uses words that push you to log in or verify an account."
        )

    decoded_path = path_query
    if (
        "%" in decoded_path
        or re.search(r"/\d{4,}", path_query)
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
    sub_labels = host.split(".")[:-2]
    if len(sub_labels) > 2 and any(
        word in " ".join(sub_labels) and word not in main_domain for word in BRAND_WORDS
    ):
        result["score"] += 15
        result["reasons"].append(
            "The real domain is hidden at the end of a long address."
        )

    # hidden check 17: path ends in a file that can run a program
    if re.search(r"\.(exe|scr|bat|js)$", parsed.path.lower()):
        result["score"] += 20
        result["reasons"].append("Link ends in a file that can run a program.")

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
