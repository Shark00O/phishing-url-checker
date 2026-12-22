# Phishing Checker v1.1

I built this to help people in India decide what to do when a link or message looks suspicious. I paste a URL, email, SMS or chat and see which signs raised its score and what to do next. It knows common scams in English, Hinglish and Hindi. The desktop app and the website use the same Python checks.

> **Lost money or shared a code?** Call **1930** now and report it at [cybercrime.gov.in](https://cybercrime.gov.in). Report a scam call or message at [sancharsaathi.gov.in](https://sancharsaathi.gov.in).

## How I use it daily

I open the website or start the Windows app, choose the tab, paste the text and select **Check**. For email or SMS I also enter the sender. The score runs from 0 to 100.

| Score | Band | What it means |
| --- | --- | --- |
| 0 to 29 | Low | Few warning signs. **This does not mean it is safe.** |
| 30 to 59 | Medium | Be careful and check on the official app or site. |
| 60 to 100 | High | Do not click, pay, call back or install anything. |

I read **What to do next** before acting. If someone asks for my OTP, password, UPI PIN, PAN or Aadhaar number, I treat it as high risk even if the score is lower.

## What it checks

### Indian scams

SMS, chat and email go through a list of scam stories. One word such as "electricity" never counts. Each story needs several signs together, and the result names the scam in plain words.

- Electricity or gas cut-off, KYC, blocked account, SIM and FASTag messages that push a mobile number, a strange link or an app.
- Digital arrest, fake police, CBI, customs, court and TRAI messages.
- Online task jobs, easy daily income, and fees or deposits to get a job.
- "This is my new number, send money", emergencies, wrong transfers and fake bosses who want gift cards.
- A UPI PIN, QR scan or collect request to receive money, and fake debit alerts.
- Parcel address, customs, lottery, reward points, tax refund, free scheme, instant loan and sure profit offers.
- APK files sent as a challan, bill, bank app or wedding card, and notices sent as ZIP files.
- Account takeover codes, call forwarding codes, screen sharing apps, fake customer care numbers, fake army buyers and blackmail.
- Foreign fortunes, leaked exam papers, mobile towers, old coins, rentals with an absent owner, and copyright notices sent to page owners.

A general rule covers stories that are not on the list. It looks for what every scam needs: a private way to reach me (a mobile number, a chat or an unknown link), something to do, and a loss to fear or a gain to want. Together they score at least Medium. It skips sender IDs in the registered format, such as `VM-HDFCBK-S`, and links to official or popular sites.

Police and bank warnings about these scams use the same words, so the stories skip a warning unless it carries a risky link, an app file or a mobile number to call.

### URL

- HTTP, an IP address in any form a browser accepts, a port, punycode, Greek or Cyrillic letters and invisible characters.
- A disguised address such as `https://www.paypal.com@other.test/`, or a backslash that hides the real site. The checker reads the address the way a browser does.
- A brand on a domain that is not one of its official sites, a close typo, a brand mixed with login or verify words, or a brand near the start of several subdomains.
- A free website service such as `pages.dev` or `blogspot.com`, which banks and government offices do not use.
- Known shorteners, long addresses, repeated hyphens, pressure words, encoded paths, endings often seen in spam, and links to program files or Android apps.
- I compare the URL with saved phishing lists. A listed page always scores High. Another page on a listed host adds 40. A domain registered less than 30 days ago adds 25. For a known shortener I read up to five redirect headers and score the destination text. I stop before requesting the destination page.

Official sites are listed in [`core/brands.py`](core/brands.py). Every `.bank.in`, `.gov.in` and `.nic.in` name counts as official, because only licensed banks and government offices can get one. If a real company site gets a warning, that list is the place to add it.

### Email

- A sender domain with a brand typo or an unofficial brand name. A brand in the display name that the sender does not use, or a company claim from a free mail service.
- A reply-to address on a different domain, a displayed link that differs from its destination, a risky link, or a company message that points outside the sender domain.
- Requests for credentials, pressure words, instructions to use a QR code or avoid the official contact, program attachments and double extensions such as `notes.pdf.exe`. It checks the pasted names only.
- I can paste headers or open an `.eml` file on desktop. The checker looks up SPF and DMARC policies and shows the verdicts reported in the pasted Authentication-Results header. Anyone can edit pasted headers. A published policy alone cannot prove a message passed.

### Phone / SMS

- The sender. Numbers starting with 0, +91 or 0091, landlines, 1800 and 1860 numbers, the 1600 series used by banks, and sender IDs such as `VM-HDFCBK-S` are all understood. A sender ID can be faked, so a genuine one removes no points.
- A foreign number making an Indian claim, an ordinary mobile number used for a bank or company message, a look-alike sender ID, or a different number to call back.
- Requests for an OTP, password, PIN, CVV or card number, short or risky links, app downloads and KYC, blocked account, delivery or prize wording.
- I check number format offline. The carrier, region and type are hints from the numbering plan. I can add or remove my own numbers on this device. A match in either list adds 40 once. The bundled list has 20 international numbers explicitly labeled spam or scam. [Public list and revision](https://github.com/Oros42/phone-blacklist/tree/02bb0dadb073edd4ed89ded111be704b78942a93)

### Message

- The riskiest link in the text, including links written without `http`. An SMS or chat is never rated lower than the worst link inside it. Links hidden behind plain words also count.
- Requests for credentials, a fee for a prize or job, a different number or link to contact, free gift or job offers, requests to forward the text, and a generic greeting with a listed spelling mistake.
- Words written in styled or Cyrillic letters, with invisible characters, or as O.T.P. are read as normal text.

## How well it works

I measured this on 22 December 2026 with online lookups off, so these numbers come from the text rules alone.

| Test | v1.0 | v1.1 |
| --- | --- | --- |
| 300 links from the OpenPhish list, flagged Medium or High | 55 | 205 |
| 500 popular sites and 217 Indian pages, wrongly flagged | 28 | 0 |
| 30 scam SMS the rules had never seen, flagged | 9 | 18 |
| 45 genuine SMS the rules had never seen, wrongly flagged | 9 | 0 |

**About 4 in 10 scams with new wording still scored Low.** That is why Low never means safe.

I tuned the link rules on those lists, so expect more mistakes on new links. I wrote the messages myself, in the style of reported scams and everyday Indian chat, because I had no collection of real ones. Real messages will differ. The SMS rows are the first run on a set written after the rules. I then added rules for the misses, and all 502 messages from every round are now tests in [`tests/messages`](tests/messages).

## What it does not do

The checker never loads a submitted destination page, calls a number, replies or downloads an attachment. Online it refreshes feed data, sends domains to WHOIS or DNS, and sends short-link paths and queries to their shortener to read redirect headers. Low means it found few signs. It does not prove anything is safe. A new or well-written scam can still score Low.

Desktop checks run on my PC. For fully offline use I set `$env:PHISHING_CHECKER_OFFLINE='1'` before starting either app. Failed lookups add zero. The website sends each submitted input to its backend for scoring. The server does not save messages, numbers, votes or check history. Both versions keep up to 50 local previews and show the latest 10. Email and SMS use sender previews. URL and chat previews have a 60-character limit. Short chats leave out the last word. **Clear History** removes the saved previews on that device or browser.

While the app runs it downloads the OpenPhish community feed when the saved copy is at least six hours old. A download failure keeps the previous copy and is retried within 30 minutes. URLhaus retired its keyless export. If I already have an authorized plain-text URLhaus export, I place it in the local data folder as `urlhaus.txt`. The app identifies missing or stale feeds in Check details. [OpenPhish community feed](https://openphish.com/phishing_feeds.html) · [URLhaus export requirements](https://urlhaus.abuse.ch/api/)

On Windows the local data folder is `%LOCALAPPDATA%\PhishingChecker\data`. I can set `PHISHING_CHECKER_DATA` to choose a different folder. Feed indicators go in `feeds_cache.db`. My desktop numbers go in `my_blocklist.db` and the bundled seed stays read-only. On the website my list stays in browser storage. A phone check sends the current number and a yes/no match for that number.

## How I run it

From the project folder in PowerShell, I use Python 3.13 or newer with Tk installed. I set up the environment once.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r web/requirements-web.txt
```

I run `python desktop/main.py` for the desktop app or `python web/app.py` for the website. For the website I open `http://127.0.0.1:8000`. The steps for a phone and for putting the site online are in the [web guide](web/README.md).

### Windows download

The [Releases page](https://github.com/Shark00O/phishing-url-checker/releases) has two downloads. `PhishingChecker.exe` runs on its own. `PhishingChecker-Windows.zip` starts faster: I extract it and run `PhishingChecker.exe` inside, with `_internal` beside it. The app is unsigned, so Windows may warn before it opens. GitHub shows a SHA-256 checksum next to each file, and I can compare my download against it.

To build a new one without a Windows PC, I open the **Actions** tab on GitHub, choose **Windows app** and select **Run workflow**. The finished run has the single file, a ZIP of the folder version and their checksums to attach to a release. On a Windows PC I use these commands in the same environment. They write to `dist\PhishingChecker` and `dist\onefile\PhishingChecker.exe`.

```powershell
python -m pip install pyinstaller==6.22.3
.\desktop\build_exe.bat
.\desktop\build_exe_onefile.bat
```

With Tk 9, **Hide to tray** keeps the checker open. **Show** brings it back, **Check Clipboard** checks the clipboard as a URL, and **Quit** exits. The Paste button in a tab just fills in the text.

### Tests

GitHub runs these on every push.

```powershell
python -m pip install -r scripts/requirements-model.txt pytest==9.2.0 black==26.10.1 ruff==0.17.6
python -m pytest
python -m black --check .
python -m ruff check .
```

To teach it a new scam, I add the message to `tests/messages/scams.txt`, add its story to [`core/india_scams.py`](core/india_scams.py), and run the tests. They fail if a genuine message starts to score Medium. Real scam messages with the private details removed are the best way to improve it.

### Libraries

- requests downloads the feed and reads headers from known shorteners.
- tldextract reads a bundled suffix list to find a registrable domain without updating that list online.
- python-whois looks up registration dates.
- phonenumbers checks the numbering plan, carrier, region and type offline.
- checkdmarc identifies the organizational domain for email policy and link comparisons.
- dnspython reads public SPF and DMARC TXT records.

### The old spam model

v1.0 added points from a small spam model. It learned from UK and Singapore texts, and on my Indian messages it rated genuine bank alerts as high as scams, so it is off. To use it anyway, I install `scripts/requirements-model.txt` and set `PHISHING_CHECKER_SPAM_MODEL=1`. I can retrain it with `python scripts/train_sms_model.py`, but it needs real Indian messages to be useful. [UCI SMS Spam Collection, data citation and CC BY 4.0 terms](https://doi.org/10.24432/C5CC84)

## How to give feedback

After a check, **Was this correct?** opens [GitHub Issues](https://github.com/Shark00O/phishing-url-checker/issues). I share a made-up example if a check looks wrong. I leave out private messages, real numbers and credentials. **Copy Result** copies the score, band and reasons.

To send Yes votes to a Google Form, I put its HTTPS link in `settings.json` as `form`.

## Things that are not perfect yet

- Scams change every week. New wording can slip through, and a real notice can score high.
- It reads English, Hinglish and Hindi. In Tamil, Telugu, Bengali, Marathi, Kannada and other languages it checks only links, numbers and English words.
- The list of official sites is short. A real company site that is missing gets a Medium warning.
- The feed has about 300 current links from around the world, so few Indian scams are in it.
- The phone list is a small historical snapshot. Short codes have no carrier lookup. WHOIS can hide dates and some shorteners refuse HEAD requests. I cannot authenticate a sender from a pasted address.
- Local history previews and blocklists can still contain private details.
