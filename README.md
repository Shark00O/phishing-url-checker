# Phishing Checker v1.0

I built this to help me decide what to do when a link or message looks suspicious. I can paste a URL, email, SMS or chat and see which parts of the text raised its score. The desktop app and website use the same four Python checks.

## How I use it daily

I open the web checker at `[WEB_LINK]` or start the Windows app. I choose the tab, paste the text and select **Check**. For email or SMS I also enter the sender. The score runs from 0 to 100. Low is 0 to 29, Medium is 30 to 59, and High is 60 to 100. I read **What to do next** before acting. If someone asks for my OTP, password, UPI PIN, PAN or Aadhaar number, I treat it as high risk even if the score is lower.

## What it checks

### URL

- HTTP, an IP address, an @ sign or an explicit port.
- Punycode, Greek or Cyrillic letters, invisible characters, known misspellings and close brand typos. The checker looks for one or two edits and common digit swaps.
- A brand outside the main domain, a brand mixed with login or verify words, or a brand near the start of several subdomains.
- More than three subdomains, a known shortener, more than 100 characters, repeated hyphens or a brand mixed with digits.
- Pressure words, including KYC and account verification, encoded or redirect-like paths, listed suffixes and program file endings such as `.exe`.
- A look-alike label next to the suffix, plus certain exact brand labels on less common suffixes. A secret term, a separate risky sign and urgent wording can add points together.
- I compare the URL and hostname with cached indicators. A match in either feed adds 40 once. A domain registered less than 30 days ago adds 25. For a known shortener I read up to five redirect headers and score the destination text. I stop before requesting the destination page.

### Email

- The sender domain has a brand typo or a brand mixed with an action word. A brand in the display name differs from the sender, or a company claim comes from a free mail service.
- An optional reply-to address has a missing or different domain. The displayed link and its destination differ, a link scores Medium or High, or a company message points outside the sender domain.
- Pressure words, requests for credentials, a brand mixed with action words in a link, or instructions to use a QR code or avoid the official contact.
- Invoice, refund or prize wording in the subject, look-alike letters in a name, program attachments and double extensions such as `notes.pdf.exe`. It checks the pasted names only.
- I can paste headers or open an `.eml` file on desktop. The checker compares visible domains and brand names with link destinations. It looks up SPF and DMARC policies. The result shows message verdicts reported in the pasted Authentication-Results header. Anyone can edit pasted headers. A published policy alone cannot prove a message passed.

### Phone / SMS

- An OTP, password, UPI PIN, CVV or bank login request, app or APK download wording, or an instruction to call a different number.
- An overseas-looking number making an Indian bank or delivery claim, an ordinary number used for a company message, or a look-alike sender ID.
- A short link, a Medium or High link, a brand mixed with action words in a link, or a destination behind words such as “click here.”
- KYC, blocked accounts, delivery failures, prize claims, pressure words and instructions to avoid the official number.
- I check number format offline. The carrier, region and type are hints from the numbering plan. I can add or remove my own numbers on this device. A match in either list adds 40 once. The bundled list has 20 distinct international numbers explicitly labeled spam or scam. I left out country-specific short codes and DND opt-outs. An opt-out records a subscriber's preference. [Public list and revision](https://github.com/Oros42/phone-blacklist/tree/02bb0dadb073edd4ed89ded111be704b78942a93)

### Message

- The highest-scoring link in the text, known shorteners, brand and action words in a hostname, and links hidden behind plain words.
- Requests for credentials, a fee for a prize or job, brand or government claims, or instructions to use a different number or link.
- Pressure words, free gift or job offers, requests to forward the text, a generic greeting with a listed spelling mistake, or instructions to avoid the official number.
- SMS and chat share a small offline spam model and a rule for APK links. A model probability of at least 0.80 adds 30. From 0.60 up to 0.80 it adds 15. Check details shows the probability rounded to two decimal places. I use the unrounded value for scoring.

In email, SMS and chat, the checker also looks for a credential request with a risky link and urgency. A brand name with a link or number and a request for a secret can add points too.

## What it does not do

The checker never loads a submitted destination page, calls a number, replies or downloads an attachment. Online it refreshes feed data, sends domains to WHOIS or DNS, and sends short-link paths and queries to their shortener to read redirect headers. Low means it found few signs. It does not prove anything is safe. A convincing copy with none of the listed signs can still score Low.

Desktop checks run on my PC. For fully offline use I set `$env:PHISHING_CHECKER_OFFLINE='1'` before starting either app. Failed lookups add zero. Saved feed matches, text checks, the model and the blocklist still work. The website sends each submitted input to its backend for scoring. The server does not save messages, numbers, votes or check history. Both versions keep up to 50 local previews and show the latest 10. Email and SMS use sender previews. URL and chat previews have a 60-character limit. Short chats leave out the last word. **Clear History** removes the saved previews on that device or browser.

I refresh the OpenPhish community feed at startup if the saved copy is at least six hours old. While the app runs it checks again every six hours. A download failure keeps the previous copy. URLhaus retired its keyless export. If I already have an authorized plain-text URLhaus export, I place it in the local data folder as `urlhaus.txt` and restart with updates enabled. The app identifies missing or stale feeds in Check details. [OpenPhish community feed](https://openphish.com/phishing_feeds.html) · [URLhaus export requirements](https://urlhaus.abuse.ch/api/)

On Windows the local data folder is `%LOCALAPPDATA%\PhishingChecker\data`. I can set `PHISHING_CHECKER_DATA` to choose a different folder. Feed indicators go in `feeds_cache.db`. My desktop numbers go in `my_blocklist.db` and the bundled seed stays read-only. On the website my list stays in browser storage. Add and Remove make no request. A phone check sends the current number and a yes/no match for that number.

## How I run it

From the project folder in PowerShell, I use Python with Tk installed. I built the Windows copies with 64-bit Python 3.15.2. I set up the environment once.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r web/requirements-web.txt
```

I run `python desktop/main.py` for the desktop app or `python web/app.py` for the website. For the website I open `http://127.0.0.1:8000`. The phone and Render steps are in the [web guide](web/README.md).

For a ready-built desktop copy, I extract **PhishingChecker-addon-Windows.zip** and run **PhishingChecker.exe** inside the extracted folder. I keep `_internal` beside it. The separate **PhishingChecker-addon.exe** download runs on its own. It usually starts slower because it unpacks files when it opens. Both builds are unsigned. I can compare the download against the published SHA-256 checksum.

On Windows with Tk 9, **Hide to tray** keeps the checker open. **Show** brings it back, **Check Clipboard** checks the clipboard as a URL, and **Quit** exits. If the tray is unavailable I use the main window. The Paste button in a tab just fills in the text.

To run the checks or rebuild either Windows download, I use these commands in the same environment.

```powershell
python -m pip install pytest==9.2.0 black==26.10.1 ruff==0.17.6 pyinstaller==6.22.3
python -m pytest
python -m black --check .
python -m ruff check .
.\desktop\build_exe.bat
.\desktop\build_exe_onefile.bat
```

The folder build goes to `dist\PhishingChecker`. The single file goes to `dist\onefile\PhishingChecker.exe`. I measured 84,946,134 bytes for the standalone EXE, up from 15,559,868 bytes before this add-on. Its window appeared in 4.38 seconds in one launch on my build PC. The new folder launcher is 27,720,222 bytes and the complete folder ZIP is 86,150,059 bytes.

I used the following libraries for the add-on.

- requests downloads the feed and reads headers from known shorteners. The training script also uses it to download the public dataset.
- tldextract reads a bundled suffix list to find a registrable domain without updating that list online.
- python-whois looks up registration dates.
- phonenumbers checks the numbering plan, carrier, region and type offline.
- scikit-learn trains and runs the SMS classifier.
- joblib saves and loads the model shipped with this project.
- checkdmarc identifies the organizational domain for email policy and link comparisons.
- dnspython reads public SPF and DMARC TXT records.
- beautifulsoup4 reads visible anchor text and the href in pasted HTML.

I can retrain with `python scripts/train_sms_model.py`. It checks the UCI download fingerprint, removes duplicate normalized texts, and adds 24 fictional Indian examples to training only. I compared TF-IDF logistic regression and multinomial Naive Bayes on a validation split. Naive Bayes won. On a separate set of 771 held-out messages, accuracy was 98.31%, spam precision was 100.00% and recall was 86.02%. The saved model is 172,766 bytes. Those numbers describe that split and do not measure performance on new Indian messages. [UCI SMS Spam Collection, data citation and CC BY 4.0 terms](https://doi.org/10.24432/C5CC84)

## How to give feedback

After a check, **Was this correct?** lets me choose Yes for the Google Form or No for GitHub Issues. **Copy Result** copies the score, band and reasons. I share a made-up example if a check looks wrong. I leave out private messages, real numbers and credentials.

Google Form: `[GOOGLE_FORM_URL]`  
GitHub Issues: `[GITHUB_ISSUES_URL]`

I set both HTTPS links in `settings.json` before publishing, then rebuild the Windows copies. Until I add them the buttons show a thank-you message.

## Things that are not perfect yet

The brand and phrase lists are short. A real notice can score high and wording outside the lists can slip through. Some older sender rules compare the last two labels, which can group unrelated sites on suffixes such as `.co.uk`. The phone list is a small historical snapshot and numbers can change hands. Short codes have no carrier lookup. WHOIS can hide dates and some shorteners refuse HEAD requests. I cannot authenticate a sender from a pasted address. Local history previews and blocklists can still contain private details.
