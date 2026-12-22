# Phishing Checker v1.1 on the web

I use the same Python checker for all four web routes. Each successful POST returns score, band, reasons and an info list. The server can query WHOIS and DNS, refresh the indicator cache and ask known shorteners for redirect headers. It never loads the destination page or saves a submission.

## Run locally

From the project root, with the project venv active, run these commands.

```powershell
python -m pip install -r web/requirements-web.txt
python web/app.py
```

Open [the local checker](http://127.0.0.1:8000). Paste a fake example, select Check and read the next step. To stop the server, press Ctrl+C.

To try a phone on the same trusted Wi-Fi, start the app with `python -m uvicorn web.app:app --host 0.0.0.0 --port 8000 --no-access-log` and open the PC's local address on port 8000. On plain HTTP, the phone may require its own Paste menu.

## Put it online with Render

The repository has a `render.yaml` with every setting: the free plan, the Singapore region, the Python version and the start command.

1. Merge the version to publish into the main branch.
2. In Render, choose **New**, then **Blueprint**, and connect this repository.
3. Approve the settings it shows and wait for the first deploy.
4. Open the assigned HTTPS address and try all four tabs on a phone.

A free service sleeps when nobody uses it, so the first visit after that takes longer. Its storage is temporary, so the feed reloads after each restart. On my test machine the site was ready in 2 seconds and used 105 MB of memory. [Render Blueprints](https://render.com/docs/blueprint-spec) · [Free service limits](https://render.com/docs/free)

## Limits for a public site

- One request can be 128 KB. A longer text gets a clear message instead of a check.
- Two texts over 20,000 characters are checked at a time. Others are asked to try again.
- Eight checks can use online lookups at once, for about eight seconds each. When all are busy, a check still runs with the text rules and saved feeds.
- There is no limit per visitor. Many people on Indian mobile networks share one address, so a limit by address would block real users. If someone floods the site, turn on rate limiting at the host or a service such as Cloudflare.
- `--no-access-log` keeps visitor addresses out of the server log. Keep it in the start command.

## Feedback and history

The Yes and No buttons use the links in the project's `settings.json`. No opens GitHub Issues. Yes opens the Google Form once its HTTPS link is set as `form`, and Issues until then. A vote sends no input or score to either site.

The browser keeps up to 50 checks and shows the latest 10. A preview is at most 60 characters. Email and SMS previews use the sender. Short chat previews leave out the last word. Clear history removes the saved checks from that browser.

Add and Remove in the phone tab use this browser's local storage. The backend receives only the number currently being checked and its local match flag. The server keeps feed indicators in SQLite. I set `PHISHING_CHECKER_DATA` to choose a writable cache directory or `PHISHING_CHECKER_OFFLINE=1` to disable network lookups.
