# Phishing Checker v1.0 on the web

I use the same Python checker for all four web routes. Each successful POST returns score, band, reasons and an info list. The server can query WHOIS and DNS, refresh the indicator cache and ask known shorteners for redirect headers. It never loads the destination page or saves a submission.

## Run locally

From the project root, with the project venv active, run these commands.

```powershell
python -m pip install -r web/requirements-web.txt
python web/app.py
```

Open [the local checker](http://127.0.0.1:8000). Paste a fake example, select Check and read the next step. To stop the server, press Ctrl+C.

To try a phone on the same trusted Wi-Fi, start the app with `python -m uvicorn web.app:app --host 0.0.0.0 --port 8000 --no-access-log` and open the PC's local address on port 8000. On plain HTTP, the phone may require its own Paste menu.

## Feedback and history

Before sharing, replace `[GOOGLE_FORM_URL]` and `[GITHUB_ISSUES_URL]` in the project’s `settings.json` with the two HTTPS links. The web footer and desktop feedback buttons use the same settings. Yes opens the form and No opens Issues. If only one is set, both buttons use it. A vote sends no input or score to either site.

The browser keeps up to 50 checks and shows the latest 10. A preview is at most 60 characters. Email and SMS previews use the sender. Short chat previews leave out the last word. Clear history removes the saved checks from that browser.

Add and Remove in the phone tab use this browser's local storage. The backend receives only the number currently being checked and its local match flag. The server keeps feed indicators in SQLite. I set `PHISHING_CHECKER_DATA` to choose a writable cache directory or `PHISHING_CHECKER_OFFLINE=1` to disable network lookups.

## Deploy on Render

1. When I am ready to share, I push the v1.0 project to the branch I want to deploy.
2. In Render, I create a **Web Service**, connect that branch, and choose **Python 3** and the **Free** instance type. I use the project root, the folder containing both `core` and `web`.
3. I set the build command to `python -m pip install -r web/requirements-web.txt`.
4. I set the start command to `python -m uvicorn web.app:app --host 0.0.0.0 --port $PORT --no-access-log`.
5. I deploy, open the assigned HTTPS address, and try all four tabs on my phone. The first request can take longer after a free service has been idle. [Render FastAPI guide](https://render.com/docs/deploy-fastapi) · [Free service limits](https://render.com/docs/free)

I include `models/sms_spam_model.pkl` and `data/spam_numbers.db` in the source deployment. I use one worker because each process loads its own scikit-learn and SciPy runtime. The model is small, but the scientific libraries increase install time, memory use and cold starts. Free service storage is temporary, so the feed cache may have to reload after a restart. I still need to measure startup and memory on Render. I keep training out of the server startup command.
