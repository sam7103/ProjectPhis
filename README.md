# Beginner-friendly AI Phishing Link Detector

This Python command-line app checks URL text for phishing warning signs. It does not open or visit links. It can optionally run a small Flask web page.

## Setup

1. Create and activate a virtual environment.
2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

3. Put your Google Safe Browsing API key in `.env`:

   ```text
   GOOGLE_SAFE_BROWSING_API_KEY=your_key_here
   ```

4. Run the CLI:

   ```bash
   python -m app.main
   ```

## File guide

- `app/config.py`: weights and check lists.
- `app/extractor.py`: extracts links from text.
- `app/rules.py`: rule-based URL checks.
- `app/api_checker.py`: Google Safe Browsing request and friendly errors.
- `app/domain_info.py`: optional WHOIS age and SSL checks.
- `app/scorer.py`: combines signals and produces the 0-100 score.
- `app/database.py`: local SQLite history and reports; only URL hashes are stored.
- `app/ui.py`: CLI output helpers.
- `app/main.py`: CLI menu and scan flow.
- `app/web.py`: optional Flask web interface.

## Run the web page

```bash
python -m app.web
```

Open `http://127.0.0.1:5000`.

## Privacy and safety

The database stores SHA-256 hashes rather than full URLs. WHOIS and API integrations depend on third-party services and may fail or be unavailable. Rule/API/domain signals are indications, not proof. The app never automatically opens or downloads scanned links.
