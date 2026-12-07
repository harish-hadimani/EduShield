Adaptive Honeypot System

This is an educational Flask application with a sign-in page and a monitoring dashboard. Failed sign-in events are recorded for local monitoring; submitted passwords are never stored or exported.

Quick start

1. Create a virtual environment and install deps:

```bash
python -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
```

2. Initialize the DB and run the app:

```bash
python honeypot.py
# or to explicitly init DB
# curl http://127.0.0.1:8000/init-db
```

3. Visit the login page: http://127.0.0.1:5000/

4. Sign in with a configured account to open the dashboard:
   - Demo accounts: `admin` / `admin123` or `realuser` / `realpass`.
   - Override demo passwords with `USER_ADMIN_PASS` and `USER_REALUSER_PASS`.
   - Set `FLASK_SECRET_KEY` to a stable, private value to preserve sessions across restarts.

Security & Ethics

- The dashboard stores failed-attempt metadata (timestamp, username, source IP, location, and status), not passwords.
- The dashboard and student profile require a successful sign-in; the old trusted-device cookie no longer grants access.
- Student details are read from a local `attempts.db`; database files are ignored by Git because they may contain personal information. Supply an authorized local copy to use the student profile.
- Do not deploy this on public infrastructure without legal review.

Features implemented

- Realistic login UI using Bootstrap.
- Failed sign-in metadata is persisted in SQLite and summarized in the dashboard by source IP and username.
- The sign-in page reports repeated failures; the dashboard provides CSV export and a clear-activity action.
- API and CSV output omit submitted passwords.
