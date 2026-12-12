# SafeSignal

A cyber safety awareness web app for students and senior citizens.

## Run locally

Requires Python 3.10 or later.

1. Create and activate a virtual environment.
2. Install dependencies: pip install -r requirements.txt
3. Start the server: python app.py
4. Open http://127.0.0.1:5000.

Flask creates safesignal.sqlite3 and a persistent local .secret_key on first run. Both are excluded from Git. For deployment, set the SECRET_KEY environment variable to a strong secret and use a production WSGI server.

## Pages

Home, Dashboard, Learn (25 scam guides), Scam Simulator (40 practice messages), Safety Tips, Quiz, Help Centre, and About.

## Persistence

An anonymous browser session identifies a user record. SQLite stores profile selection, learning content, completed lessons, and quiz scores. Forms include a session-bound CSRF token. No account registration, external reporting, or cloud synchronization is implemented.
