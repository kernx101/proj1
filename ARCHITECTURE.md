# SafeSignal technology architecture

## Overview

SafeSignal is a server-rendered web application built with Python and Flask. Flask serves pages and handles profile updates, lesson completion, simulator submissions, quiz scoring, and dashboard summaries. SQLite stores application content and per-browser learning progress.

## Stack

- Application logic and HTTP: Python 3 with Flask.
- HTML rendering: Jinja templates in templates/.
- Styling: Responsive CSS in static/style.css; no frontend framework or build step.
- Database: SQLite in safesignal.sqlite3, initialized and seeded by app.py.
- Session: Flask signed cookie with a persistent local secret key. Production deployments should provide SECRET_KEY as an environment variable.
- Forms: Standard HTML POST forms with session-bound CSRF tokens.

## Pages

The Flask routes render a shared page template for Home, Dashboard, Learn, Scam Simulator, Safety Tips, Quiz, Help Centre, and About. Navigation is shared in the base template.

## Data model

- users: anonymous browser session key and selected student/senior profile.
- learning_content: scam education guides and safer actions.
- quiz_questions: multiple choice questions and explanations.
- progress: completed lessons, unique per user and lesson.
- quiz_scores: quiz attempts and scores.

## Request and persistence flow

A signed session cookie maps a browser to an anonymous user row. Profile, lesson, simulator, and quiz forms send POST requests to Flask. Flask validates inputs and the session-bound CSRF token. SQLite stores durable progress and score records; dashboard queries summarize those records. The simulator contains 40 fictional practice messages across scam and legitimate-message patterns; it does not collect personal data.

## Current boundaries

There is no account registration, password storage, cloud synchronization, analytics, or external report submission. User records are associated with a browser session rather than an authenticated identity. Help Centre directs people to locate official reporting services for their country. Content is seeded in application source and can be maintained there.
