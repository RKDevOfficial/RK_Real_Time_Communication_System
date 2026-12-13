# RK Real-Time Communication System

A local-first messaging workspace built with Python, FastAPI, WebSockets, SQLite and vanilla HTML/CSS/JavaScript.

## Setup on Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
.\.venv\Scripts\python.exe app.py
```

Visit http://127.0.0.1:5020. Register two accounts (minimum eight-character password) using a regular browser window and a private window or separate browser profiles. Start a private chat with the other user or a group with registered users. Send messages, open the other chat, and verify read receipts. Attach a non-sensitive file of up to 5 MiB. The directory `data/` is created locally and ignored by Git.

## Architecture

REST endpoints handle validated actions; WebSocket events notify clients to fetch updated data. SQLite stores password hashes (PBKDF2), hashed session tokens, room membership, messages, read cursors and attachments. Private rooms are unique per pair. Group membership is fixed at creation. Read means the other member(s) have opened the conversation while visible; it is not proof of human attention. Online means an authenticated WebSocket connection exists; presence is displayed when opening the user selector.

## Tests

`python -m pytest tests -q`

## Scope and security

Runs on loopback by default. Trusted local development only; not ready for public hosting. No end-to-end encryption, TLS, rate limits, abuse moderation, attachment malware scanning, account recovery, message deletion or group membership editing. Attachments are downloadable only by room members, but recipients must treat unknown files as untrusted. SQLite stores plaintext message content on disk. Use fictional data for demos. For production, add HTTPS, secure cookies, rate limits, storage quotas, moderation, backups and a shared WebSocket broker for multiple workers. Do not expose this development server to the public internet. Data is not automatically deleted.

Developed for the RK professional projects series — Project 20.
