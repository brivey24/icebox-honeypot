# Icebox: an AI-backed honeypot

A fake Linux server that lets an attacker "break in," answers their commands, and records everything.
Common commands get scripted replies. Unusual ones can go to Claude Opus 5.6, under a hard spending cap.
Each command is labeled with MITRE ATT&CK techniques, and every session can be replayed.

It's also a training game. You play the attacker across missions at three difficulty tiers:
- **Recruit** — fully guided; every command is explained (what it does and why).
- **Operator** — you get the mission and the goal; reveal one hint at a time.
- **Ghost** — mission only, no hints, graded when you log out (one mission is a stealth run you can fail by tripping the alarm).

Missions live in `web/levels.json`, so you can add your own.

**Status:** practice version. It only answers your own computer. The data so far is me attacking my own fake server, not real attackers.

Built by Jack Ivey with Claude (Anthropic). See `docs/CHAT_LOG.md` for who did what.

## Run it
You need Python 3.11 or newer.

    python run.py

Open http://localhost:8000. Press Ctrl+C in the terminal to stop.
(On a Mac you may need to type `python3`.)

Run the tests:

    python -m unittest discover tests -v

## Turn on Opus
1. `pip install -r requirements.txt`
2. Make your key file. Windows: `copy env.example .env`   Mac/Linux: `cp env.example .env`
3. Open `.env` and paste your key after the `=`.
4. In `settings.toml`, change `enabled = false` to `enabled = true`.
5. Restart, break in, and type something with no script, like `docker ps`.

The page shows what you've spent. The default cap is $1.00.

## What's in here

| Path | What it is |
|---|---|
| `run.py` | Start button |
| `settings.toml` | Port, Opus on/off, spending cap |
| `honeypot/shell.py` | The fake computer |
| `honeypot/brain.py` | The Opus connection and spending cap |
| `honeypot/classify.py` | Labels each command |
| `honeypot/store.py` | Saves evidence in SQLite |
| `honeypot/server.py` | Connects the page to everything above |
| `web/` | The page, plus the data you can edit: `world.json` (fake files), `rules.json` (labels), `levels.json` (missions), `samples.json` |
| `data/honeypot.db` | Attack logs. Created on first run, never uploaded to GitHub |
| `tests/` | 14 automatic checks |
| `docs/` | Learning guide, safety rules, plan, chat log, resume notes |
| `LICENSE` | MIT — you own it, others may reuse it with credit |

## Put it on GitHub
See `docs/GITHUB.md` for the exact commands. The short version: a `.gitignore` already keeps your `.env` key and the attack database out of the repo, so nothing secret gets uploaded.

## Screenshots to add
Drop two PNGs in a `screenshots/` folder and they'll show here:
- the mission picker mid-attack, with the map and the stages lit up
- an incident report

World map: Natural Earth (public domain).
