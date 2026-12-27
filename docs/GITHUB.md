# Putting Icebox on GitHub

Do this from the project folder (the one with `run.py`), in Anaconda Prompt or a terminal.
The `.gitignore` already blocks your `.env` key and the `data/` attack logs, so nothing secret is uploaded. Double-check before your first push by running `git status` and making sure `.env` is NOT listed.

## One time: tell git who you are
Use the email you'll use on GitHub (or your GitHub no-reply address):

    git config --global user.name "Ben Ivey"
    git config --global user.email "you@example.com"

## Easiest way: the GitHub CLI
If you have the `gh` command (https://cli.github.com):

    gh auth login
    gh repo create icebox-honeypot --public --source . --remote origin --push

That makes the repo and pushes in one step. Use `--private` instead of `--public` if you'd rather keep it hidden for now.

## Manual way
1. On github.com, click **New repository**, name it `icebox-honeypot`, and DON'T add a README or license (you already have them). Click **Create**.
2. Back in your terminal:

       git push -u origin main

   If git doesn't know the remote yet, copy the two `git remote add ...` / `git push ...` lines GitHub shows you on the new repo page.

## After it's up
- Add a screenshot: put a PNG in a `screenshots/` folder, then `git add`, `git commit -m "add screenshot"`, `git push`.
- Every later change is the same three commands: `git add -A`, `git commit -m "what changed"`, `git push`.
- Put the repo link on your portfolio site and resume.

## If you ever leak your key
If `.env` gets pushed by accident, delete the key in the Claude Console immediately and make a new one. Git remembers history, so the old key must be treated as burned.
