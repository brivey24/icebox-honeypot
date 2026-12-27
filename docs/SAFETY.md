# Safety rules

## Now (practice version)
- It listens on 127.0.0.1, which means only your computer can reach it. Don't change that.
- Never type a real password into it. Every guess is saved.
- Never commit `.env`. If your key ever leaks, delete it in the Claude Console right away.

## Before it ever goes on the internet
This version is NOT ready for that. All of these come first:
- [ ] A separate rented cloud server with nothing else on it. Never West Point's network, a government computer or your laptop.
- [ ] Read the cloud company's rules on honeypots, and get their OK if the rules are unclear.
- [ ] Ask whether you need approval as a cadet to run this. A Cyber instructor is a good first stop.
- [ ] Block the server from starting connections to anything except the Claude API, so it can't be used to attack others.
- [ ] Put the dashboard behind a login, separate from the bait.
- [ ] Set a monthly spending limit in the Claude Console as a second cap.
- [ ] Decide how long to keep attackers' IP addresses, and don't publish full ones.
- [ ] Check Anthropic's usage policy for this use.
- [ ] Never strike back at an attacker. That's illegal, even if they hit you first.
