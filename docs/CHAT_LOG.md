# Build log: Jack and Claude

What was asked, what was decided and who did what. Add to it each session.
(Attack logs are separate. Those are in `data/honeypot.db`.)

## 26 Dec 2026, session 1
**Tool:** Claude Opus 5.6 in the Claude app.

**Jack asked:**
1. "what are some cool projects i can do in my downtime that relate to opus 5.6, and to the classes i have been doing recently"
2. "something else besides those. something cool"
3. "yes do that. set up al lthe files, the chat logs, the project organization, the API, and evrything."

**Decided**
- Project: an AI honeypot, starting with a practice version that isn't on the internet (Claude suggested, Jack chose).
- Scripts answer common commands and Opus answers the rest, for cost and consistency (Claude's design).
- $1.00 spending cap, Opus off by default (Claude's default, Jack can change it).
- The fake business is an ice rink (Claude's idea, Jack can change it).

**Claude did:** wrote all the code, tests and docs in this first version.
**Jack did:** picked the project and set the goals. His code and tests start next session.
**Checked:** automatic tests pass, and a full attack was played on the page in a browser. The Opus connection was tested against a stand-in, not the real API.

## 27 Dec 2026, session 2
**Jack asked:** put it on GitHub, make it more advanced with difficulty levels — some with fewer hints, some explaining what each command does and why — as a deliverable.

**Decided**
- Three mission tiers: Recruit (fully explained), Operator (hints on request), Ghost (no hints, graded). One Ghost mission is a stealth run you fail by tripping the "Do damage" stage.
- Missions are data in `web/levels.json` so they're easy to add to.

**Claude did:** wrote `web/levels.json`, rebuilt the page with a mission picker, live objective tracking and end-of-mission grading, added a levels test, MIT license, GitHub docs.
**Jack did:** set the direction (tiers, hint levels, deliverable). Will push to GitHub and keep adding missions.
**Checked:** 15 tests pass; played a recruit mission to completion and the Ghost stealth mission to a clean pass in a real browser, desktop and mobile.

## Next session
- Jack:
- Claude:
- What broke and how we fixed it:
