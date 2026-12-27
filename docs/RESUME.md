# Putting it on a resume

Only claim what's true today. Fill in the [brackets] with your own numbers.

## Now (after you've run it and done exercises A-C in LEARN.md)
**Icebox: AI-Backed Honeypot** | Python, SQLite, JavaScript, Claude API
- Built a simulated Linux server with AI-assisted development that logs attacker commands and tags them with MITRE ATT&CK techniques
- Designed a safe-by-default architecture: no attacker input is executed, and AI spending is capped before each request
- Built a training mode with three difficulty tiers and graded, objective-based missions on top of the MITRE ATT&CK labels
- Extended the detection rules and decoy files, checked by an automated test suite

## After the fool test (phase 3)
- Ran a [N]-person blind test comparing scripted and LLM-generated responses; [X]% judged the AI version real vs [Y]% for scripts

## After going live (phase 5)
- Deployed an isolated honeypot that captured [N] real intrusion attempts in [N] weeks; [top technique] was the most common

Don't write "captured real attacks" until it has. Interviewers will ask.

## 30-second version for interviews
"I built a fake server that tricks hackers into thinking they broke in. Nothing they type actually runs. Common commands get scripted answers, and the weird ones go to an AI model with a hard spending cap. Every move gets tagged with the technique codes security teams use. I built it with Claude, and the part I worked on most was [your part]."

## Make it stronger
- Put it on GitHub with a screenshot. Check that `.env` isn't in it.
- Add it to your portfolio site with a link to the demo.
- Write one page on what gave the fake away and how you fixed it.
