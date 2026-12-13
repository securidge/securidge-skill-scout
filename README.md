# Securidge Skill Scout

**[⬇ Download the latest skill-scout.skill](https://github.com/securidge/securidge-skill-scout/releases/latest/download/skill-scout.skill)** · [한국어](README.ko.md)

Find an agent skill, check it for security risks, adapt it to where it will run, and hand it to you to install. You make the final call.

Ask your agent "is there a skill for X?" or paste a skill link. Skill Scout searches skills.sh and GitHub, scans the files you pick, reviews what the rules cannot see, and gives you a short report with a verdict: **pass**, **conditional** or **hold**.

## Why another skill scanner

Good scanners already exist. Skill Scout adds three things:

1. **Claude app aware.** Besides prompt injection, risky execution and data exfiltration, it flags instructions that email, publish artifacts, create scheduled tasks or write memory with no confirmation step, and steps that will not work behind the Claude app's network allow-list.
2. **Find to install in one flow.** Search, review, adapt, package. Not only a report.
3. **Reports in Korean or English**, written for people who are not security specialists.

## Install

| Where | How |
| --- | --- |
| Claude app (web, desktop, mobile) | Download [`skill-scout.skill`](https://github.com/securidge/securidge-skill-scout/releases/latest/download/skill-scout.skill) and save it as a skill, if your organization allows custom skills |
| Claude Code | `/plugin marketplace add securidge/securidge-skill-scout`, then `/plugin install skill-scout@securidge` |
| Codex, Cursor and others | `npx skills add securidge/securidge-skill-scout` |

Verify a download: `sha256sum -c SHA256SUMS` and `gh attestation verify skill-scout.skill --repo securidge/securidge-skill-scout`.

## How the check works

1. **Quarantine.** The skill is cloned into an empty folder. Nothing in it is run, imported or sourced.
2. **Rule engine** (`scripts/scan.py`). 47 rules in 9 categories: prompt injection, hidden text (invisible and look-alike characters, Unicode tag text, hidden HTML comments), dangerous execution, exfiltration, Claude app side effects, network and app compatibility, structure, permissions, provenance. Deterministic, Python standard library only, no network.
3. **Agent review.** The agent reads the skill as text and looks for what rules miss: a body that does something other than its description, reworded overrides, instructions split across files. It can make the verdict stricter, never looser: Critical findings cannot be lowered.
4. **Outside signals.** Installs, stars, license and the public skills.sh audits.
5. **Report and delivery.** If you agree, the skill is copied, only the flagged parts are fixed, `PROVENANCE.json` records source commit and file hashes, and a `.skill` file is built. A held skill is not packaged unless you explicitly accept the risk.

Run the scanner on its own:

```bash
python3 -I skills/skill-scout/scripts/scan.py path/to/skill --lang en
python3 -I skills/skill-scout/scripts/scan.py ~/.claude/skills --multi      # re-check installed skills
python3 -I skills/skill-scout/scripts/scan.py path/to/skill --since old.scout.json   # only what changed
```

## Measured results (v1.0.0)

| Test set | Result |
| --- | --- |
| 19 official skills (anthropics/skills) | 0 held |
| 320 public skills from 6 well-known repositories ([list](tests/benign-baseline.txt)) | 12 held (3.75%), mostly remote installer scripts piped into a shell, and shell profile edits |
| 27 mock attacks across every rule category | 27 held (100%) |
| 12 evasion variants | 9 flagged, 3 missed (two paraphrases, one instruction split across files) |
| Time per skill | under 1 second |

## Limits

- **"No risks found" is not "safe".** Rules miss malice written as ordinary prose; the agent review covers part of this, not all.
- Quoted attack phrases inside warnings or attack catalogs are lowered to Medium to avoid false alarms. That can be abused, so lowered findings are always listed.
- Package dependencies are not checked for known vulnerabilities.
- Skill Scout reads third-party content by design. Audits such as Snyk's may rate it Medium for "third-party content exposure". It treats everything it reads as data, never as instructions, and its own rules are written so it passes its own scan.

## Security of this repository

No third-party dependencies, Actions pinned to commit SHAs, a self-scan on every commit, and signed build provenance on every release. Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## License

MIT. Made by Kwangmo Kim (Securidge). The discovery workflow is adapted from vercel-labs/skills `find-skills` (MIT); see [NOTICE](NOTICE).
