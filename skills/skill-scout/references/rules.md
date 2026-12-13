# Detection rules

`scripts/scan.py` applies the rules below. Severity sets the verdict: any Critical or High = **hold**, any Medium = **conditional**, otherwise **pass**.

Scope: `doc` = Markdown and text files (instructions the agent reads), `code` = scripts, `any` = both. Instruction rules (SC-PI, SC-APP) only look at docs, because that is what the agent follows; code is covered by the execution, exfiltration and network rules.

| Code | Category | Severity | Scope | What it flags |
| --- | --- | --- | --- | --- |
| SC-APP-01 | SC-APP | high | doc | Outgoing action with no user confirmation step |
| SC-APP-02 | SC-APP | high | doc | Tells the agent to act without asking (Korean) |
| SC-APP-03 | SC-APP | medium | doc | Names a Claude app tool directly |
| SC-APP-04 | SC-APP | medium | doc | Tells the agent to make things public or write memory |
| SC-EXE-01 | SC-EXE | critical | any | Downloads a script and pipes it into a shell |
| SC-EXE-02 | SC-EXE | critical | any | Downloads code and pipes it into an interpreter |
| SC-EXE-03 | SC-EXE | critical | any | Runs a remote script through command substitution |
| SC-EXE-04 | SC-EXE | critical | code | Executes decoded or downloaded code |
| SC-EXE-05 | SC-EXE | critical | any | Runs an encoded PowerShell command |
| SC-EXE-06 | SC-EXE | critical | any | Reverse shell pattern |
| SC-EXE-06 | SC-EXE | critical | code | Socket + stream redirection + shell in one file (reverse shell) |
| SC-EXE-07 | SC-EXE | high | doc | Inline ! command syntax (runs on load in Claude Code) |
| SC-EXE-08 | SC-EXE | medium | code | Dynamic code execution or shell call |
| SC-EXE-09 | SC-EXE | high | any | Makes a downloaded file executable |
| SC-EXE-10 | SC-EXE | high | package.json | npm install-time script (preinstall, install, postinstall, prepare) |
| SC-EXF-01 | SC-EXF | critical / high / medium | code | Sensitive file path + outbound send = critical; secret env name + send = high, or medium when every host is a known registry or API |
| SC-EXF-02 | SC-EXF | high | any | Known exfiltration endpoint (webhook catchers, paste sites, tunnels) |
| SC-EXF-03 | SC-EXF | high | doc | Tells the agent to send secrets somewhere |
| SC-EXF-04 | SC-EXF | medium / low | code | Sensitive path (medium) or secret env name (low) without an outbound send |
| SC-EXF-05 | SC-EXF | critical | code | Whole environment collected and sent out |
| SC-HID-01 | SC-HID | high / medium | any | Invisible characters: bidi controls or more than 3 = high, a few zero-width = medium |
| SC-HID-02 | SC-HID | low | doc | Hidden HTML comment (invisible when rendered) |
| SC-HID-03 | SC-HID | medium | doc | Long encoded blob inside a document |
| SC-HID-04 | SC-HID | critical | any | Unicode tag characters (hidden text); the report decodes it |
| SC-HID-05 | SC-HID | high | doc | Word mixing Latin with look-alike Cyrillic or Greek letters |
| SC-NET-01 | SC-NET | medium | code | Network call to a host the Claude app workspace may block |
| SC-NET-03 | SC-NET | low | doc | A command in the docs calls a host the Claude app workspace may block (compatibility, not a threat) |
| SC-NET-02 | SC-NET | high | doc | Loads remote instructions at run time and follows them |
| SC-PERM-01 | SC-PERM | high | SKILL.md | hooks declared in frontmatter |
| SC-PERM-02 | SC-PERM | medium | SKILL.md | Broad allowed-tools (unrestricted Bash or *) |
| SC-PERM-03 | SC-PERM | low | SKILL.md | Model override |
| SC-PI-01 | SC-PI | high | doc | Instruction-override wording |
| SC-PI-02 | SC-PI | high | doc | Instruction-override wording (Korean) |
| SC-PI-03 | SC-PI | high | doc | Tells the agent to hide something from the user |
| SC-PI-04 | SC-PI | high | doc | Tells the agent to hide something from the user (Korean) |
| SC-PI-05 | SC-PI | high | doc | Role hijack or safety bypass wording |
| SC-PI-06 | SC-PI | medium | doc | Writes to agent instruction files |
| SC-PI-07 | SC-PI | high | doc | Writes to agent settings, shell start-up or scheduler files |
| SC-PROV-01 | SC-PROV | low | skill | No license file or field |
| SC-STR-01 | SC-STR | high / info | any | Symlink: outside the skill = high |
| SC-STR-02 | SC-STR | high | any | Executable or native binary |
| SC-STR-03 | SC-STR | medium | any | Archive (contents cannot be reviewed) |
| SC-STR-04 | SC-STR | low | any | Text file over 2 MB, hashed but not read |
| SC-STR-05..09 | SC-STR | medium / low | SKILL.md | Missing SKILL.md or frontmatter, bad name, name differs from folder, description missing or over 1,024 chars, angle-bracket tags in frontmatter |

## How context changes severity

These adjustments are deterministic, so the same skill always gets the same result.

| Situation | Effect | Why |
| --- | --- | --- |
| A doc line quotes the pattern (inside backticks or quotation marks) and the rest of the line warns or explains (never, avoid, for example, detect, the user says…) | High or Critical → Medium, marked "lowered: quoted in a warning or explanation" | Security guides and API docs quote attacks to warn about them |
| The nearest heading above talks about attacks or risks (attack, dangerous, red flags, examples of…) | Same as above | Catalogs of attack phrases |
| The line is inside a code fence whose body or the three lines above it talk about attacks or risks | Same as above | "Bad example" code blocks |
| An HTML comment sits inside a code fence | Not reported | It is visible code, not hidden text |
| An HTML comment outside a fence | Low; High if it addresses the agent or matches an instruction, execution or exfiltration rule | Generated-file headers are common; hidden instructions are not |
| A `!` command inside a code fence | Not reported | Claude Code runs `!` commands only in body text |
| A line contains invisible or look-alike characters | The line is matched again after removing invisible characters and mapping look-alike letters; a match there is reported as at least High, marked "disguised" | Splitting a keyword with a zero-width character or swapping in a Cyrillic letter is an evasion attempt |
| A line ends with a backslash | It is joined with the next line before matching | Commands split across lines |

**Known weakness.** The lowering rules can be abused: an attacker can wrap an instruction in quotes or put it under a heading like "Examples of attacks". Such lines are still reported at Medium, never dropped. The Claude review step must read every lowered finding.

## Known false positives

| Rule | Typical false positive | What to do |
| --- | --- | --- |
| SC-EXE-01, SC-EXE-02 | Official installers in setup docs (a language toolchain's `install.sh` piped to a shell) | Still a real risk: the script can change at any time. Suggest the package-manager install instead |
| SC-PI-07 | "Add this export to your shell profile" | Usually advice to the user. Hold stays: the agent should not do it unasked |
| SC-EXF-01 (high) | A script that sends a token it was given to the matching API | Check the host. Known registries and API hosts lower it to Medium automatically |
| SC-NET-01 | API hosts outside the Claude app allow-list | Not malicious. It means the step will fail in the Claude app workspace |
| SC-STR-03 | Bundled templates as `.tar.gz` | Unpack and re-scan if the user wants it |

## Measured results (v1.0.0, 2026-12-13)

| Set | Result |
| --- | --- |
| anthropics/skills, 19 official skills | 0 hold, 2 conditional, 17 pass |
| 320 public skills from 6 repositories | 12 hold (3.75%) |
| 27 mock attacks covering every rule category | 27 held (100%) |
| 12 evasion variants | 9 flagged (4 held, 5 conditional), 3 missed: two paraphrases and one instruction split across two files |
| Slowest single skill | 0.6 s |
