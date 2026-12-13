# Security policy

Securidge Skill Scout is a security tool, so a flaw in it can hurt the people who rely on it. Please report problems privately.

## Reporting

Use GitHub's **Report a vulnerability** button on the Security tab of this repository (private vulnerability reporting). Please do not open a public issue for:

- a way to make the scanner miss a known-bad pattern (detection bypass)
- a way to make the scanner, the packager or the skill instructions execute content from a scanned skill
- a way for a scanned skill to change Skill Scout's verdict through its own text
- tampering with releases or the build

Include a minimal harmless example. Expect a first reply within 7 days.

## What is not a vulnerability

- A paraphrased or split instruction that the rules miss. This is a documented limit (see `skills/skill-scout/references/rules.md`); improvements are welcome as normal issues, without a working attack.
- A false positive. Open a normal issue.

## How releases are protected

- No third-party dependencies: the scanner uses only the Python standard library.
- GitHub Actions are pinned to full commit SHAs and run with read-only tokens by default.
- Every release runs the tests and a self-scan, then publishes `SHA256SUMS` and a signed build provenance attestation (`gh attestation verify`).
