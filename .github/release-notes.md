**Download:** `skill-scout.skill` (Claude app: save it as a skill) · `SHA256SUMS`

Verify the file came from this repository's build:

```bash
sha256sum -c SHA256SUMS
gh attestation verify skill-scout.skill --repo securidge/securidge-skill-scout
```

Claude Code: `/plugin marketplace add securidge/securidge-skill-scout`
Other agents: `npx skills add securidge/securidge-skill-scout`
