# API Security & SOC 2 Audit — Claude Skill

A four-phase security audit skill for [Claude Code](https://claude.ai/code) covering OWASP Top 10 vulnerabilities and SOC 2 CC6/CC7/CC8 controls. Architecture-agnostic — works with any stack or framework.

**Score: 96/100** against the [Superpowers writing-skills](https://github.com/obra/superpowers) spec.

---

## What It Covers

| Area | Detail |
|------|--------|
| Injection | SQL, NoSQL (MongoDB operator injection), shell, template, ReDoS |
| Broken auth | JWT (`alg:none`, algorithm confusion, secret entropy), cookie flags, session fixation |
| IDOR + mass assignment | Ownership check patterns, allow-list updates |
| SSRF | Domain allow-list, private IP blocking, redirect validation |
| Cryptography | bcrypt vs MD5, `crypto.randomBytes` vs `Math.random()`, constant-time comparison |
| File uploads | MIME + magic bytes, path traversal, zip bombs |
| SOC 2 | CC6 (access), CC7 (monitoring), CC8 (change management) audit checklist |
| E2E tests | 9 Playwright security probes — auth bypass, role escalation, IDOR, injection |

**Stacks covered:** Node.js, Python, Ruby, Java, Go, PHP — with stack-specific injection patterns, auth libraries, validation libraries, and rate limiting tools.

---

## Files

```
SKILL.md           — Overview, phase selector flowchart, enforcement rules, output formats
checklist.md       — Phase 1 (architecture) + Phase 2 (full code audit with code examples)
testing.md         — Phase 3 (API attack tests) + Phase 4 (SOC 2) + Playwright E2E suite
stack-reference.md — Injection risks, auth patterns, crypto, rate limiting, linting per stack
```

---

## Install

Copy the skill folder to your Claude Code skills directory:

```bash
# Claude Code (default location)
cp -r api-security-soc2-audit ~/.claude/skills/

# Or clone directly
git clone https://github.com/YOUR_USERNAME/api-security-soc2-audit ~/.claude/skills/api-security-soc2-audit
```

Then invoke in any Claude Code session:

```
/skill api-security-soc2-audit
```

---

## Usage

Claude loads `SKILL.md` automatically when the skill is active. Reference files are loaded on demand per phase.

| Task | Phase |
|------|-------|
| Designing a new feature | Phase 1 — Architecture (`checklist.md`) |
| Writing or reviewing code | Phase 2 — Code Audit (`checklist.md`) |
| New or modified endpoint | Phase 3 — API Testing (`testing.md`) |
| Before PR merge | Phase 2 + 3 + 4 |
| Full security review | All phases + E2E tests |

---

## Enforcement

These conditions block progression — non-negotiable regardless of stack:

- CRITICAL vulnerability found → **BLOCK**
- Input validation missing → **FAIL**
- Auth missing on any route → **FAIL**
- Secret hardcoded in source → **FAIL**

---

## License

MIT
