# Stack-Specific Security Reference

Use this file when Phase 2 or Phase 3 findings need to be mapped to your specific stack.
The 4 phases and enforcement rules in SKILL.md apply regardless of stack.

---

## Injection Risk by Stack

| Stack | SQL injection pattern | NoSQL injection pattern | Shell injection risk |
|-------|----------------------|------------------------|----------------------|
| Node + PostgreSQL (`pg`) | String concat in `db.query()` | N/A | Shell execution helpers called with user input |
| Node + MySQL (`mysql2`) | String concat in `connection.query()` | N/A | Same |
| Node + MongoDB (Mongoose) | N/A | `{ ...req.body }` in `.findOne()` / `.find()` | Same |
| Python + PostgreSQL (`psycopg2`) | f-string / `%` in `cursor.execute()` | N/A | `subprocess.run(shell=True)` with user input |
| Python + Django ORM | `.raw()` + f-string, `.extra(where=` | N/A | `os.system()` / `subprocess` with user input |
| Python + FastAPI + SQLAlchemy | `text()` + f-string or `%` formatting | N/A | Same |
| Ruby + Rails (ActiveRecord) | `where("... #{params[...]}")`, `.find_by_sql` + concat | N/A | Backtick execution with user input |
| Java + Spring (JPA / JPQL) | `@Query` native with concat, `createQuery` + concat | N/A | `Runtime.exec()` with user input |
| Go + `database/sql` | `fmt.Sprintf` in query string | N/A | `exec.Command` with user-controlled args |
| PHP + PDO | String interpolation in query | N/A | `shell_exec()` / `system()` with user input |

**Shell injection rule (all stacks):** Never build a shell command string from user input. Always pass user-supplied values as separate argument arrays to the underlying process API — never interpolated into a command string.

---

## Auth Pattern by Stack

| Stack | Recommended auth pattern | Session / token library |
|-------|--------------------------|------------------------|
| Node / Express | JWT middleware per route | `jsonwebtoken`, `passport` |
| Node / Fastify | JWT plugin per route | `@fastify/jwt` |
| Python / Django | DRF `IsAuthenticated` permission class | `djangorestframework-simplejwt` |
| Python / FastAPI | `Depends(oauth2_scheme)` security dependency | `python-jose`, `authlib` |
| Ruby / Rails | `before_action :authenticate_user!` | `devise`, `jwt` gem |
| Java / Spring | Spring Security filter chain (`@PreAuthorize`) | Spring Security, `jjwt` |
| Go / Gin | Auth middleware per route group | `golang-jwt/jwt` |
| PHP / Laravel | `auth:sanctum` / `auth:api` middleware | Laravel Sanctum / Passport |

---

## Input Validation Library by Stack

| Stack | Recommended library | Schema example |
|-------|--------------------|--------------------|
| Node / TypeScript | Zod | `z.object({ email: z.string().email() })` |
| Node / JavaScript | Joi | `Joi.object({ email: Joi.string().email() })` |
| Node / Express | `express-validator` | `body('email').isEmail()` |
| Python / FastAPI | Pydantic (built-in) | `class Body(BaseModel): email: EmailStr` |
| Python / Django | DRF serializers | `serializers.EmailField()` |
| Ruby / Rails | Strong parameters | `params.require(:user).permit(:email)` |
| Java / Spring | Bean Validation (`javax.validation`) | `@Email`, `@NotBlank` on DTO |
| Go | `go-playground/validator` | `validate:"required,email"` struct tag |
| PHP / Laravel | Form Request / `Validator::make` | `'email' => 'required|email'` |

---

## Cryptography by Stack

| Stack | Password hashing | Secure token generation |
|-------|-----------------|------------------------|
| Node | `bcryptjs` or `argon2` | `crypto.randomBytes(32).toString('hex')` |
| Python | `passlib[bcrypt]` or `argon2-cffi` | `secrets.token_hex(32)` |
| Ruby | `bcrypt` gem | `SecureRandom.hex(32)` |
| Java | `BCryptPasswordEncoder` (Spring Security) | `SecureRandom` + `Base64` encode |
| Go | `golang.org/x/crypto/bcrypt` | `crypto/rand` + `hex.EncodeToString` |
| PHP | `password_hash($pw, PASSWORD_ARGON2ID)` | `bin2hex(random_bytes(32))` |

**Never use:** MD5, SHA-1, or plain SHA-256 for password storage.
**Never use:** `Math.random()`, `rand()`, or any non-cryptographic random for security tokens.

---

## Rate Limiting by Stack

| Stack | Library / approach |
|-------|--------------------|
| Node / Express | `express-rate-limit` |
| Node / Fastify | `@fastify/rate-limit` |
| Python / Django | `django-ratelimit` or API gateway |
| Python / FastAPI | `slowapi` (wraps `limits`) |
| Ruby / Rails | `rack-attack` |
| Java / Spring | Bucket4j or API gateway (Kong, AWS API GW) |
| Go / Gin | `ulule/limiter` or middleware |
| PHP / Laravel | `throttle` middleware (built-in) |

Apply to: **login**, **password reset**, **file upload**, **registration**, and any **public endpoint**.

---

## Security Linting Tools

| Stack | Tool | What it catches |
|-------|------|-----------------|
| Node / JS | `eslint-plugin-security` | Injection-prone patterns, unsafe regex |
| Node / TS | `@typescript-eslint` + `eslint-plugin-security` | Same + type-unsafe patterns |
| Python | `bandit` | SQL injection, shell injection, weak crypto |
| Ruby | `brakeman` | SQL injection, XSS, mass assignment |
| Java | SpotBugs + FindSecBugs | Injection, crypto misuse |
| Go | `gosec` | Injection, weak crypto, file permissions |
| PHP | `phpcs-security-audit` | SQL injection, XSS, shell calls |
| Any stack | `semgrep` with `p/owasp-top-ten` ruleset | OWASP Top 10 cross-language |

Run in CI on every PR. Treat **ERROR** findings as merge blockers.

---

## Dependency Audit Commands

```bash
# Node
npm audit --audit-level=high

# Python
pip install pip-audit && pip-audit

# Ruby
gem install bundler-audit && bundle audit check --update

# Java (Maven)
mvn org.owasp:dependency-check-maven:check

# Java (Gradle)
./gradlew dependencyCheckAnalyze

# Go
go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./...

# PHP
composer audit

# Any (cross-language SAST)
semgrep --config p/owasp-top-ten .
```

Run before every PR merge. Never merge with unresolved HIGH or CRITICAL CVEs.
