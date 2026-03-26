# Security Audit — Phase 1 & 2 Checklists

---

## Phase 1 — Security Architecture

Run before writing any code for a new feature.

### 1. Identify Sensitive Data

- PII (names, emails, addresses, phone numbers)
- Financial data (prices, payment info, billing)
- Auth credentials (passwords, tokens, API keys)
- Business-confidential data (internal metrics, unreleased content)

### 2. List Every Entry Point

- REST / GraphQL endpoints (body, params, query string, headers)
- File uploads
- Webhooks / third-party callbacks
- Background jobs / cron (external data sources)
- WebSocket / real-time events
- CLI inputs

### 3. Draw Trust Boundaries

- Authenticated user ↔ API
- API ↔ database
- API ↔ external services / third-party APIs
- Admin role ↔ regular user data
- Tenant A ↔ Tenant B (multi-tenant)

### 4. Threat Scenarios — Check Each One

| Threat | Description |
|--------|-------------|
| Injection | User-controlled input passed into DB queries, shell commands, or templates |
| Broken auth | Endpoint reachable without valid credentials |
| Privilege escalation | Lower-privilege role accessing higher-privilege data or actions |
| IDOR | Object IDs not verified against the authenticated caller's ownership |
| Data leakage | Response returns fields the caller should not see |
| Mass assignment | Raw request body merged directly into a DB update |
| SSRF | Server makes an HTTP request to a URL controlled by the user |
| Broken cryptography | Passwords hashed with MD5/SHA-1; tokens generated with non-secure random |
| DoS / large payload | No size limits on uploads, query results, or nested objects |

### 5. Required Controls per Entry Point

| Control | Requirement |
|---------|-------------|
| Input validation | Schema-based (Zod, Joi, Pydantic, class-validator); reject unknown fields |
| Authentication | Token / session verified on every protected route |
| Authorization | Caller's identity checked against the resource being accessed |
| Field filtering | Never return raw DB documents; use an explicit allow-list of fields |
| File uploads | Validate MIME type + size server-side; validate magic bytes; sanitize filename |
| Rate limiting | Required on auth, upload, and all public endpoints |
| Encryption | TLS in transit; PII encrypted at rest |
| Audit logging | Auth events, access failures, and mutations logged with actor + timestamp |

### 6. SOC 2 Mapping

| Control | Requirement |
|---------|-------------|
| CC6 — Access control | Every endpoint has authn + authz; least-privilege enforced |
| CC7 — Monitoring | Security events logged; audit trail exists |
| CC8 — Change management | Security review completed before merge |

### DO NOT PROCEED WITHOUT:
- [ ] Sensitive data identified
- [ ] All entry points listed
- [ ] Threat scenarios documented
- [ ] Required controls defined per entry point
- [ ] SOC 2 controls mapped

---

## Phase 2 — Secure Code Audit

Run during code review (human or AI). Work through each section in order.

---

### INPUT HANDLING

- [ ] All inputs validated with schema before use
- [ ] No raw request body / params / query merged into DB queries
- [ ] Unknown or unexpected fields rejected — not silently ignored
- [ ] File upload: MIME type + file size validated server-side; magic bytes checked (not just Content-Type header)
- [ ] File upload: filename sanitized — never used directly as a filesystem path (path traversal prevention)
- [ ] File upload: stored outside the web root; not URL-accessible without a signed token
- [ ] File upload: archive/zip files bounded by max uncompressed size (zip bomb protection)

```js
// BAD — any field in the body is passed to the DB
await db.collection('users').findOne(req.body);

// GOOD — only expected fields, explicitly typed
const { email } = req.body;
if (!email || typeof email !== 'string') {
  return res.status(400).json({ error: 'Invalid input' });
}
await db.collection('users').findOne({ email });
```

---

### SQL INJECTION

- [ ] No string concatenation used to build SQL queries
- [ ] All queries use parameterized statements or prepared statements
- [ ] ORM raw-query helpers (`literal()`, `.query()`, `.raw()`) audited — no user input interpolated
- [ ] Dynamic column/table names validated against an allow-list before interpolation

**Node.js (pg / mysql2):**
```js
// BAD — user input concatenated into query string
const rows = await db.query(`SELECT * FROM users WHERE email = '${req.body.email}'`);

// GOOD — parameterized query
const rows = await db.query('SELECT * FROM users WHERE email = $1', [req.body.email]);

// BAD — Sequelize literal with user input
await User.findAll({ where: sequelize.literal(`name = '${req.query.name}'`) });

// GOOD — ORM operators (never reaches raw SQL)
await User.findAll({ where: { name: req.query.name } });
```

**Python (psycopg2 / Django):**
```python
# BAD
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")

# GOOD — parameterized
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))

# BAD — Django raw() with f-string
User.objects.raw(f"SELECT * FROM users WHERE name = '{name}'")

# GOOD — Django raw() with params
User.objects.raw("SELECT * FROM users WHERE name = %s", [name])
```

**ORM escape hatches to grep for (any stack):**
- Sequelize: `.literal(`, `.query(` with string concat
- TypeORM: `.query(` with string concat, `createQueryBuilder().where(` with concat
- Knex: `.raw(` with string concat
- Django: `.raw(` + f-string, `.extra(where=`
- SQLAlchemy: `text(` + f-string or `%` formatting
- ActiveRecord: `where("... #{params[...]}`)`, `.find_by_sql` with concat

---

### NOSQL INJECTION (MongoDB / DynamoDB / Elasticsearch)

- [ ] No raw `req.body` or `req.query` object passed directly into find/update/delete calls
- [ ] Operator injection blocked — `$gt`, `$where`, `$regex` in user input rejected or stripped
- [ ] Query helpers called with typed scalar values, not raw objects

```js
// BAD — attacker sends { "password": { "$gt": "" } } and bypasses auth
await User.findOne({ email: req.body.email, password: req.body.password });

// GOOD — destructure, type-check, compare safely
const { email, password } = req.body;
if (typeof email !== 'string' || typeof password !== 'string') {
  return res.status(400).end();
}
const user = await User.findOne({ email });
const match = await bcrypt.compare(password, user?.passwordHash ?? '');
```

---

### OTHER INJECTION VECTORS

- [ ] No dynamic string-to-code execution called with user-controlled input
- [ ] No shell commands built from user-supplied strings (`exec`, `spawn` with `shell: true`)
- [ ] No template engines rendering user input without auto-escaping
- [ ] No raw HTML from user content written directly to the DOM (XSS — sanitize first)
- [ ] No regex patterns constructed from user-controlled input (ReDoS risk)
- [ ] Complex regexes tested against adversarial long strings (e.g., `'a'.repeat(50) + 'X'`) before deployment

---

### AUTHENTICATION

- [ ] Every protected route verifies the token / session before executing any logic
- [ ] No route is implicitly trusted because it is "internal" or called from another service
- [ ] Token expiry enforced — expired tokens rejected with 401
- [ ] Admin / privileged routes protected separately from regular user routes

**JWT-specific:**
- [ ] `alg: none` rejected — library configured to require a specific algorithm
- [ ] Algorithm confusion prevented — RS256 public key cannot be used as HS256 secret
- [ ] JWT secret is high-entropy (≥256 bits), not a dictionary word
- [ ] `sub` / `userId` claim re-verified against the resource being accessed — a valid token is not the same as authorized
- [ ] JWT payload does not contain sensitive data (passwords, PII) — the payload is base64-encoded, not encrypted

**Cookie-based sessions:**
- [ ] `HttpOnly` flag set — cookie not accessible from client-side scripts
- [ ] `Secure` flag set — cookie only transmitted over HTTPS
- [ ] `SameSite=Strict` or `Lax` — blocks cross-site request forgery
- [ ] Session ID rotated on login — prevents session fixation attacks
- [ ] Session invalidated server-side on logout — deleting the cookie client-side is not sufficient

---

### AUTHORIZATION (IDOR + Mass Assignment)

- [ ] Caller's identity verified against the resource — ownership check, not just "is logged in"
- [ ] Role-based access enforced at the handler level, not just the UI
- [ ] Multi-tenant: every query scoped to the caller's tenant — no cross-tenant reads possible

```js
// IDOR — BAD: ID from URL used without ownership check
const order = await Order.findById(req.params.id);
return res.json(order); // returns any tenant's order

// IDOR — GOOD: scope query to the authenticated caller
const order = await Order.findOne({ _id: req.params.id, userId: session.userId });
if (!order) return res.status(404).end(); // 404 not 403 — avoid confirming existence

// Mass assignment — BAD: entire body written to DB
await User.findByIdAndUpdate(id, req.body); // attacker can set isAdmin: true

// Mass assignment — GOOD: explicit allow-list
const { name, email } = req.body;
await User.findByIdAndUpdate(id, { name, email });
```

---

### CRYPTOGRAPHY

- [ ] Passwords hashed with bcrypt, Argon2, or scrypt — never MD5, SHA-1, or plain SHA-256
- [ ] Password reset tokens and API keys generated with a cryptographically secure random source
- [ ] Secret comparison uses constant-time equality — prevents timing attacks
- [ ] Encryption keys not stored in source code; rotated periodically

```js
// BAD — Math.random() is predictable and not cryptographically secure
const token = Math.random().toString(36).slice(2);

// GOOD — cryptographically secure
import { randomBytes } from 'crypto';
const token = randomBytes(32).toString('hex');
```

---

### SSRF (Server-Side Request Forgery)

- [ ] No endpoint fetches a URL supplied directly by the user without validation
- [ ] If user-supplied URLs are required: validated against an allow-list of permitted domains/schemes
- [ ] Private IP ranges blocked before making outbound requests:
  - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (private)
  - `127.0.0.0/8` (loopback)
  - `169.254.0.0/16` (link-local / AWS metadata)
- [ ] Redirects on outbound HTTP clients disabled, or redirect destination re-validated against allow-list

```js
// BAD — server fetches attacker-controlled URL (can reach internal services)
const data = await fetch(req.body.webhookUrl);

// GOOD — validate domain against allow-list before fetching
const ALLOWED_HOSTS = new Set(['api.partner.com', 'hooks.example.com']);
let url: URL;
try {
  url = new URL(req.body.webhookUrl);
} catch {
  return res.status(400).json({ error: 'Invalid URL' });
}
if (!ALLOWED_HOSTS.has(url.hostname)) {
  return res.status(400).json({ error: 'Domain not permitted' });
}
const data = await fetch(url.toString(), { redirect: 'error' });
```

---

### SECRETS

- [ ] No hardcoded API keys, passwords, tokens, or connection strings in source code
- [ ] All secrets loaded from environment variables or a dedicated secrets manager
- [ ] `.env` / secrets file not committed; its presence validated at application startup
- [ ] `.gitignore` includes all secrets files

---

### ERROR HANDLING

- [ ] No stack traces or internal file paths returned to the client
- [ ] Error messages do not reveal DB schema, query structure, or filesystem layout
- [ ] Unexpected errors return a generic 500 — details logged server-side only

---

### LOGGING

- [ ] Login / logout events logged with actor + timestamp
- [ ] Auth failures logged (attempted identity, never the password)
- [ ] Data mutations (create / update / delete) logged with actor + resource ID + timestamp
- [ ] No passwords, tokens, or PII written to any log line
- [ ] Audit log is append-only and tamper-evident (separate from application logs)

---

### DEPENDENCIES

- [ ] No packages with known critical CVEs — run `npm audit`, `pip audit`, or `bundle audit`
- [ ] No unused packages installed
- [ ] Dependency audit runs in CI on every PR
