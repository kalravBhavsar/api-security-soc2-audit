# Security Audit — Phase 3, Phase 4 & E2E Tests

---

## Phase 3 — API Security Testing

Run against any new or modified endpoint. Test with real HTTP calls, not unit tests.

---

### HEADERS

Send a request and inspect the response headers:

- [ ] `Access-Control-Allow-Origin` is not `*` in production (CORS restricted to known origins)
- [ ] `Content-Security-Policy` present
- [ ] `X-Frame-Options: DENY` or `SAMEORIGIN` set
- [ ] `X-Content-Type-Options: nosniff` set
- [ ] `Server` header removed or obscured — no version numbers exposed

---

### AUTH FLOW

Test each case manually or with the E2E suite below:

| Scenario | Expected |
|----------|----------|
| Expired token | 401 |
| Missing token | 401 |
| Token belonging to different user / tenant | 403 (not 200 with data) |
| `Authorization: Bearer invalid.token.here` | 401 |
| Same endpoint via GET instead of POST | 401 or 403 (no method bypass) |
| Admin endpoint with regular-user token | 403 |

---

### RATE LIMITING

- [ ] Login endpoint: ≤10 requests/min per IP before lockout
- [ ] File upload endpoint: rate limited
- [ ] Password reset endpoint: rate limited (prevents account enumeration via timing)
- [ ] All public endpoints: rate limited

---

### DATA EXPOSURE

- [ ] Response body contains only the fields the caller needs — no raw DB document returned
- [ ] Sensitive fields (password hash, internal flags, other users' data) not present in any response
- [ ] Paginated endpoints enforce a maximum `limit` — unbounded `?limit=99999` rejected or capped
- [ ] 403/404 responses do not reveal whether a resource exists (use 404 for both)

---

### ATTACK TESTS

Run these probes manually or automate in the E2E suite.

**Injection:**
- [ ] SQL payload in string field: `' OR '1'='1` and `'; DROP TABLE users; --` → 400, no data leaked
- [ ] NoSQL operator payload: `{"$gt":""}` in JSON body → 400, no data leaked
- [ ] Long repeated string in any regex-validated field: `'a'.repeat(200)` → responds within normal latency (no ReDoS)

**Auth / access control:**
- [ ] Access resource owned by User A using User B's token → 403 or 404
- [ ] Replay an expired JWT → 401
- [ ] Remove a required field from the JWT payload and replay → 401
- [ ] Access admin endpoint with a regular-user token → 403

**Payload abuse:**
- [ ] Request body larger than the configured limit → 413
- [ ] Deeply nested JSON (`{"a":{"a":{"a":...}}}` 100 levels) → no crash / timeout
- [ ] File upload with mismatched MIME type (e.g., `.exe` renamed to `.jpg`) → 400 or 415

**SSRF (if applicable):**
- [ ] URL field set to `http://169.254.169.254/latest/meta-data/` → 400 (AWS metadata endpoint blocked)
- [ ] URL field set to `http://localhost/admin` → 400 (loopback blocked)

---

## Phase 4 — SOC 2 Audit

Run before any feature is marked production-ready.

### CC6 — Security / Access Control

- [ ] Access control enforced at every layer: route handler, service, and data-access layer
- [ ] Least privilege — users cannot read or write data outside their assigned role
- [ ] No shared credentials or service accounts with excessive permissions
- [ ] Multi-tenant isolation verified — tenant A cannot access tenant B's data

### CC7 — Monitoring / Availability

- [ ] No endpoint that crashes the server on malformed input
- [ ] Large result sets paginated; no unbounded queries on large datasets
- [ ] File and job processing bounded (size limits + timeouts enforced)
- [ ] Auth events, access failures, and mutations logged with actor + timestamp
- [ ] Error monitoring configured — logs written; alerting is possible

### CC8 — Change Management / Confidentiality

- [ ] PII encrypted in transit (TLS) and at rest where required
- [ ] Sensitive fields excluded from all log lines
- [ ] API responses scoped to the caller's role — no over-fetching
- [ ] Audit log exists for all data mutations (who, what, when)
- [ ] This checklist completed and reviewed before merge

### SOC 2 Output

Fill this block and include it in the PR description:

```
CC6 — Access Control:    PASS / GAP: [description]
CC7 — Monitoring:        PASS / GAP: [description]
CC8 — Change Mgmt:       PASS / GAP: [description]

Gaps: [list any gaps]
Audit Risk Level:        LOW / MEDIUM / HIGH
Readiness Score:         [0–100]
```

**Be strict. A real auditor does not give credit for intent.**

---

## E2E Security Tests (Playwright)

Add these to the test suite for any feature that involves auth or role-based access. Adapt endpoint paths and roles to your application.

```ts
import { test, expect } from '@playwright/test';

// ── Helpers ──────────────────────────────────────────────────────────────────

async function getToken(role: 'admin' | 'user' | 'viewer', request: any): Promise<string> {
  // Replace with your app's login flow
  const res = await request.post('/api/auth/login', {
    data: { email: `${role}@example.com`, password: process.env[`${role.toUpperCase()}_PASSWORD`] },
  });
  const body = await res.json();
  return body.token;
}

// ── 1. Unauthenticated access ─────────────────────────────────────────────────

test('blocks unauthenticated access to protected route', async ({ page }) => {
  await page.goto('/dashboard');
  await expect(page).toHaveURL(/login/);
});

// ── 2. Tampered / invalid token ───────────────────────────────────────────────

test('rejects tampered authorization token', async ({ request }) => {
  const res = await request.get('/api/resource', {
    headers: { Authorization: 'Bearer tampered.token.value' },
  });
  expect(res.status()).toBe(401);
});

// ── 3. Expired token ──────────────────────────────────────────────────────────

test('rejects expired token with 401', async ({ request }) => {
  // Generate or hard-code a token with exp in the past
  const expiredToken = process.env.EXPIRED_TEST_TOKEN ?? '';
  const res = await request.get('/api/resource', {
    headers: { Authorization: `Bearer ${expiredToken}` },
  });
  expect(res.status()).toBe(401);
});

// ── 4. Role escalation ────────────────────────────────────────────────────────

test('viewer role cannot invoke admin action', async ({ request }) => {
  const token = await getToken('viewer', request);
  const res = await request.post('/api/admin/action', {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(res.status()).toBe(403);
});

// ── 5. Cross-user IDOR ────────────────────────────────────────────────────────

test('cannot read another user resource with own token', async ({ request }) => {
  const token = await getToken('user', request);
  const res = await request.get('/api/resource/other-users-resource-id', {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect([403, 404]).toContain(res.status());
});

// ── 6. SQL injection probe ────────────────────────────────────────────────────

test('rejects SQL injection payload in string field', async ({ request }) => {
  const token = await getToken('user', request);
  const res = await request.post('/api/resource/search', {
    headers: { Authorization: `Bearer ${token}` },
    data: { query: "' OR '1'='1" },
  });
  expect(res.status()).toBe(400);
});

// ── 7. NoSQL injection probe ──────────────────────────────────────────────────

test('rejects NoSQL operator injection in body', async ({ request }) => {
  const res = await request.post('/api/auth/login', {
    data: { email: 'admin@example.com', password: { $gt: '' } },
  });
  expect([400, 401]).toContain(res.status());
});

// ── 8. Oversized payload ──────────────────────────────────────────────────────

test('rejects payload above size limit', async ({ request }) => {
  const token = await getToken('user', request);
  const res = await request.post('/api/resource', {
    headers: { Authorization: `Bearer ${token}` },
    data: { content: 'x'.repeat(11 * 1024 * 1024) }, // 11 MB
  });
  expect(res.status()).toBe(413);
});

// ── 9. SSRF probe (if app accepts URLs) ──────────────────────────────────────

test('rejects SSRF probe targeting internal metadata endpoint', async ({ request }) => {
  const token = await getToken('user', request);
  const res = await request.post('/api/resource/webhook', {
    headers: { Authorization: `Bearer ${token}` },
    data: { url: 'http://169.254.169.254/latest/meta-data/' },
  });
  expect(res.status()).toBe(400);
});
```

**Any unauthorized access that returns 200 with data = CRITICAL failure. Never skip these tests.**
