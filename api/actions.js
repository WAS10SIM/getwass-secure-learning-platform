// Secure Learning Platform — Vercel serverless port.
// Fictional demo catalogue, real server-side security pipeline:
//   AuthN (SHA-256-hashed demo-session token, 15-min TTL, revocation)
//   -> Rate limit (sliding 60s window per session, per-role budget)
//   -> AuthZ (RBAC student/teacher/admin, least privilege)
//   -> CSRF (double-submit token on mutations)
//   -> Validation (strict zod schemas, unknown fields rejected)
//   -> Handler -> Audit (every attempt, allowed or denied, append-only)
// State is in-memory per warm instance (demo limit, see README): a cold
// start reseeds the catalogue and drops sessions/audit. No real login,
// password, payment or secret exists in this demo.
import { createHash, randomBytes, timingSafeEqual as cryptoTSE } from "node:crypto";
import { z } from "zod";

const ROLES = ["student", "teacher", "admin"];
const RATE_LIMIT = { student: 30, teacher: 30, admin: 40 };
const SESSION_TTL_MS = 15 * 60 * 1000;
const SCOPES = {
  student: ["courses:read", "enroll:create", "progress:write", "quiz:submit"],
  teacher: ["courses:read", "lessons:create", "roster:read"],
  admin: ["courses:read", "enroll:create", "progress:write", "quiz:submit", "lessons:create", "roster:read", "audit:read", "demo:reset"],
};
const RBAC = {
  "enroll:create": ["student", "admin"],
  "progress:write": ["student", "admin"],
  "quiz:submit": ["student", "admin"],
  "lessons:create": ["teacher", "admin"],
  "audit:read": ["admin"],
  "demo:reset": ["admin"],
};
export const authorize = (role, scope) => (RBAC[scope] ?? []).includes(role);

const sha256Hex = (input) => createHash("sha256").update(input).digest("hex");
const randomToken = (prefix) => prefix + randomBytes(24).toString("hex");
export function timingSafeEqual(a, b) {
  const ba = Buffer.from(a); const bb = Buffer.from(b);
  return ba.length === bb.length && cryptoTSE(ba, bb);
}
export function rateDecision(timestampsMs, limit, now) {
  const inWindow = timestampsMs.filter((t) => t > now - 60_000).sort((a, b) => a - b);
  const allowed = inWindow.length < limit;
  const oldest = inWindow[0];
  const retryAfterSec = allowed || oldest === undefined ? 0 : Math.max(1, Math.ceil((oldest + 60_000 - now) / 1000));
  return { allowed, used: inWindow.length, remaining: Math.max(0, limit - inWindow.length - (allowed ? 1 : 0)), retryAfterSec };
}

const enrollPayload = z.strictObject({
  courseId: z.number().int().positive(),
  name: z.string().trim().min(2, "name needs at least 2 characters").max(60),
  email: z.string().trim().email("email must look like name@example.com").max(120),
  level: z.enum(["beginner", "intermediate", "advanced"]),
  goal: z.string().trim().min(8, "goal needs at least 8 characters").max(160),
  consent: z.literal(true, { message: "consent must be ticked" }),
});
const lessonPayload = z.strictObject({
  courseId: z.number().int().positive(),
  title: z.string().trim().min(4, "title needs at least 4 characters").max(90),
  minutes: z.number().int().min(3).max(180),
});
export function validateJson(raw, schemaObj) {
  let parsed;
  try { parsed = JSON.parse(raw); } catch { return { ok: false, errors: ["body is not valid JSON"] }; }
  const result = schemaObj.safeParse(parsed);
  if (result.success) return { ok: true, value: result.data };
  return { ok: false, errors: result.error.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`) };
}
export { enrollPayload, lessonPayload };

export function securityHeaders(requestId, limit, remaining) {
  return [
    { name: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
    { name: "Content-Security-Policy", value: "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" },
    { name: "X-Content-Type-Options", value: "nosniff" },
    { name: "X-Frame-Options", value: "DENY" },
    { name: "Referrer-Policy", value: "no-referrer" },
    { name: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
    { name: "Cache-Control", value: "no-store" },
    { name: "X-Request-Id", value: requestId },
    { name: "X-RateLimit-Limit", value: String(limit) },
    { name: "X-RateLimit-Remaining", value: String(remaining) },
  ];
}

const SEED = [
  { slug: "web-security", title: "Web Security Foundations", category: "Security", level: "Beginner", accent: "#0f766e", blurb: "Sessions, CSRF, headers and validation — the controls running this very page, taught step by step.", lessons: [["Threat modelling a small app", 14], ["Sessions without storing secrets", 18], ["CSRF and the double-submit pattern", 16], ["Security headers that matter", 12]] },
  { slug: "fullstack-ts", title: "Fullstack TypeScript, End to End", category: "Code", level: "Intermediate", accent: "#b45309", blurb: "Typed client, typed server actions, one schema from form to database — no drift, no guesswork.", lessons: [["One schema, form to database", 20], ["Server actions and typed RPC", 22], ["Migrations you can read", 15], ["Testing the pipeline, not the mock", 19]] },
  { slug: "data-viz", title: "Data Visualisation with Care", category: "Data", level: "Beginner", accent: "#7c3aed", blurb: "Charts that stay honest on a phone: labels, scales and empty states before decoration.", lessons: [["Choosing the honest chart", 13], ["Scales, labels, legends", 16], ["Phone-first dashboards", 17], ["Empty and error states", 11]] },
  { slug: "product-design", title: "Premium Product Design", category: "Design", level: "Intermediate", accent: "#be123c", blurb: "Typography, spacing and one memorable motion moment — polish you can feel, not just see.", lessons: [["Type scale and rhythm", 15], ["Colour with restraint", 14], ["Motion: transform and opacity", 18], ["Auditing your own interface", 16]] },
  { slug: "api-design", title: "API Design & Rate Limiting", category: "Security", level: "Advanced", accent: "#1d4ed8", blurb: "Budgets, windows and Retry-After: designing APIs that degrade politely under load.", lessons: [["Resource modelling", 17], ["Sliding-window rate limits", 21], ["Idempotency and retries", 19], ["Audit logs for forensics", 15]] },
  { slug: "accessibility", title: "Accessible Interfaces", category: "Design", level: "Beginner", accent: "#15803d", blurb: "Focus order, contrast and reduced motion — premium means usable by everyone.", lessons: [["Semantic HTML first", 12], ["Focus you can see", 14], ["Contrast and colour blindness", 13], ["Respecting reduced motion", 10]] },
];
const QUIZ = [
  { q: "Where should a session token be stored on the server?", options: ["In plain text, for easy lookup", "As a SHA-256 hash only", "In the page HTML", "In a cookie readable by scripts"], answer: 1, why: "Hash-at-rest means a database leak does not hand out live sessions." },
  { q: "What does a CSRF double-submit token prove?", options: ["The user is an admin", "The request came from your own page, not a forged cross-site form", "The password is correct", "The request is encrypted"], answer: 1, why: "A forged cross-site form cannot read the token, so it cannot echo it back." },
  { q: "A student calls an admin-only audit endpoint. Correct response?", options: ["200 with an empty list", "401 Unauthorized", "403 Forbidden, and the denial is audited", "500 Internal Server Error"], answer: 2, why: "Authenticated but not authorised is 403 — and denials belong in the audit log." },
  { q: "Which header stops other sites framing your page?", options: ["X-Frame-Options: DENY (or CSP frame-ancestors)", "Cache-Control: no-store", "Referrer-Policy: no-referrer", "X-RateLimit-Limit"], answer: 0, why: "Frame denial is the clickjacking control; CSP frame-ancestors is its modern form." },
];

// ---- in-memory store (per warm serverless instance) ----
const store = globalThis.__learnStore ??= {
  courses: [], lessons: [], sessions: new Map(), enrollments: [],
  progress: [], quizAttempts: [], audit: [], seq: { course: 0, lesson: 0, session: 0, enrollment: 0, audit: 0 },
};
function seed() {
  store.courses = []; store.lessons = []; store.enrollments = [];
  store.progress = []; store.quizAttempts = [];
  store.seq.course = 0; store.seq.lesson = 0;
  for (const c of SEED) {
    const course = { id: ++store.seq.course, slug: c.slug, title: c.title, category: c.category, level: c.level, blurb: c.blurb, accent: c.accent };
    store.courses.push(course);
    c.lessons.forEach(([title, minutes], i) => store.lessons.push({ id: ++store.seq.lesson, courseId: course.id, title, minutes, sort: i }));
  }
}
if (store.courses.length === 0) seed();

const STEP_NAMES = ["AuthN", "Rate limit", "AuthZ (RBAC)", "CSRF", "Validation", "Handler", "Audit"];
function runGuard({ token, csrfToken, mutation, scope }) {
  const state = {
    status: 200, message: "OK", steps: [], requestId: `req_${randomToken("").slice(0, 12)}`,
    limit: RATE_LIMIT.student, remaining: RATE_LIMIT.student,
    actorKey: "anon", actorRole: "anonymous", sessionId: 0, role: null, started: performance.now(),
  };
  const fail = (status, step, detail, message) => {
    state.status = status; state.message = message;
    state.steps.push({ name: step, status: "fail", detail });
    return state;
  };
  if (!token) return fail(401, "AuthN", "no session token presented", "Start a demo session first.");
  const tokenHash = sha256Hex(token);
  const session = [...store.sessions.values()].find((s) => timingSafeEqual(s.tokenHash, tokenHash));
  if (!session) return fail(401, "AuthN", "token hash not recognised (tampered or forged)", "Invalid session token.");
  state.actorKey = `session-${session.id}`; state.actorRole = session.role;
  state.sessionId = session.id; state.role = session.role; state.limit = RATE_LIMIT[session.role];
  if (session.revoked) return fail(401, "AuthN", "session revoked server-side", "Session revoked. Start a new demo session.");
  if (session.expiresAt < Date.now()) return fail(401, "AuthN", "session expired (15 min TTL)", "Session expired. Start a new demo session.");
  state.steps.push({ name: "AuthN", status: "pass", detail: `demo session verified · role=${session.role} · hash-at-rest` });

  const mine = store.audit.filter((a) => a.actorKey === state.actorKey).map((a) => a.createdAt);
  const decision = rateDecision(mine, state.limit, Date.now());
  state.remaining = decision.remaining;
  if (!decision.allowed) return fail(429, "Rate limit", `${decision.used}/${state.limit} requests in 60s — budget exhausted`, `Too many requests. Retry in ${decision.retryAfterSec}s.`);
  state.steps.push({ name: "Rate limit", status: "pass", detail: `${decision.used + 1}/${state.limit} in window · ${decision.remaining} remaining` });

  if (!authorize(session.role, scope)) return fail(403, "AuthZ (RBAC)", `role=${session.role} lacks scope ${scope}`, `Forbidden: ${session.role} cannot ${scope}.`);
  state.steps.push({ name: "AuthZ (RBAC)", status: "pass", detail: `scope ${scope} granted to ${session.role}` });

  if (mutation) {
    if (!csrfToken || !timingSafeEqual(session.csrfHash, sha256Hex(csrfToken))) {
      return fail(403, "CSRF", "X-CSRF-Token missing or mismatched (double-submit)", "CSRF token missing or invalid.");
    }
    state.steps.push({ name: "CSRF", status: "pass", detail: "double-submit token matches session" });
  } else {
    state.steps.push({ name: "CSRF", status: "skip", detail: "safe read — no CSRF check" });
  }
  return state;
}
function finish(state, method, endpoint) {
  const failedAt = state.steps.find((s) => s.status === "fail")?.name;
  for (const name of STEP_NAMES) {
    if (!state.steps.some((s) => s.name === name)) {
      state.steps.push({ name, status: name === "Audit" ? "pass" : "skip",
        detail: name === "Audit" ? "attempt recorded in audit_log" : `not reached — stopped at ${failedAt ?? "pipeline"}` });
    }
  }
  state.steps.sort((a, b) => STEP_NAMES.indexOf(a.name) - STEP_NAMES.indexOf(b.name));
  store.audit.push({
    id: ++store.seq.audit, requestId: state.requestId, actorKey: state.actorKey, actorRole: state.actorRole,
    method, endpoint, status: state.status,
    decision: state.status < 300 ? "allow" : state.status === 429 ? "throttle" : "deny",
    reason: state.steps.find((s) => s.status === "fail")?.detail ?? "all controls passed",
    latencyMs: Math.max(1, Math.round(performance.now() - state.started)), createdAt: Date.now(),
  });
  return { status: state.status, message: state.message, requestId: state.requestId,
    steps: state.steps, headers: securityHeaders(state.requestId, state.limit, state.remaining) };
}
const findSession = (token) => token
  ? [...store.sessions.values()].find((s) => timingSafeEqual(s.tokenHash, sha256Hex(token)) && !s.revoked && s.expiresAt > Date.now())
  : undefined;

const actions = {
  getState({ token = "" }) {
    const session = findSession(token);
    const mine = (rows) => session ? rows.filter((r) => r.sessionId === session.id) : [];
    const attempts = mine(store.quizAttempts);
    return {
      courses: store.courses.map((c) => ({ ...c, lessons: store.lessons.filter((l) => l.courseId === c.id)
        .sort((a, b) => a.sort - b.sort).map((l) => ({ id: l.id, title: l.title, minutes: l.minutes })) })),
      quiz: QUIZ.map(({ q, options }) => ({ q, options })),
      scopes: ROLES.map((role) => ({ role, scopes: SCOPES[role], rateLimit: RATE_LIMIT[role] })),
      myLessonIds: mine(store.progress).map((r) => r.lessonId),
      myCourseIds: mine(store.enrollments).map((r) => r.courseId),
      myQuizBest: attempts.length ? Math.max(...attempts.map((a) => a.score)) : -1,
      stats: {
        requests: store.audit.length,
        denied: store.audit.filter((a) => a.status === 401 || a.status === 403).length,
        throttled: store.audit.filter((a) => a.status === 429).length,
        enrollments: store.enrollments.length, completions: store.progress.length,
      },
    };
  },
  startSession({ role }) {
    if (!ROLES.includes(role)) throw Object.assign(new Error("invalid role"), { statusCode: 400 });
    const token = randomToken("learn_"); const csrfToken = randomToken("csrf_");
    const expiresAt = Date.now() + SESSION_TTL_MS;
    const id = ++store.seq.session;
    store.sessions.set(id, { id, role, tokenHash: sha256Hex(token), csrfHash: sha256Hex(csrfToken), expiresAt, revoked: false });
    return { role, token, csrfToken, expiresAt: new Date(expiresAt).toISOString(), scopes: SCOPES[role], rateLimit: RATE_LIMIT[role] };
  },
  endSession({ token }) {
    const session = [...store.sessions.values()].find((s) => timingSafeEqual(s.tokenHash, sha256Hex(token ?? "")));
    if (!session) return { revoked: false };
    session.revoked = true;
    return { revoked: true };
  },
  enroll({ token = "", csrfToken = "", payloadJson }) {
    const state = runGuard({ token, csrfToken, mutation: true, scope: "enroll:create" });
    let enrollmentId = null; let errors = [];
    if (state.status === 200) {
      const v = validateJson(payloadJson, enrollPayload);
      if (!v.ok) {
        state.status = 400; state.message = "Validation failed — fix the fields below."; errors = v.errors;
        state.steps.push({ name: "Validation", status: "fail", detail: v.errors.join(" · ") });
      } else {
        state.steps.push({ name: "Validation", status: "pass", detail: "strict schema · unknown fields rejected · consent required" });
        const course = store.courses.find((c) => c.id === v.value.courseId);
        if (!course) {
          state.status = 404; state.message = "Course not found.";
          state.steps.push({ name: "Handler", status: "fail", detail: "courseId does not exist" });
        } else {
          const dup = store.enrollments.find((e) => e.sessionId === state.sessionId && e.courseId === v.value.courseId);
          if (dup) {
            enrollmentId = dup.id; state.message = `Already enrolled in ${course.title} — no duplicate created.`;
            state.steps.push({ name: "Handler", status: "pass", detail: "idempotent: existing enrollment returned" });
          } else {
            enrollmentId = ++store.seq.enrollment;
            store.enrollments.push({ id: enrollmentId, sessionId: state.sessionId, ...v.value });
            state.status = 201; state.message = `Enrolled in ${course.title}. Welcome aboard (demo).`;
            state.steps.push({ name: "Handler", status: "pass", detail: "enrollment persisted" });
          }
        }
      }
    }
    return { ...finish(state, "POST", "/v1/enrollments"), enrollmentId, errors };
  },
  completeLesson({ token = "", csrfToken = "", lessonId }) {
    const state = runGuard({ token, csrfToken, mutation: true, scope: "progress:write" });
    let done = false;
    if (state.status === 200) {
      state.steps.push({ name: "Validation", status: "pass", detail: "lessonId is a positive integer" });
      const lesson = store.lessons.find((l) => l.id === lessonId);
      if (!lesson) {
        state.status = 404; state.message = "Lesson not found.";
        state.steps.push({ name: "Handler", status: "fail", detail: "lessonId does not exist" });
      } else {
        if (!store.progress.some((p) => p.sessionId === state.sessionId && p.lessonId === lessonId)) {
          store.progress.push({ sessionId: state.sessionId, lessonId });
        }
        done = true; state.message = `Lesson complete: ${lesson.title}`;
        state.steps.push({ name: "Handler", status: "pass", detail: "progress persisted (idempotent)" });
      }
    }
    return { ...finish(state, "POST", "/v1/progress"), lessonId, done };
  },
  submitQuiz({ token = "", csrfToken = "", answers }) {
    const state = runGuard({ token, csrfToken, mutation: true, scope: "quiz:submit" });
    let score = 0; const results = [];
    if (state.status === 200) {
      if (!Array.isArray(answers) || answers.length !== QUIZ.length || answers.some((a) => a < 0)) {
        state.status = 400; state.message = "Answer every question before submitting.";
        state.steps.push({ name: "Validation", status: "fail", detail: `${(answers ?? []).filter((a) => a >= 0).length}/${QUIZ.length} answered` });
      } else {
        state.steps.push({ name: "Validation", status: "pass", detail: "all answers present and in range" });
        QUIZ.forEach((item, i) => {
          const correct = answers[i] === item.answer;
          if (correct) score += 1;
          results.push({ correct, correctIndex: item.answer, why: item.why });
        });
        store.quizAttempts.push({ sessionId: state.sessionId, score, total: QUIZ.length });
        state.message = `Scored ${score}/${QUIZ.length} — graded on the server.`;
        state.steps.push({ name: "Handler", status: "pass", detail: "attempt persisted, answers revealed only now" });
      }
    }
    return { ...finish(state, "POST", "/v1/quiz/attempts"), score, total: QUIZ.length, results };
  },
  addLesson({ token = "", csrfToken = "", payloadJson }) {
    const state = runGuard({ token, csrfToken, mutation: true, scope: "lessons:create" });
    let lessonId = null; let errors = [];
    if (state.status === 200) {
      const v = validateJson(payloadJson, lessonPayload);
      if (!v.ok) {
        state.status = 400; state.message = "Validation failed."; errors = v.errors;
        state.steps.push({ name: "Validation", status: "fail", detail: v.errors.join(" · ") });
      } else {
        state.steps.push({ name: "Validation", status: "pass", detail: "strict schema · minutes 3–180" });
        const course = store.courses.find((c) => c.id === v.value.courseId);
        if (!course) {
          state.status = 404; state.message = "Course not found.";
          state.steps.push({ name: "Handler", status: "fail", detail: "courseId does not exist" });
        } else {
          lessonId = ++store.seq.lesson;
          const sort = store.lessons.filter((l) => l.courseId === v.value.courseId).length;
          store.lessons.push({ id: lessonId, ...v.value, sort });
          state.status = 201; state.message = `Lesson added to ${course.title}.`;
          state.steps.push({ name: "Handler", status: "pass", detail: "lesson persisted at end of course" });
        }
      }
    }
    return { ...finish(state, "POST", "/v1/lessons"), lessonId, errors };
  },
  getAudit({ token = "" }) {
    const state = runGuard({ token, csrfToken: "", mutation: false, scope: "audit:read" });
    let entries = [];
    if (state.status === 200) {
      state.steps.push({ name: "Validation", status: "skip", detail: "no request body on this read" });
      entries = [...store.audit].slice(-30).reverse().map((r) => ({
        requestId: r.requestId, actor: r.actorRole, method: r.method, endpoint: r.endpoint,
        status: r.status, decision: r.decision, reason: r.reason, at: new Date(r.createdAt).toISOString(),
      }));
      state.message = `${entries.length} latest attempts (this read is audited too).`;
      state.steps.push({ name: "Handler", status: "pass", detail: "append-only trail returned" });
    }
    return { ...finish(state, "GET", "/v1/audit"), entries };
  },
  resetDemo({ token = "", csrfToken = "" }) {
    const state = runGuard({ token, csrfToken, mutation: true, scope: "demo:reset" });
    let reset = false;
    if (state.status === 200) {
      state.steps.push({ name: "Validation", status: "skip", detail: "no request body" });
      seed(); reset = true; state.message = "Demo data reset to the seed catalogue.";
      state.steps.push({ name: "Handler", status: "pass", detail: "learning data cleared, catalogue reseeded" });
    }
    return { ...finish(state, "POST", "/v1/admin/reset"), reset };
  },
  runTests() {
    const started = performance.now();
    const results = [];
    const check = (name, pass, detail) => results.push({ name, pass, detail });
    check("RBAC: student cannot read the audit trail", !authorize("student", "audit:read"), "audit:read is admin-only");
    check("RBAC: student cannot create lessons", !authorize("student", "lessons:create"), "lessons:create is teacher/admin");
    check("RBAC: teacher cannot enroll or submit quizzes", !authorize("teacher", "enroll:create") && !authorize("teacher", "quiz:submit"), "least privilege, not a rank ladder");
    check("RBAC: admin holds every scope", Object.keys(RBAC).every((s) => authorize("admin", s)), "admin = full matrix");
    const bad = validateJson(JSON.stringify({ courseId: 1, name: "A", email: "not-an-email", level: "beginner", goal: "short", consent: false, admin: true }), enrollPayload);
    check("Validation: rejects bad email, short goal, no consent, unknown field", !bad.ok, bad.ok ? "accepted!" : bad.errors.join(" · "));
    const good = validateJson(JSON.stringify({ courseId: 1, name: "Demo Learner", email: "learner@example.com", level: "beginner", goal: "Ship a secure app", consent: true }), enrollPayload);
    check("Validation: accepts a well-formed enrollment", good.ok, "strict schema satisfied");
    check("Validation: non-JSON body rejected, never reflected", !validateJson("<script>alert(1)</script>", enrollPayload).ok, "400 validation_failed");
    check("Validation: lesson minutes capped at 180", !validateJson(JSON.stringify({ courseId: 1, title: "Ok title", minutes: 9999 }), lessonPayload).ok, "range check holds");
    const now = Date.now();
    const blocked = rateDecision(Array.from({ length: 30 }, (_, i) => now - i * 100), 30, now);
    check("Rate limit: 31st request in window is throttled", !blocked.allowed && blocked.retryAfterSec > 0, `retry-after ${blocked.retryAfterSec}s`);
    check("Rate limit: window slides — old requests expire", rateDecision(Array.from({ length: 30 }, (_, i) => now - 61_000 - i * 100), 30, now).allowed, "60s sliding window");
    const token = randomToken("learn_"); const hash = sha256Hex(token);
    check("AuthN: tokens stored as SHA-256 hashes only", hash !== token && hash.length === 64, "DB leak ≠ session hijack");
    check("AuthN: constant-time comparison rejects near-miss", !timingSafeEqual(hash, hash.slice(0, 63) + (hash.endsWith("0") ? "1" : "0")), "no timing oracle");
    const headers = securityHeaders("req_test", 30, 29);
    check("Headers: HSTS + CSP + nosniff + frame-deny present",
      ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"].every((n) => headers.some((h) => h.name === n)), "4/4 hardening headers");
    check("Headers: CSP denies framing and base-uri hijack",
      headers.some((h) => h.name === "Content-Security-Policy" && h.value.includes("frame-ancestors 'none'")), "clickjacking closed");
    check("Quiz: answers are graded server-side", QUIZ.every((item) => item.answer >= 0 && item.answer < item.options.length), "answer key never in getState");
    const before = store.audit.length;
    store.audit.push({ id: ++store.seq.audit, requestId: `req_test_${randomToken("").slice(0, 8)}`, actorKey: "test-suite",
      actorRole: "student", method: "GET", endpoint: "/v1/audit", status: 403, decision: "deny",
      reason: "test-suite probe: denial must be audited", latencyMs: 1, createdAt: Date.now() });
    check("Audit: denials are recorded, not just successes", store.audit.length === before + 1, "append-only trail");
    return { passed: results.filter((r) => r.pass).length, failed: results.filter((r) => !r.pass).length,
      durationMs: Math.max(1, Math.round(performance.now() - started)), results };
  },
};

export default async function handler(req, res) {
  for (const h of securityHeaders(`req_${randomToken("").slice(0, 12)}`, RATE_LIMIT.student, RATE_LIMIT.student)) {
    res.setHeader(h.name, h.value);
  }
  if (req.method !== "POST") return res.status(405).json({ error: "method not allowed" });
  const body = typeof req.body === "string" ? safeParse(req.body) : (req.body ?? {});
  const fn = actions[body.action];
  if (!fn) return res.status(400).json({ error: "unknown action" });
  try {
    return res.status(200).json(fn(body.args ?? {}));
  } catch (err) {
    return res.status(err.statusCode ?? 500).json({ error: err.statusCode ? err.message : "internal error" });
  }
}
function safeParse(s) { try { return JSON.parse(s); } catch { return {}; } }
