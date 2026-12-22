import assert from "node:assert/strict";
import test from "node:test";
import handler, { authorize, rateDecision, validateJson, enrollPayload } from "../api/actions.js";

function call(action, args) {
  return new Promise((resolve) => {
    const res = {
      headers: {}, code: 0,
      setHeader(k, v) { this.headers[k] = v; },
      status(c) { this.code = c; return this; },
      json(body) { resolve({ code: this.code, headers: this.headers, body }); },
    };
    handler({ method: "POST", body: { action, args } }, res);
  });
}

test("RBAC matrix is least-privilege", () => {
  assert.equal(authorize("student", "audit:read"), false);
  assert.equal(authorize("teacher", "enroll:create"), false);
  assert.equal(authorize("teacher", "lessons:create"), true);
  assert.equal(authorize("admin", "audit:read"), true);
});

test("strict validation rejects unknown fields and bad input", () => {
  const bad = validateJson(JSON.stringify({ courseId: 1, name: "A", email: "nope", level: "beginner", goal: "short", consent: false, admin: true }), enrollPayload);
  assert.equal(bad.ok, false);
  assert.equal(validateJson("<script>alert(1)</script>", enrollPayload).ok, false);
});

test("rate limit window slides", () => {
  const now = Date.now();
  assert.equal(rateDecision(Array.from({ length: 30 }, (_, i) => now - i * 100), 30, now).allowed, false);
  assert.equal(rateDecision(Array.from({ length: 30 }, (_, i) => now - 61_000 - i * 100), 30, now).allowed, true);
});

test("full pipeline: session, CSRF denial, enroll, audit denial", async () => {
  const s = (await call("startSession", { role: "student" })).body;
  const payloadJson = JSON.stringify({ courseId: 1, name: "Demo Learner", email: "learner@example.com", level: "beginner", goal: "Ship a secure app", consent: true });
  const noCsrf = (await call("enroll", { token: s.token, csrfToken: "", payloadJson })).body;
  assert.equal(noCsrf.status, 403);
  const ok = (await call("enroll", { token: s.token, csrfToken: s.csrfToken, payloadJson })).body;
  assert.equal(ok.status, 201);
  const audit = (await call("getAudit", { token: s.token })).body;
  assert.equal(audit.status, 403);
  const state = (await call("getState", { token: s.token })).body;
  assert.equal(state.courses.length, 6);
  assert.ok(!("answer" in state.quiz[0]), "answer key must not ship");
});
