import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ApiResponse } from "./api";

type State = ApiResponse<typeof api, "getState">;
type Course = State["courses"][number];
type Session = ApiResponse<typeof api, "startSession">;
type Guard = { status: number; message: string; requestId: string; steps: { name: string; status: string; detail: string }[]; headers: { name: string; value: string }[] };
type Role = "student" | "teacher" | "admin";

const CATEGORIES = ["All", "Security", "Code", "Data", "Design"];
const CODE_TABS: { id: string; label: string; code: string }[] = [
  {
    id: "validation", label: "Validation",
    code: `// Strict boundary validation — unknown fields are rejected,
// so a forged { "admin": true } never reaches the handler.
const enrollPayload = z.strictObject({
  courseId: z.number().int().positive(),
  name: z.string().trim().min(2).max(60),
  email: z.string().trim().email().max(120),
  level: z.enum(["beginner", "intermediate", "advanced"]),
  goal: z.string().trim().min(8).max(160),
  consent: z.literal(true),
});

// Non-JSON bodies are rejected, never reflected back.
const result = enrollPayload.safeParse(JSON.parse(raw));
if (!result.success) return reply(400, result.error.issues);`,
  },
  {
    id: "headers", label: "Headers",
    code: `// Sent on every API response (see the live list in Security).
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cache-Control: no-store
X-RateLimit-Limit / X-RateLimit-Remaining / Retry-After

// The HTML page itself ships a page CSP (default-src 'self')
// at the edge; the API needs none of it, so it gets 'none'.`,
  },
  {
    id: "auth", label: "Auth guard",
    code: `// Demo sessions stand in for real auth here — no password,
// no login form, no secret. The guard is the real shape:
async function guard(req, scope) {
  const session = await findByTokenHash(sha256(req.token));
  if (!session || session.revoked) return deny(401);
  if (session.expiresAt < now()) return deny(401); // 15 min TTL
  if (!rateLimit(session, window60s)) return deny(429);
  if (!RBAC[scope].includes(session.role)) return deny(403);
  if (isMutation(req) && !timingSafeEqual(
        session.csrfHash, sha256(req.csrfToken))) return deny(403);
  return allow(session); // every branch writes an audit row
}`,
  },
  {
    id: "pipeline", label: "Pipeline GitHub → Vercel",
    code: `# .github/workflows/ci.yml — merge only on green
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: bun install --frozen-lockfile
      - run: bun run typecheck
      - run: bun test            # RBAC, validation, rate limit
      - run: bun run build
# Vercel: GitHub integration deploys main to production,
# every PR gets a preview URL. Secrets live in Vercel env
# vars — never in the repo, never in the client bundle.`,
  },
];

function statusTone(status: number) {
  if (status < 300) return "var(--accent)";
  if (status === 429) return "var(--accent2)";
  return "var(--danger)";
}

export function App() {
  const queryClient = useQueryClient();
  const [session, setSession] = useState<Session | null>(null);
  const [revokedToken, setRevokedToken] = useState("");
  const [omitCsrf, setOmitCsrf] = useState(false);
  const [injectAdmin, setInjectAdmin] = useState(false);
  const [last, setLast] = useState<(Guard & { title: string; errors?: string[] }) | null>(null);
  const [filter, setFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [answers, setAnswers] = useState<number[]>([-1, -1, -1, -1]);
  const [quizResult, setQuizResult] = useState<ApiResponse<typeof api, "submitQuiz"> | null>(null);
  const [audit, setAudit] = useState<ApiResponse<typeof api, "getAudit">["entries"]>([]);
  const [tests, setTests] = useState<ApiResponse<typeof api, "runTests"> | null>(null);
  const [codeTab, setCodeTab] = useState("validation");
  const [busy, setBusy] = useState("");
  const [form, setForm] = useState({ name: "", email: "", level: "beginner", goal: "", consent: false });
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [lessonForm, setLessonForm] = useState({ title: "", minutes: 15 });
  const heroRef = useRef<HTMLDivElement>(null);
  const startedRef = useRef(false);

  const token = session?.token ?? revokedToken;
  const csrf = omitCsrf ? "" : (session?.csrfToken ?? "");

  const state = useQuery({
    queryKey: ["state", token],
    queryFn: () => api.getState({ token }),
  });
  const data = state.data;
  const courses = useMemo(() => data?.courses ?? [], [data]);
  const selected: Course | undefined = courses.find((c) => c.id === selectedId) ?? courses[0];
  const totalLessons = courses.reduce((n, c) => n + c.lessons.length, 0);
  const doneCount = data?.myLessonIds.length ?? 0;
  const pct = totalLessons ? Math.round((doneCount / totalLessons) * 100) : 0;

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["state"] });

  const start = useMutation({
    mutationFn: (role: Role) => api.startSession({ role }),
    onSuccess: (s) => { setSession(s); setRevokedToken(""); setQuizResult(null); setAudit([]); },
  });

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    start.mutate("student");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Shared-object hero: the same "lesson passport" card drifts, tilts and
  // settles as you scroll toward the catalogue. Transform only, rAF-throttled,
  // fully disabled under reduced motion. Content is visible regardless.
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let raf = 0;
    const onScroll = () => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        const el = heroRef.current;
        if (!el) return;
        const p = Math.min(window.scrollY / 420, 1);
        el.style.transform = `translateY(${p * 34}px) rotate(${-2 + p * 4}deg) scale(${1 - p * 0.05})`;
        el.style.opacity = String(1 - p * 0.12);
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => { window.removeEventListener("scroll", onScroll); cancelAnimationFrame(raf); };
  }, []);

  async function run<T extends Guard>(title: string, fn: () => Promise<T & { errors?: string[] }>): Promise<T | null> {
    setBusy(title);
    try {
      const result = await fn();
      setLast({ ...result, title });
      await refresh();
      return result;
    } catch {
      setLast({ title, status: 0, message: "Network error — please retry.", requestId: "—", steps: [], headers: [] });
      return null;
    } finally { setBusy(""); }
  }

  const visibleCourses = courses.filter((c) =>
    (filter === "All" || c.category === filter) &&
    (c.title + c.blurb + c.category).toLowerCase().includes(search.trim().toLowerCase()));

  function validateForm() {
    const e: Record<string, string> = {};
    if (form.name.trim().length < 2) e.name = "Name needs at least 2 characters.";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) e.email = "Enter an email like name@example.com.";
    if (form.goal.trim().length < 8) e.goal = "Goal needs at least 8 characters.";
    if (!form.consent) e.consent = "Tick consent to enroll (demo).";
    setFormErrors(e);
    return Object.keys(e).length === 0;
  }

  const ring = 2 * Math.PI * 34;

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      
      <header className="sticky top-0 z-20 border-b border-[var(--border)] bg-[var(--bg)]/95 pt-safe backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center gap-3 px-4 py-3">
          <div aria-hidden className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-[var(--ink)] text-lg font-bold text-[var(--bg)]">L</div>
          <div className="min-w-0 flex-1">
            <p className="display truncate text-lg font-bold leading-tight">Lumen Learn</p>
            <p className="truncate text-xs text-[var(--dim)]">Secure learning platform · fictional demo concept</p>
          </div>
          <span className="shrink-0 rounded-full border border-[var(--accent2)] px-2.5 py-1 text-xs font-bold text-[var(--accent2)]">DEMO</span>
        </div>
        <nav aria-label="Sections" className="mx-auto flex max-w-6xl gap-2 overflow-x-auto px-4 pb-3">
          {[["Catalogue", "#catalogue"], ["Learn", "#learn"], ["Quiz", "#quiz"], ["Enroll", "#enroll"], ["Security", "#security"], ["Code", "#code"], ["Tests", "#tests"], ["Architecture", "#architecture"]].map(([label, href]) => (
            <a key={href} href={href} className="shrink-0 rounded-full bg-[var(--surface)] px-3 py-1.5 text-sm font-semibold ring-1 ring-[var(--border)]">{label}</a>
          ))}
        </nav>
      </header>

      <main className="mx-auto max-w-6xl px-4 pb-16">
        {/* ---------- HERO ---------- */}
        <section className="grid items-center gap-8 py-10 md:grid-cols-2 md:py-16">
          <div>
            <p className="mono text-xs font-bold uppercase tracking-widest text-[var(--accent)]">Fullstack security showcase</p>
            <h1 className="display mt-3 text-4xl font-bold leading-[1.05] md:text-5xl">
              Learn anything.<br />Trust every request.
            </h1>
            <p className="mt-4 max-w-prose text-base text-[var(--dim)]">
              A fictional online learning platform where the security is not a slide — it runs.
              Pick a role, enroll, finish lessons, take the quiz, then try to break the rules
              and watch the pipeline say no, on the record.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <a href="#catalogue" className="lift rounded-full bg-[var(--accent)] px-5 py-3 font-bold text-[var(--on-accent)]">Browse courses</a>
              <a href="#security" className="lift rounded-full bg-[var(--surface)] px-5 py-3 font-bold ring-1 ring-[var(--border)]">See the pipeline</a>
            </div>
            <p className="mt-4 text-sm text-[var(--dim)]">
              No real login, password, payment or client data. Demo sessions only — every
              number below is a live counter from this demo database.
            </p>
            {data && (
              <dl className="mt-6 grid grid-cols-3 gap-3 text-center">
                {[
                  [`${data.stats.requests}`, "pipeline requests"],
                  [`${data.stats.denied}`, "denied + audited"],
                  [`${data.stats.enrollments}`, "demo enrollments"],
                ].map(([v, l]) => (
                  <div key={l} className="rounded-2xl bg-[var(--surface)] p-3 ring-1 ring-[var(--border)]">
                    <dt className="order-2 text-xs text-[var(--dim)]">{l}</dt>
                    <dd className="display text-2xl font-bold">{v}</dd>
                  </div>
                ))}
              </dl>
            )}
          </div>

          {/* Shared object: the lesson passport */}
          <div ref={heroRef} className="hero-card mx-auto w-full max-w-md">
            <div className="floaty rounded-[28px] bg-[var(--ink)] p-6 text-[var(--bg)] shadow-2xl">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="mono text-xs uppercase tracking-widest opacity-70">Lesson passport</p>
                  <p className="display mt-1 text-2xl font-bold">{session ? `${session.role[0]?.toUpperCase()}${session.role.slice(1)} session` : "No session"}</p>
                  <p className="mt-1 text-sm opacity-80">
                    {session ? `Expires ${new Date(session.expiresAt).toLocaleTimeString()} · ${session.rateLimit} req/min` : revokedToken ? "Revoked — try an action and watch the 401." : "Starting demo session…"}
                  </p>
                </div>
                <div className="relative h-20 w-20 shrink-0" role="img" aria-label={`Overall progress ${pct} percent`}>
                  <svg viewBox="0 0 84 84" className="h-20 w-20 -rotate-90">
                    <circle cx="42" cy="42" r="34" fill="none" strokeWidth="9" className="stroke-white/20" />
                    <circle cx="42" cy="42" r="34" fill="none" strokeWidth="9" strokeLinecap="round"
                      className="stroke-[var(--accent2)]" strokeDasharray={ring} strokeDashoffset={ring - (ring * pct) / 100} />
                  </svg>
                  <span className="absolute inset-0 grid place-items-center font-bold">{pct}%</span>
                </div>
              </div>
              <p className="mt-4 text-sm opacity-85">{doneCount} of {totalLessons} lessons complete in this session · {data?.myCourseIds.length ?? 0} enrolled{data && data.myQuizBest >= 0 ? ` · quiz best ${data.myQuizBest}/4` : ""}</p>
              <div className="mt-4 flex flex-wrap gap-1.5">
                {(session?.scopes ?? ["courses:read"]).map((s) => (
                  <span key={s} className="mono rounded-full bg-white/10 px-2 py-0.5 text-xs">{s}</span>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ---------- ROLE / SESSION ---------- */}
        <section aria-labelledby="role-h" className="rounded-[24px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)] md:p-7">
          <h2 id="role-h" className="display text-2xl font-bold">1 · Choose a role (demo session, no login)</h2>
          <p className="mt-2 text-sm text-[var(--dim)]">
            The server issues a token + CSRF token and stores only their SHA-256 hashes, with a
            15-minute expiry. Switch roles to feel least privilege: teachers cannot enroll,
            students cannot read the audit log.
          </p>
          <div className="mt-4 flex flex-wrap gap-2" role="group" aria-label="Demo role">
            {(["student", "teacher", "admin"] as Role[]).map((role) => (
              <button key={role} type="button" disabled={start.isPending}
                onClick={() => start.mutate(role)}
                aria-pressed={session?.role === role}
                className={`lift rounded-full px-5 py-2.5 font-bold capitalize ring-1 ${session?.role === role ? "bg-[var(--accent)] text-[var(--on-accent)] ring-[var(--accent)]" : "bg-[var(--surface2)] ring-[var(--border)]"}`}>
                {role}
              </button>
            ))}
            <button type="button" disabled={!session}
              onClick={async () => {
                if (!session) return;
                await api.endSession({ token: session.token });
                setRevokedToken(session.token); setSession(null); await refresh();
              }}
              className="lift rounded-full bg-[var(--surface2)] px-5 py-2.5 font-bold text-[var(--danger)] ring-1 ring-[var(--border)] disabled:opacity-50">
              Revoke session
            </button>
          </div>
          <div className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={omitCsrf} onChange={(e) => setOmitCsrf(e.target.checked)} className="h-5 w-5 accent-[var(--accent)]" />
              Omit CSRF token on mutations (attack simulation)
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={injectAdmin} onChange={(e) => setInjectAdmin(e.target.checked)} className="h-5 w-5 accent-[var(--accent)]" />
              Inject <span className="mono text-xs">"admin": true</span> into enrollment payload
            </label>
          </div>
          {last && (
            <div className="mt-5 rounded-2xl bg-[var(--surface2)] p-4" role="status" aria-live="polite">
              <p className="flex flex-wrap items-center gap-2 font-bold">
                <span className="mono rounded-md px-2 py-0.5 text-sm text-white" style={{ background: statusTone(last.status) }}>{last.status || "ERR"}</span>
                {last.title} — {last.message}
              </p>
              {last.errors && last.errors.length > 0 && (
                <ul className="mt-2 list-inside list-disc text-sm text-[var(--danger)]">
                  {last.errors.map((e) => <li key={e}>{e}</li>)}
                </ul>
              )}
              {last.steps.length > 0 && (
                <ol className="mt-3 grid gap-1.5 sm:grid-cols-2">
                  {last.steps.map((s) => (
                    <li key={s.name} className="flex gap-2 text-sm">
                      <span aria-hidden>{s.status === "pass" ? "✓" : s.status === "fail" ? "✕" : "–"}</span>
                      <span><strong>{s.name}:</strong> <span className="text-[var(--dim)]">{s.detail}</span></span>
                    </li>
                  ))}
                </ol>
              )}
              <p className="mono mt-3 text-xs text-[var(--dim)]">{last.requestId} · full headers in the Security section</p>
            </div>
          )}
        </section>

        {/* ---------- CATALOGUE ---------- */}
        <section id="catalogue" aria-labelledby="cat-h" className="scroll-mt-32 py-12">
          <h2 id="cat-h" className="display text-3xl font-bold">2 · Course catalogue</h2>
          <p className="mt-2 text-sm text-[var(--dim)]">Fictional demo courses, served from the database. Progress bars are your session's real completions.</p>
          <div className="mt-5 flex flex-col gap-3 sm:flex-row sm:items-center">
            <div className="flex flex-wrap gap-2" role="group" aria-label="Category filter">
              {CATEGORIES.map((c) => (
                <button key={c} type="button" onClick={() => setFilter(c)} aria-pressed={filter === c}
                  className={`lift rounded-full px-4 py-2 text-sm font-bold ring-1 ${filter === c ? "bg-[var(--ink)] text-[var(--bg)] ring-[var(--ink)]" : "bg-[var(--surface)] ring-[var(--border)]"}`}>
                  {c}
                </button>
              ))}
            </div>
            <label className="flex-1">
              <span className="sr-only">Search courses</span>
              <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search courses…"
                className="w-full rounded-full bg-[var(--surface)] px-4 py-2.5 ring-1 ring-[var(--border)]" />
            </label>
          </div>

          {state.isPending && <p className="mt-8 text-[var(--dim)]">Loading catalogue…</p>}
          {state.isError && <p className="mt-8 font-semibold text-[var(--danger)]">Could not load the catalogue. <button type="button" className="underline" onClick={() => state.refetch()}>Retry</button></p>}
          {!state.isPending && visibleCourses.length === 0 && <p className="mt-8 text-[var(--dim)]">No courses match that search.</p>}

          <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {visibleCourses.map((c) => {
              const done = c.lessons.filter((l) => data?.myLessonIds.includes(l.id)).length;
              const minutes = c.lessons.reduce((n, l) => n + l.minutes, 0);
              const enrolled = data?.myCourseIds.includes(c.id);
              return (
                <article key={c.id} className={`lift flex min-w-0 flex-col rounded-[22px] bg-[var(--surface)] p-5 ring-1 ${selected?.id === c.id ? "ring-2 ring-[var(--accent)]" : "ring-[var(--border)]"}`}>
                  <div className="flex items-center gap-2 text-xs font-bold">
                    <span className="rounded-full px-2.5 py-1 text-white" style={{ background: c.accent }}>{c.category}</span>
                    <span className="text-[var(--dim)]">{c.level} · {c.lessons.length} lessons · {minutes} min</span>
                    {enrolled && <span className="ml-auto text-[var(--accent)]">Enrolled ✓</span>}
                  </div>
                  <h3 className="display mt-3 text-xl font-bold leading-snug">{c.title}</h3>
                  <p className="mt-2 flex-1 text-sm text-[var(--dim)]">{c.blurb}</p>
                  <div className="mt-4" aria-label={`${done} of ${c.lessons.length} lessons complete`}>
                    <div className="h-2 overflow-hidden rounded-full bg-[var(--surface2)]">
                      <div className="bar-fill h-full rounded-full" style={{ background: c.accent, transform: `scaleX(${c.lessons.length ? done / c.lessons.length : 0})`, width: "100%" }} />
                    </div>
                    <p className="mt-1.5 text-xs text-[var(--dim)]">{done}/{c.lessons.length} lessons complete</p>
                  </div>
                  <button type="button" onClick={() => { setSelectedId(c.id); document.getElementById("learn")?.scrollIntoView({ behavior: "smooth" }); }}
                    className="lift mt-4 rounded-full bg-[var(--ink)] px-4 py-2.5 font-bold text-[var(--bg)]">
                    Open course
                  </button>
                </article>
              );
            })}
          </div>
        </section>

        {/* ---------- LEARN / PROGRESS + TEACHER ---------- */}
        {selected && (
          <section id="learn" aria-labelledby="learn-h" className="scroll-mt-32 rounded-[24px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)] md:p-7">
            <p className="mono text-xs font-bold uppercase tracking-widest" style={{ color: selected.accent }}>{selected.category} · {selected.level}</p>
            <h2 id="learn-h" className="display mt-1 text-3xl font-bold">{selected.title}</h2>
            <p className="mt-2 max-w-prose text-sm text-[var(--dim)]">{selected.blurb} Completing a lesson is a protected mutation: student role + CSRF + rate limit, audited either way. Try it as a teacher.</p>
            <ol className="mt-5 grid gap-2.5">
              {selected.lessons.map((lesson, i) => {
                const done = data?.myLessonIds.includes(lesson.id);
                return (
                  <li key={lesson.id} className="flex min-w-0 items-center gap-3 rounded-2xl bg-[var(--surface2)] p-3.5">
                    <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-full font-bold text-white" style={{ background: done ? "var(--accent)" : selected.accent }}>
                      {done ? "✓" : i + 1}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-semibold">{lesson.title}</span>
                      <span className="text-xs text-[var(--dim)]">{lesson.minutes} min{done ? " · complete" : ""}</span>
                    </span>
                    <button type="button" disabled={busy !== ""}
                      onClick={() => run(`Complete lesson`, () => api.completeLesson({ token, csrfToken: csrf, lessonId: lesson.id }))}
                      className="lift shrink-0 rounded-full bg-[var(--surface)] px-4 py-2 text-sm font-bold ring-1 ring-[var(--border)] disabled:opacity-50">
                      {done ? "Done ✓" : "Complete"}
                    </button>
                  </li>
                );
              })}
            </ol>

            <div className="mt-7 border-t border-[var(--border)] pt-5">
              <h3 className="display text-xl font-bold">Teacher studio — add a lesson</h3>
              <p className="mt-1 text-sm text-[var(--dim)]">Scope <span className="mono text-xs">lessons:create</span> (teacher/admin). As a student this returns an audited 403.</p>
              <form className="mt-3 flex flex-col gap-2.5 sm:flex-row" onSubmit={(e) => {
                e.preventDefault();
                void run("Add lesson", () => api.addLesson({
                  token, csrfToken: csrf,
                  payloadJson: JSON.stringify({ courseId: selected.id, title: lessonForm.title, minutes: lessonForm.minutes }),
                })).then((r) => { if (r && r.status < 300) setLessonForm({ title: "", minutes: 15 }); });
              }}>
                <label className="flex-1">
                  <span className="sr-only">New lesson title</span>
                  <input value={lessonForm.title} onChange={(e) => setLessonForm({ ...lessonForm, title: e.target.value })}
                    placeholder="New lesson title (min 4 chars)" className="w-full rounded-xl bg-[var(--surface2)] px-4 py-2.5 ring-1 ring-[var(--border)]" />
                </label>
                <label>
                  <span className="sr-only">Minutes</span>
                  <input type="number" min={3} max={180} value={lessonForm.minutes}
                    onChange={(e) => setLessonForm({ ...lessonForm, minutes: Number(e.target.value) })}
                    className="w-28 rounded-xl bg-[var(--surface2)] px-4 py-2.5 ring-1 ring-[var(--border)]" />
                </label>
                <button type="submit" disabled={busy !== ""} className="lift rounded-xl bg-[var(--accent)] px-5 py-2.5 font-bold text-[var(--on-accent)] disabled:opacity-50">Add lesson</button>
              </form>
            </div>
          </section>
        )}

        {/* ---------- QUIZ ---------- */}
        <section id="quiz" aria-labelledby="quiz-h" className="scroll-mt-32 py-12">
          <h2 id="quiz-h" className="display text-3xl font-bold">3 · Security quiz, graded on the server</h2>
          <p className="mt-2 max-w-prose text-sm text-[var(--dim)]">
            Questions ship without answers; the answer key never leaves the server until you
            submit. Scope <span className="mono text-xs">quiz:submit</span> (student/admin).
          </p>
          <div className="mt-6 grid gap-4 lg:grid-cols-2">
            {(data?.quiz ?? []).map((item, qi) => (
              <fieldset key={item.q} className="min-w-0 rounded-[22px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)]">
                <legend className="display px-1 text-lg font-bold">Q{qi + 1}. {item.q}</legend>
                <div className="mt-2 grid gap-2">
                  {item.options.map((opt, oi) => {
                    const result = quizResult?.results[qi];
                    const isCorrect = result && result.correctIndex === oi;
                    const isWrongPick = result && answers[qi] === oi && !result.correct;
                    return (
                      <label key={opt} className={`flex cursor-pointer items-start gap-2.5 rounded-xl p-3 text-sm ring-1 ${isCorrect ? "bg-[var(--accent)]/15 ring-[var(--accent)]" : isWrongPick ? "bg-[var(--danger)]/10 ring-[var(--danger)]" : "bg-[var(--surface2)] ring-transparent"}`}>
                        <input type="radio" name={`quiz-${qi}`} checked={answers[qi] === oi}
                          onChange={() => { const next = [...answers]; next[qi] = oi; setAnswers(next); }}
                          className="mt-0.5 h-5 w-5 shrink-0 accent-[var(--accent)]" />
                        <span>{opt}{isCorrect ? " ✓" : isWrongPick ? " ✕" : ""}</span>
                      </label>
                    );
                  })}
                </div>
                {quizResult?.results[qi] && <p className="mt-3 text-sm text-[var(--dim)]">{quizResult.results[qi]?.why}</p>}
              </fieldset>
            ))}
          </div>
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <button type="button" disabled={busy !== ""}
              onClick={async () => {
                const r = await run("Submit quiz", () => api.submitQuiz({ token, csrfToken: csrf, answers }));
                if (r && r.results.length) setQuizResult(r);
              }}
              className="lift rounded-full bg-[var(--accent)] px-6 py-3 font-bold text-[var(--on-accent)] disabled:opacity-50">
              Submit quiz
            </button>
            {quizResult && quizResult.status < 300 && (
              <p className="display text-xl font-bold" role="status">Score {quizResult.score}/{quizResult.total}</p>
            )}
            <button type="button" onClick={() => { setAnswers([-1, -1, -1, -1]); setQuizResult(null); }}
              className="lift rounded-full bg-[var(--surface)] px-5 py-3 font-bold ring-1 ring-[var(--border)]">Reset answers</button>
          </div>
        </section>

        {/* ---------- ENROLL ---------- */}
        <section id="enroll" aria-labelledby="enroll-h" className="scroll-mt-32 rounded-[24px] bg-[var(--ink)] p-5 text-[var(--bg)] md:p-7">
          <h2 id="enroll-h" className="display text-3xl font-bold">4 · Enrollment, validated twice</h2>
          <p className="mt-2 max-w-prose text-sm opacity-85">
            Client validation for kindness, strict server validation for truth — unknown fields,
            bad emails and missing consent are rejected with field-level errors. Enrolling twice
            is idempotent. Demo only: nothing is emailed, charged or shared.
          </p>
          <form className="mt-6 grid gap-4 sm:grid-cols-2" noValidate onSubmit={(e) => {
            e.preventDefault();
            if (!selected || !validateForm()) return;
            const payload: Record<string, unknown> = {
              courseId: selected.id, name: form.name.trim(), email: form.email.trim(),
              level: form.level, goal: form.goal.trim(), consent: form.consent,
            };
            if (injectAdmin) payload.admin = true;
            void run("Enroll", () => api.enroll({ token, csrfToken: csrf, payloadJson: JSON.stringify(payload) }));
          }}>
            <label className="grid gap-1.5 text-sm font-semibold">
              Course
              <select aria-label="Course to enroll in" value={selected?.id ?? ""}
                onChange={(e) => setSelectedId(Number(e.target.value))}
                className="rounded-xl bg-[var(--surface)] px-4 py-2.5 font-normal text-[var(--text)]">
                {courses.map((c) => <option key={c.id} value={c.id}>{c.title}</option>)}
              </select>
            </label>
            <label className="grid gap-1.5 text-sm font-semibold">
              Level
              <select aria-label="Your level" value={form.level} onChange={(e) => setForm({ ...form, level: e.target.value })}
                className="rounded-xl bg-[var(--surface)] px-4 py-2.5 font-normal text-[var(--text)]">
                <option value="beginner">Beginner</option>
                <option value="intermediate">Intermediate</option>
                <option value="advanced">Advanced</option>
              </select>
            </label>
            <label className="grid gap-1.5 text-sm font-semibold">
              Full name
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="Demo Learner" autoComplete="name"
                className="rounded-xl bg-[var(--surface)] px-4 py-2.5 font-normal text-[var(--text)]" />
              {formErrors.name && <span className="font-normal text-red-300">{formErrors.name}</span>}
            </label>
            <label className="grid gap-1.5 text-sm font-semibold">
              Email
              <input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })}
                placeholder="learner@example.com" autoComplete="email"
                className="rounded-xl bg-[var(--surface)] px-4 py-2.5 font-normal text-[var(--text)]" />
              {formErrors.email && <span className="font-normal text-red-300">{formErrors.email}</span>}
            </label>
            <label className="grid gap-1.5 text-sm font-semibold sm:col-span-2">
              Your goal
              <input value={form.goal} onChange={(e) => setForm({ ...form, goal: e.target.value })}
                placeholder="Ship a secure app I can defend in review"
                className="rounded-xl bg-[var(--surface)] px-4 py-2.5 font-normal text-[var(--text)]" />
              {formErrors.goal && <span className="font-normal text-red-300">{formErrors.goal}</span>}
            </label>
            <label className="flex items-start gap-2.5 text-sm sm:col-span-2">
              <input type="checkbox" checked={form.consent} onChange={(e) => setForm({ ...form, consent: e.target.checked })}
                className="mt-0.5 h-5 w-5 shrink-0 accent-[var(--accent)]" />
              <span>I understand this is a fictional demo and my entry stays in this demo database.
                {formErrors.consent && <span className="block text-red-300">{formErrors.consent}</span>}</span>
            </label>
            <div className="sm:col-span-2">
              <button type="submit" disabled={busy !== ""} className="lift rounded-full bg-[var(--accent)] px-7 py-3 font-bold text-[var(--on-accent)] disabled:opacity-50">
                {busy === "Enroll" ? "Enrolling…" : `Enroll in ${selected?.title ?? "course"}`}
              </button>
            </div>
          </form>
        </section>

        {/* ---------- SECURITY ---------- */}
        <section id="security" aria-labelledby="sec-h" className="scroll-mt-32 py-12">
          <h2 id="sec-h" className="display text-3xl font-bold">5 · The security pipeline</h2>
          <p className="mt-2 max-w-prose text-sm text-[var(--dim)]">
            Every protected action runs the same gauntlet. Any stage can stop the request with a
            precise status — and the denial is written to the audit log, not swept away.
          </p>
          <ol className="mt-6 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["AuthN", "Hashed token, 15-min TTL, server-side revocation. Tampered or revoked → 401."],
              ["Rate limit", "Sliding 60s window per session (student/teacher 30, admin 40). Over budget → 429 + Retry-After."],
              ["AuthZ (RBAC)", "Least-privilege scopes per role, checked on the server every time. Wrong role → 403."],
              ["CSRF", "Double-submit token on every mutation. Missing or mismatched → 403."],
              ["Validation", "Strict schemas; unknown fields, bad types and non-JSON → 400 with field errors."],
              ["Handler", "Real queries only after every control passes. Idempotent writes where it matters."],
              ["Audit", "Append-only log: request id, actor, decision, reason, latency — denials included."],
              ["Headers", "HSTS, CSP, nosniff, frame-deny, no-referrer, no-store on every response."],
            ].map(([name, detail], i) => (
              <li key={name} className="min-w-0 rounded-[20px] bg-[var(--surface)] p-4 ring-1 ring-[var(--border)]">
                <p className="mono text-xs font-bold text-[var(--accent)]">STEP {i + 1}</p>
                <h3 className="display mt-1 text-lg font-bold">{name}</h3>
                <p className="mt-1 text-sm text-[var(--dim)]">{detail}</p>
              </li>
            ))}
          </ol>

          <div className="mt-6 grid gap-4 lg:grid-cols-2">
            <div className="min-w-0 rounded-[22px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)]">
              <h3 className="display text-xl font-bold">RBAC matrix</h3>
              <div className="mt-3 max-w-full overflow-x-auto">
                <table className="w-full min-w-[420px] text-left text-sm">
                  <thead><tr className="text-[var(--dim)]"><th className="py-1.5 pr-3">Scope</th><th className="pr-3">Student</th><th className="pr-3">Teacher</th><th>Admin</th></tr></thead>
                  <tbody>
                    {[
                      ["enroll:create", 1, 0, 1], ["progress:write", 1, 0, 1], ["quiz:submit", 1, 0, 1],
                      ["lessons:create", 0, 1, 1], ["audit:read", 0, 0, 1], ["demo:reset", 0, 0, 1],
                    ].map(([scope, s, t, a]) => (
                      <tr key={scope as string} className="border-t border-[var(--border)]">
                        <td className="mono py-2 pr-3 text-xs">{scope}</td>
                        {[s, t, a].map((v, i) => <td key={i} className="pr-3">{v ? "✓" : "—"}</td>)}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-sm text-[var(--dim)]">Not a rank ladder: a teacher genuinely cannot enroll, and that 403 is a feature.</p>
            </div>

            <div className="min-w-0 rounded-[22px] bg-[var(--code-bg)] p-5 text-[var(--code-text)]">
              <h3 className="display text-xl font-bold text-white">Response headers {last ? `· last request ${last.status}` : ""}</h3>
              <ul className="mono mt-3 grid gap-1.5 break-all text-xs leading-relaxed">
                {(last?.headers ?? [
                  { name: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
                  { name: "Content-Security-Policy", value: "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" },
                  { name: "X-Content-Type-Options", value: "nosniff" },
                  { name: "X-Frame-Options", value: "DENY" },
                  { name: "Referrer-Policy", value: "no-referrer" },
                  { name: "Cache-Control", value: "no-store" },
                ]).map((h) => <li key={h.name}><span className="text-white">{h.name}:</span> {h.value}</li>)}
              </ul>
              <p className="mt-3 text-xs opacity-75">Run any action above and this list becomes that response's real headers, request id and rate-limit budget included.</p>
            </div>
          </div>

          {/* Audit */}
          <div className="mt-6 rounded-[22px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)]">
            <div className="flex flex-wrap items-center gap-3">
              <h3 className="display flex-1 text-xl font-bold">Audit log <span className="text-sm font-normal text-[var(--dim)]">(admin only — try it as a student first)</span></h3>
              <button type="button" disabled={busy !== ""}
                onClick={async () => {
                  const r = await run("Read audit log", () => api.getAudit({ token }));
                  if (r) setAudit(r.entries);
                }}
                className="lift rounded-full bg-[var(--ink)] px-5 py-2.5 font-bold text-[var(--bg)] disabled:opacity-50">Load audit log</button>
              <button type="button" disabled={busy !== ""}
                onClick={() => run("Reset demo", () => api.resetDemo({ token, csrfToken: csrf }))}
                className="lift rounded-full bg-[var(--surface2)] px-5 py-2.5 font-bold text-[var(--danger)] ring-1 ring-[var(--border)] disabled:opacity-50">Reset demo (admin)</button>
            </div>
            {audit.length > 0 ? (
              <ul className="mt-4 grid gap-2">
                {audit.slice(0, 12).map((e) => (
                  <li key={e.requestId + e.at} className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-xl bg-[var(--surface2)] px-3.5 py-2.5 text-sm">
                    <span className="mono font-bold" style={{ color: statusTone(e.status) }}>{e.status}</span>
                    <span className="mono text-xs">{e.method} {e.endpoint}</span>
                    <span className="capitalize text-[var(--dim)]">{e.actor}</span>
                    <span className="min-w-0 flex-1 break-words text-[var(--dim)]">{e.reason}</span>
                    <span className="mono text-xs text-[var(--dim)]">{new Date(e.at).toLocaleTimeString()}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-sm text-[var(--dim)]">Nothing loaded yet. Switch to admin, then load — your earlier denials will be in there.</p>
            )}
          </div>
        </section>

        {/* ---------- CODE TABS ---------- */}
        <section id="code" aria-labelledby="code-h" className="scroll-mt-32">
          <h2 id="code-h" className="display text-3xl font-bold">6 · The code behind the controls</h2>
          <div className="mt-5 flex flex-wrap gap-2" role="tablist" aria-label="Code samples">
            {CODE_TABS.map((t) => (
              <button key={t.id} type="button" role="tab" aria-selected={codeTab === t.id} onClick={() => setCodeTab(t.id)}
                className={`lift rounded-full px-4 py-2 text-sm font-bold ring-1 ${codeTab === t.id ? "bg-[var(--accent)] text-[var(--on-accent)] ring-[var(--accent)]" : "bg-[var(--surface)] ring-[var(--border)]"}`}>
                {t.label}
              </button>
            ))}
          </div>
          <pre className="mono mt-4 max-w-full overflow-x-auto rounded-[22px] bg-[var(--code-bg)] p-5 text-xs leading-relaxed text-[var(--code-text)]">
            {CODE_TABS.find((t) => t.id === codeTab)?.code}
          </pre>
        </section>

        {/* ---------- TESTS ---------- */}
        <section id="tests" aria-labelledby="tests-h" className="scroll-mt-32 py-12">
          <h2 id="tests-h" className="display text-3xl font-bold">7 · Tests against the real pipeline</h2>
          <p className="mt-2 max-w-prose text-sm text-[var(--dim)]">
            These run on the server against the same units your clicks just used — RBAC matrix,
            strict validation, sliding-window limits, token hashing, headers, audit-on-denial.
          </p>
          <button type="button" disabled={busy !== ""}
            onClick={async () => { setBusy("tests"); try { setTests(await api.runTests({})); await refresh(); } finally { setBusy(""); } }}
            className="lift mt-5 rounded-full bg-[var(--accent)] px-6 py-3 font-bold text-[var(--on-accent)] disabled:opacity-50">
            {busy === "tests" ? "Running…" : "Run test suite"}
          </button>
          {tests && (
            <div className="mt-5 rounded-[22px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)]" role="status">
              <p className="display text-xl font-bold">
                {tests.passed} passed · {tests.failed} failed <span className="text-sm font-normal text-[var(--dim)]">in {tests.durationMs} ms</span>
              </p>
              <ul className="mt-3 grid gap-2 sm:grid-cols-2">
                {tests.results.map((r) => (
                  <li key={r.name} className="flex min-w-0 gap-2 text-sm">
                    <span aria-hidden style={{ color: r.pass ? "var(--accent)" : "var(--danger)" }}>{r.pass ? "✓" : "✕"}</span>
                    <span className="min-w-0"><strong>{r.name}</strong><span className="block break-words text-[var(--dim)]">{r.detail}</span></span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* ---------- ARCHITECTURE / README ---------- */}
        <section id="architecture" aria-labelledby="arch-h" className="scroll-mt-32 rounded-[24px] bg-[var(--surface)] p-5 ring-1 ring-[var(--border)] md:p-7">
          <h2 id="arch-h" className="display text-3xl font-bold">Architecture (README)</h2>
          <pre className="mono mt-4 max-w-full overflow-x-auto rounded-2xl bg-[var(--code-bg)] p-4 text-xs leading-relaxed text-[var(--code-text)]">{`Phone-first React client (typed RPC, no answer keys, no secrets)
        │  demo session token + CSRF token
        ▼
AuthN → Rate limit → RBAC → CSRF → Validation → Handler → Audit
        │                                    │
        └──── headers on every response ─────┘
        ▼
SQLite: sessions (hashes) · courses · lessons
        enrollments · progress · quiz_attempts · audit_log`}</pre>
          <div className="mt-5 grid gap-4 text-sm md:grid-cols-2">
            <div>
              <h3 className="display text-lg font-bold">What is real here</h3>
              <ul className="mt-2 list-inside list-disc space-y-1.5 text-[var(--dim)]">
                <li>Server-side RBAC, CSRF, rate limiting and strict validation on every mutation.</li>
                <li>Tokens hashed at rest, 15-minute expiry, instant server-side revocation.</li>
                <li>Quiz graded server-side; enrollment and progress persisted per session.</li>
                <li>Append-only audit log including every denial; tests exercise the same units.</li>
              </ul>
            </div>
            <div>
              <h3 className="display text-lg font-bold">What is deliberately demo</h3>
              <ul className="mt-2 list-inside list-disc space-y-1.5 text-[var(--dim)]">
                <li>No login or password — roles are picked to exercise the controls.</li>
                <li>Fictional courses; no clients, reviews, ratings or invented statistics.</li>
                <li>No payment, email sending or third-party tracking of any kind.</li>
                <li>Production would add real identity (OIDC), per-user ownership checks and edge WAF rules.</li>
              </ul>
            </div>
          </div>
          <p className="mt-5 text-sm text-[var(--dim)]">
            Shipping it for real: GitHub Actions runs typecheck, tests and build on every push;
            Vercel deploys <span className="mono text-xs">main</span> to production and gives each pull request a preview URL.
            Secrets stay in platform environment variables — never in the repo or the client bundle.
          </p>
        </section>

        <footer className="py-10 text-center text-sm text-[var(--dim)]">
          <p><span className="pulse-dot mr-1.5 inline-block h-2 w-2 rounded-full bg-[var(--accent)]" aria-hidden />
            Lumen Learn is a fictional demo concept built to showcase secure fullstack architecture.</p>
          <p className="mt-1">No real courses, clients or credentials. Try breaking it — the audit log remembers.</p>
        </footer>
      </main>
    </div>
  );
}
