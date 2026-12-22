// Typed RPC client for the Vercel serverless action endpoint.
// The server (api/actions.js) is the source of truth for every control;
// these types only describe the wire format.
export type Role = "student" | "teacher" | "admin";
export interface Step { name: string; status: "pass" | "fail" | "skip"; detail: string }
export interface Guard {
  status: number; message: string; requestId: string;
  steps: Step[]; headers: { name: string; value: string }[];
}
export interface Course {
  id: number; slug: string; title: string; category: string; level: string;
  blurb: string; accent: string;
  lessons: { id: number; title: string; minutes: number }[];
}
export interface Responses {
  getState: {
    courses: Course[];
    quiz: { q: string; options: string[] }[];
    scopes: { role: string; scopes: string[]; rateLimit: number }[];
    myLessonIds: number[]; myCourseIds: number[]; myQuizBest: number;
    stats: { requests: number; denied: number; throttled: number; enrollments: number; completions: number };
  };
  startSession: { role: string; token: string; csrfToken: string; expiresAt: string; scopes: string[]; rateLimit: number };
  endSession: { revoked: boolean };
  enroll: Guard & { enrollmentId: number | null; errors: string[] };
  completeLesson: Guard & { lessonId: number; done: boolean };
  submitQuiz: Guard & { score: number; total: number; results: { correct: boolean; correctIndex: number; why: string }[] };
  addLesson: Guard & { lessonId: number | null; errors: string[] };
  getAudit: Guard & { entries: { requestId: string; actor: string; method: string; endpoint: string; status: number; decision: string; reason: string; at: string }[] };
  resetDemo: Guard & { reset: boolean };
  runTests: { passed: number; failed: number; durationMs: number; results: { name: string; pass: boolean; detail: string }[] };
}
export type ApiResponse<T, K extends keyof Responses> = Responses[K];

async function call<K extends keyof Responses>(action: K, args: Record<string, unknown>): Promise<Responses[K]> {
  const res = await fetch("/api/actions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ action, args }),
  });
  if (!res.ok) throw new Error(`action ${action} failed: ${res.status}`);
  return (await res.json()) as Responses[K];
}

export const api = {
  getState: (args: { token: string }) => call("getState", args),
  startSession: (args: { role: Role }) => call("startSession", args),
  endSession: (args: { token: string }) => call("endSession", args),
  enroll: (args: { token: string; csrfToken: string; payloadJson: string }) => call("enroll", args),
  completeLesson: (args: { token: string; csrfToken: string; lessonId: number }) => call("completeLesson", args),
  submitQuiz: (args: { token: string; csrfToken: string; answers: number[] }) => call("submitQuiz", args),
  addLesson: (args: { token: string; csrfToken: string; payloadJson: string }) => call("addLesson", args),
  getAudit: (args: { token: string }) => call("getAudit", args),
  resetDemo: (args: { token: string; csrfToken: string }) => call("resetDemo", args),
  runTests: (args: Record<string, never>) => call("runTests", args),
};
