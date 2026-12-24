// 폰프리 RAS 서버 (Cloudflare Workers + D1 + R2) — v2
// v2 변경 요약
//  - 로그인 토큰에 만료 시간(학생 30일, 교사 12시간, 공용태블릿 하루)
//  - 비밀번호 연속 실패 잠금(5번 틀리면 10분)
//  - 공용태블릿은 교사가 켠 기기에서만 번호 인증 가능
//  - 자랑터 사진·글은 학교 사람(학생·교사·가정 코드 입력 보호자)만 보기, 사진 주소는 서명된 임시 주소
//  - 사진은 JPG·PNG·WEBP·GIF만 받고, 내용(파일 머리)으로 형식 확인
//  - 학교 이름·도전 시작일·기간·비상 연락처를 교사 화면에서 설정(/api/config)
//  - 교사: 학생 비밀번호 초기화, 학생 기록 삭제(사진 포함), 전체 인증 기록 CSV
//  - 표(테이블)가 없으면 처음 요청 때 자동으로 만듦(배포 후 따로 SQL 실행 필요 없음)

const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (u8) => b64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s) => unb64(s.replace(/-/g, "+").replace(/_/g, "/"));
const uuid = () => crypto.randomUUID();
const nowSec = () => Math.floor(Date.now() / 1000);
function kstDate(d = new Date()) { return new Date(d.getTime() + 9 * 3600 * 1000).toISOString().slice(0, 10); }
function nowISO() { return new Date().toISOString(); }

const SEC_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "same-origin",
  "x-frame-options": "SAMEORIGIN",
  "permissions-policy": "camera=(self), microphone=(), geolocation=()",
};
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...SEC_HEADERS, ...extra },
  });
}
function bad(msg, status = 400) { return json({ error: msg }, status); }

// ---------- 비밀번호 ----------
async function hashPw(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return `pbkdf2$100000$${b64(salt)}$${b64(new Uint8Array(bits))}`;
}
function safeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function verifyPw(pw, stored) {
  if (!stored || !stored.startsWith("pbkdf2$")) return false;
  const [, iter, saltB64, hashB64] = stored.split("$");
  const key = await crypto.subtle.importKey("raw", enc(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(saltB64), iterations: +iter, hash: "SHA-256" }, key, 256);
  return safeEq(b64(new Uint8Array(bits)), hashB64);
}

// ---------- 토큰(서명 + 만료) ----------
async function hmac(data, secret) {
  const key = await crypto.subtle.importKey("raw", enc(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc(data))));
}
const TTL = { student: 30 * 86400, kioskStudent: 15 * 60, admin: 12 * 3600, kiosk: 14 * 3600, parent: 60 * 86400 };
async function signToken(obj, secret, ttl) {
  const p = b64url(enc(JSON.stringify({ ...obj, v: 2, exp: nowSec() + ttl })));
  return p + "." + (await hmac(p, secret));
}
async function verifyToken(tok, secret) {
  if (!tok || !tok.includes(".")) return null;
  const [p, s] = tok.split(".");
  if (!safeEq(await hmac(p, secret), s)) return null;
  try {
    const t = JSON.parse(dec(unb64url(p)));
    if (t.v !== 2 || !t.exp || t.exp < nowSec()) return null; // v1(만료 없는) 토큰은 다시 로그인
    return t;
  } catch { return null; }
}
function bearer(req) {
  const h = req.headers.get("authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7) : null;
}
async function auth(req, env) { return verifyToken(bearer(req), env.APP_SECRET); }
async function authStudent(req, env) { const t = await auth(req, env); return t && t.role === "student" ? t.id : null; }
async function authAdmin(req, env) { const t = await auth(req, env); return !!(t && t.role === "admin"); }
// 자랑터 보기: 학생·교사·보호자(가정 코드)·공용태블릿
async function authViewer(req, env) { const t = await auth(req, env); return t && ["student", "admin", "parent", "kiosk"].includes(t.role) ? t : null; }

// ---------- 표 자동 준비 ----------
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS students (id INTEGER PRIMARY KEY AUTOINCREMENT, grade INTEGER NOT NULL, room INTEGER NOT NULL, number INTEGER NOT NULL, name TEXT NOT NULL, pw_hash TEXT NOT NULL, pledged_at TEXT NOT NULL, UNIQUE(grade, room, number))`,
  `CREATE TABLE IF NOT EXISTS certs (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, area TEXT NOT NULL, date TEXT NOT NULL, note TEXT DEFAULT '', photo_key TEXT, source TEXT DEFAULT 'self', hidden INTEGER DEFAULT 0, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_certs_student ON certs(student_id)`,
  `CREATE INDEX IF NOT EXISTS idx_certs_date ON certs(date)`,
  `CREATE TABLE IF NOT EXISTS reactions (id INTEGER PRIMARY KEY AUTOINCREMENT, cert_id INTEGER NOT NULL, kind TEXT NOT NULL, actor_id INTEGER NOT NULL, UNIQUE(cert_id, kind, actor_id))`,
  `CREATE TABLE IF NOT EXISTS bonus (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, place TEXT NOT NULL, points INTEGER NOT NULL DEFAULT 2, date TEXT NOT NULL, photo_key TEXT)`,
  `CREATE TABLE IF NOT EXISTS notices (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS books (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, author TEXT DEFAULT '', emoji TEXT DEFAULT '📘', created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS fitness (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, kind TEXT NOT NULL, minutes INTEGER NOT NULL DEFAULT 0, date TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS daylog (id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, date TEXT NOT NULL, goal TEXT NOT NULL DEFAULT '', minutes INTEGER, note TEXT DEFAULT '', updated_at TEXT NOT NULL, UNIQUE(student_id, date))`,
  `CREATE TABLE IF NOT EXISTS family_pledges (id INTEGER PRIMARY KEY AUTOINCREMENT, pid TEXT NOT NULL UNIQUE, items TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS auth_fail (k TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, until INTEGER NOT NULL DEFAULT 0)`,
];
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch(SCHEMA.map((s) => env.DB.prepare(s)));
  // 예전 버전 DB에 bonus.photo_key 가 없을 수 있음
  const cols = await env.DB.prepare("PRAGMA table_info(bonus)").all();
  if (!cols.results.some((c) => c.name === "photo_key")) await env.DB.prepare("ALTER TABLE bonus ADD COLUMN photo_key TEXT").run();
  schemaReady = true;
}

// ---------- 설정 ----------
const DEFAULTS = {
  school_name: "청미르초등학교",
  school_short: "청미르",
  school_en: "CHEONGMIREU ELEMENTARY SCHOOL",
  challenge_start: "2026-11-02",
  challenge_days: "28",
  period: "2026. 11. 2 ~ 11. 29",
  school_goal: "1200",
  emergency_phone: "031-540-7200",
  grade_totals: "{}",
};
async function getSetting(env, key, def = null) {
  const r = await env.DB.prepare("SELECT value FROM settings WHERE key=?").bind(key).first();
  return r ? r.value : (def ?? DEFAULTS[key] ?? null);
}
async function setSetting(env, key, value) {
  await env.DB.prepare("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)").bind(key, String(value)).run();
}
function makePeriod(start, days) {
  const [y, mo, d] = String(start).split("-").map(Number);
  if (!y) return "";
  const e = new Date(Date.UTC(y, mo - 1, d)); e.setUTCDate(e.getUTCDate() + Math.max(7, Math.min(60, days)) - 1);
  return `${y}. ${mo}. ${d} ~ ${e.getUTCMonth() + 1}. ${e.getUTCDate()}`;
}
async function publicConfig(env) {
  const rows = await env.DB.prepare("SELECT key,value FROM settings").all();
  const m = { ...DEFAULTS };
  for (const r of rows.results) m[r.key] = r.value;
  return {
    schoolName: m.school_name, schoolShort: m.school_short, schoolEn: m.school_en,
    challengeStart: m.challenge_start, challengeDays: Math.max(7, Math.min(60, parseInt(m.challenge_days, 10) || 28)),
    period: makePeriod(m.challenge_start, parseInt(m.challenge_days, 10) || 28), schoolGoal: parseInt(m.school_goal, 10) || 1200, emergencyPhone: m.emergency_phone,
    familyCodeOn: !!m.family_code,
  };
}

// ---------- 잠금(연속 실패) ----------
const LOCK_AFTER = 5, LOCK_SEC = 600;
async function lockedFor(env, k) {
  const r = await env.DB.prepare("SELECT n, until FROM auth_fail WHERE k=?").bind(k).first();
  return r && r.until > nowSec() ? r.until - nowSec() : 0;
}
async function failHit(env, k) {
  const r = await env.DB.prepare("SELECT n FROM auth_fail WHERE k=?").bind(k).first();
  const n = (r ? r.n : 0) + 1;
  const until = n >= LOCK_AFTER ? nowSec() + LOCK_SEC : 0;
  await env.DB.prepare("INSERT OR REPLACE INTO auth_fail(k,n,until) VALUES(?,?,?)").bind(k, until ? 0 : n, until).run();
  return until;
}
async function failClear(env, k) { await env.DB.prepare("DELETE FROM auth_fail WHERE k=?").bind(k).run(); }
function lockMsg(sec) { return `여러 번 틀려서 잠시 잠겼어요. ${Math.ceil(sec / 60)}분 뒤에 다시 해 주세요.`; }

// ---------- 사진 ----------
function sniffImage(u8) {
  if (u8.length < 12) return null;
  if (u8[0] === 0xff && u8[1] === 0xd8 && u8[2] === 0xff) return "image/jpeg";
  if (u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4e && u8[3] === 0x47) return "image/png";
  if (u8[0] === 0x47 && u8[1] === 0x49 && u8[2] === 0x46) return "image/gif";
  if (u8[0] === 0x52 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x46 && u8[8] === 0x57 && u8[9] === 0x45 && u8[10] === 0x42 && u8[11] === 0x50) return "image/webp";
  return null;
}
async function photoUrl(key, env) {
  if (!key) return null;
  const e = nowSec() + 6 * 3600;
  const s = await hmac(`photo:${key}:${e}`, env.APP_SECRET);
  return `/api/photo/${encodeURIComponent(key)}?e=${e}&s=${s}`;
}
async function deletePhotosOf(env, studentId) {
  if (!env.PHOTOS) return 0;
  let n = 0, cursor;
  do {
    const list = await env.PHOTOS.list({ prefix: `cert/${studentId}/`, cursor });
    const keys = list.objects.map((o) => o.key);
    if (keys.length) { await env.PHOTOS.delete(keys); n += keys.length; }
    cursor = list.truncated ? list.cursor : undefined;
  } while (cursor);
  return n;
}
function maskWho(s) { return `${s.grade}학년 ${s.room}반`; }
function csvCell(v) { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; }
function ip(req) { return req.headers.get("cf-connecting-ip") || "0"; }

async function handleApi(req, env, url) {
  const path = url.pathname.replace(/^\/api/, "");
  const method = req.method;
  const body = method === "POST" && path !== "/upload" ? await req.json().catch(() => ({})) : {};
  const int = (v) => parseInt(v, 10);

  if (path === "/health") return json({ ok: true, v: 2 });
  if (path === "/config" && method === "GET") return json(await publicConfig(env));

  // ---- 학생 선언(가입/로그인) ----
  if (path === "/declare" && method === "POST") {
    const grade = int(body.grade), room = int(body.room), number = int(body.number);
    const name = String(body.name || "").trim().slice(0, 20), password = String(body.password || "");
    if (!(grade >= 1 && grade <= 6)) return bad("학년은 1~6");
    if (!(room >= 1 && room <= 40)) return bad("반 범위를 확인해 주세요");
    if (!(number >= 1 && number <= 60)) return bad("번호 범위를 확인해 주세요");
    if (!name) return bad("이름을 입력해 주세요");
    if (!/^\d{4,12}$/.test(password)) return bad("비밀번호는 숫자 4~12자리로 해 주세요");
    const lk = `stu:${grade}-${room}-${number}`;
    const left = await lockedFor(env, lk);
    if (left) return bad(lockMsg(left), 429);
    const existing = await env.DB.prepare("SELECT * FROM students WHERE grade=? AND room=? AND number=?").bind(grade, room, number).first();
    let student;
    if (existing) {
      if (existing.pw_hash === "RESET") { // 교사가 초기화한 경우: 새 비밀번호로 다시 선언
        await env.DB.prepare("UPDATE students SET pw_hash=?, name=? WHERE id=?").bind(await hashPw(password), name, existing.id).run();
      } else if (!(await verifyPw(password, existing.pw_hash))) {
        const until = await failHit(env, lk);
        if (until) return bad(lockMsg(LOCK_SEC), 429);
        return bad("이미 선언한 번호예요. 비밀번호가 기억나지 않으면 선생님께 초기화를 부탁해 주세요.", 409);
      }
      await failClear(env, lk);
      student = existing;
    } else {
      const res = await env.DB.prepare("INSERT INTO students(grade,room,number,name,pw_hash,pledged_at) VALUES(?,?,?,?,?,?)")
        .bind(grade, room, number, name, await hashPw(password), nowISO()).run();
      student = { id: res.meta.last_row_id, grade, room, number };
    }
    const token = await signToken({ role: "student", id: student.id }, env.APP_SECRET, TTL.student);
    return json({ token, who: maskWho(student) });
  }

  // ---- 공용 태블릿 켜기(교사 로그인 필요) ----
  if (path === "/kiosk/start" && method === "POST") {
    if (!(await authAdmin(req, env))) return bad("선생님 로그인이 필요해요", 401);
    return json({ token: await signToken({ role: "kiosk" }, env.APP_SECRET, TTL.kiosk) });
  }
  // ---- 공용 태블릿: 번호로 임시 인증 ----
  if (path === "/kiosk-id" && method === "POST") {
    const t = await auth(req, env);
    if (!t || t.role !== "kiosk") return bad("선생님이 이 태블릿을 공용태블릿으로 켜 주셔야 해요", 401);
    const grade = int(body.grade), room = int(body.room), number = int(body.number);
    if (!(grade >= 1 && grade <= 6 && room >= 1 && room <= 40 && number >= 1 && number <= 60)) return bad("학년·반·번호를 확인해 주세요");
    let s = await env.DB.prepare("SELECT * FROM students WHERE grade=? AND room=? AND number=?").bind(grade, room, number).first();
    if (!s) {
      const res = await env.DB.prepare("INSERT INTO students(grade,room,number,name,pw_hash,pledged_at) VALUES(?,?,?,?,?,?)")
        .bind(grade, room, number, `${grade}-${room}-${number}`, "RESET", nowISO()).run();
      s = { id: res.meta.last_row_id, grade, room, number };
    }
    const token = await signToken({ role: "student", id: s.id, kiosk: true }, env.APP_SECRET, TTL.kioskStudent);
    return json({ token, who: maskWho(s) });
  }

  // ---- 보호자: 가정 코드 ----
  if (path === "/parent/enter" && method === "POST") {
    const code = String(body.code || "").trim();
    const lk = `fam:${ip(req)}`;
    const left = await lockedFor(env, lk);
    if (left) return bad(lockMsg(left), 429);
    const real = await getSetting(env, "family_code", "");
    if (!real) return bad("아직 선생님이 가정 코드를 정하지 않았어요", 400);
    if (!safeEq(code, real)) { await failHit(env, lk); return bad("가정 코드가 맞지 않아요", 401); }
    await failClear(env, lk);
    const pid = -Math.floor(1 + Math.random() * 2e9); // 보호자 구분용 임의 번호(개인정보 아님)
    return json({ token: await signToken({ role: "parent", pid }, env.APP_SECRET, TTL.parent) });
  }

  // ---- 내 정보 + 달력 ----
  if (path === "/me" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    const s = await env.DB.prepare("SELECT grade,room,number FROM students WHERE id=?").bind(id).first();
    if (!s) return bad("로그인이 필요해요", 401);
    const certs = await env.DB.prepare("SELECT area,date FROM certs WHERE student_id=? AND hidden=0").bind(id).all();
    const power = { r: 0, a: 0, s: 0 };
    const days = new Set();
    for (const c of certs.results) { power[c.area] = (power[c.area] || 0) + 1; days.add(c.date); }
    const b = await env.DB.prepare("SELECT COALESCE(SUM(points),0) AS p FROM bonus WHERE student_id=?").bind(id).first();
    const fit = await env.DB.prepare("SELECT COALESCE(SUM(minutes),0) AS m, COUNT(*) AS c FROM fitness WHERE student_id=?").bind(id).first();
    const today = await env.DB.prepare("SELECT area FROM certs WHERE student_id=? AND date=?").bind(id, kstDate()).all();
    const logs = await env.DB.prepare("SELECT date, goal, minutes, note FROM daylog WHERE student_id=?").bind(id).all();
    for (const l of logs.results) days.add(l.date);
    return json({ who: maskWho(s), power, days: [...days], logs: logs.results, bonus: b.p || 0, fitnessMin: fit.m || 0, fitnessCount: fit.c || 0, todayAreas: today.results.map((r) => r.area) });
  }

  // ---- 사진 업로드 (R2) ----
  if (path === "/upload" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    if (!env.PHOTOS) return bad("사진 기능이 아직 켜져 있지 않아요", 400);
    const buf = new Uint8Array(await req.arrayBuffer());
    if (!buf.byteLength) return bad("빈 파일이에요");
    if (buf.byteLength > 6 * 1024 * 1024) return bad("사진은 6MB 이하로 올려 주세요");
    const ct = sniffImage(buf);
    if (!ct) return bad("JPG·PNG·WEBP·GIF 사진만 올릴 수 있어요");
    const key = `cert/${id}/${uuid()}`;
    await env.PHOTOS.put(key, buf, { httpMetadata: { contentType: ct } });
    return json({ key });
  }

  // ---- 사진 보기 (서명된 임시 주소) ----
  if (url.pathname.startsWith("/api/photo/") && method === "GET") {
    if (!env.PHOTOS) return new Response("not found", { status: 404 });
    const key = decodeURIComponent(url.pathname.slice("/api/photo/".length));
    const e = int(url.searchParams.get("e")), s = url.searchParams.get("s") || "";
    if (!(e > nowSec()) || !safeEq(await hmac(`photo:${key}:${e}`, env.APP_SECRET), s)) return new Response("forbidden", { status: 403 });
    const obj = await env.PHOTOS.get(key);
    if (!obj) return new Response("not found", { status: 404 });
    return new Response(obj.body, {
      headers: {
        "content-type": obj.httpMetadata?.contentType || "image/jpeg",
        "cache-control": "private, max-age=3600",
        "content-security-policy": "default-src 'none'; sandbox",
        "content-disposition": "inline",
        ...SEC_HEADERS,
      },
    });
  }

  // ---- 인증하기 (영역마다 하루 한 번) ----
  if (path === "/certify" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    const { area, note, photoKey, source } = body;
    if (!["r", "a", "s"].includes(area)) return bad("활동을 골라 주세요");
    if (photoKey && !String(photoKey).startsWith(`cert/${id}/`)) return bad("사진을 다시 올려 주세요");
    const date = kstDate();
    const dup = await env.DB.prepare("SELECT id FROM certs WHERE student_id=? AND area=? AND date=?").bind(id, area, date).first();
    if (dup) return bad("오늘 이 힘은 이미 인증했어요. 다른 힘에 도전해 볼까요?", 409);
    await env.DB.prepare("INSERT INTO certs(student_id,area,date,note,photo_key,source,created_at) VALUES(?,?,?,?,?,?,?)")
      .bind(id, area, date, String(note || "").slice(0, 200), photoKey || null, source === "kiosk" ? "kiosk" : "self", nowISO()).run();
    return json({ ok: true, date });
  }

  // ---- 보너스(책마루 / 학교갤러리) — 장소마다 하루 한 번 ----
  if (path === "/bonus" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    const place = String(body.place || "").slice(0, 40);
    if (!place) return bad("장소를 골라 주세요");
    if (body.photoKey && !String(body.photoKey).startsWith(`cert/${id}/`)) return bad("사진을 다시 올려 주세요");
    const date = kstDate();
    const dup = await env.DB.prepare("SELECT id FROM bonus WHERE student_id=? AND place=? AND date=?").bind(id, place, date).first();
    if (dup) return bad("오늘 이 장소 보너스는 이미 받았어요", 409);
    await env.DB.prepare("INSERT INTO bonus(student_id,place,points,date,photo_key) VALUES(?,?,2,?,?)").bind(id, place, date, body.photoKey || null).run();
    const b = await env.DB.prepare("SELECT COALESCE(SUM(points),0) AS p FROM bonus WHERE student_id=?").bind(id).first();
    return json({ ok: true, bonus: b.p });
  }

  // ---- 학교 통계(이름 없는 숫자만) ----
  if (path === "/stats" && method === "GET") {
    const tot = await env.DB.prepare("SELECT COUNT(*) AS c FROM certs WHERE hidden=0").first();
    const joined = await env.DB.prepare("SELECT COUNT(*) AS c FROM students").first();
    const byArea = await env.DB.prepare("SELECT area, COUNT(*) AS c FROM certs WHERE hidden=0 GROUP BY area").all();
    const split = { r: 0, a: 0, s: 0 };
    for (const row of byArea.results) split[row.area] = row.c;
    const react = await env.DB.prepare("SELECT kind, COUNT(*) AS c FROM reactions GROUP BY kind").all();
    let claps = 0, hearts = 0;
    for (const row of react.results) { if (row.kind === "clap") claps = row.c; if (row.kind === "heart") hearts = row.c; }
    const goal = parseInt(await getSetting(env, "school_goal"), 10) || 1200;
    const today = kstDate();
    const startDt = new Date(today + "T00:00:00Z");
    startDt.setUTCDate(startDt.getUTCDate() - 13);
    const startStr = startDt.toISOString().slice(0, 10);
    const dayRows = await env.DB.prepare("SELECT date, COUNT(*) AS c FROM certs WHERE hidden=0 AND date>=? GROUP BY date").bind(startStr).all();
    const dayMap = {};
    for (const row of dayRows.results) dayMap[row.date] = row.c;
    const trend = [];
    for (let i = 0; i < 14; i++) {
      const d = new Date(startStr + "T00:00:00Z");
      d.setUTCDate(d.getUTCDate() + i);
      const ds = d.toISOString().slice(0, 10);
      trend.push({ date: ds, count: dayMap[ds] || 0 });
    }
    const fam = await env.DB.prepare("SELECT COUNT(*) AS c FROM family_pledges").first();
    return json({ totalCerts: tot.c, joined: joined.c, rasSplit: split, claps, hearts, schoolGoal: goal, trend, families: fam.c });
  }

  // ---- 자랑터(학교 사람만) ----
  if (path === "/gallery" && method === "GET") {
    const viewer = await authViewer(req, env);
    if (!viewer) return bad("자랑터는 우리 학교 친구와 가족만 볼 수 있어요", 401);
    const area = url.searchParams.get("area");
    const where = area && ["r", "a", "s"].includes(area) ? "AND c.area=?" : "";
    const stmt = env.DB.prepare(
      `SELECT c.id, c.area, c.note, c.photo_key, c.date, s.grade, s.room,
              (SELECT COUNT(*) FROM reactions WHERE cert_id=c.id AND kind='clap') AS claps,
              (SELECT COUNT(*) FROM reactions WHERE cert_id=c.id AND kind='heart') AS hearts
       FROM certs c JOIN students s ON s.id=c.student_id
       WHERE c.hidden=0 ${where} ORDER BY c.id DESC LIMIT 40`);
    const rows = where ? await stmt.bind(area).all() : await stmt.all();
    let mine = new Set();
    const actor = viewer.role === "student" ? viewer.id : viewer.role === "parent" ? viewer.pid : null;
    if (actor && rows.results.length) {
      const r = await env.DB.prepare(`SELECT cert_id, kind FROM reactions WHERE actor_id=? AND cert_id IN (${rows.results.map(() => "?").join(",")})`)
        .bind(actor, ...rows.results.map((x) => x.id)).all();
      mine = new Set(r.results.map((x) => `${x.cert_id}:${x.kind}`));
    }
    const items = await Promise.all(rows.results.map(async (r) => ({
      id: r.id, area: r.area, note: r.note, date: r.date, who: `${r.grade}학년 ${r.room}반`,
      photo: await photoUrl(r.photo_key, env), claps: r.claps, hearts: r.hearts,
      cl: mine.has(`${r.id}:clap`), he: mine.has(`${r.id}:heart`),
    })));
    return json({ items });
  }

  // ---- 박수/하트 ----
  if (path === "/react" && method === "POST") {
    const t = await auth(req, env);
    const id = t && t.role === "student" ? t.id : t && t.role === "parent" ? t.pid : null;
    if (!id) return bad("로그인이 필요해요", 401);
    const certId = int(body.certId), kind = body.kind;
    if (!["clap", "heart"].includes(kind)) return bad("종류 오류");
    const c = await env.DB.prepare("SELECT id FROM certs WHERE id=? AND hidden=0").bind(certId).first();
    if (!c) return bad("없는 글이에요", 404);
    const ex = await env.DB.prepare("SELECT id FROM reactions WHERE cert_id=? AND kind=? AND actor_id=?").bind(certId, kind, id).first();
    if (ex) await env.DB.prepare("DELETE FROM reactions WHERE id=?").bind(ex.id).run();
    else await env.DB.prepare("INSERT INTO reactions(cert_id,kind,actor_id) VALUES(?,?,?)").bind(certId, kind, id).run();
    const cnt = await env.DB.prepare("SELECT COUNT(*) AS c FROM reactions WHERE cert_id=? AND kind=?").bind(certId, kind).first();
    return json({ ok: true, on: !ex, count: cnt.c });
  }

  // ---- 공지·설정 ----
  if (path === "/content" && method === "GET") {
    const notices = await env.DB.prepare("SELECT id,date,title,body FROM notices ORDER BY date DESC, id DESC").all();
    const grades = await getSetting(env, "grade_totals", "{}");
    const cfg = await publicConfig(env);
    return json({ notices: notices.results, gradeTotals: JSON.parse(grades || "{}"), period: cfg.period });
  }

  // ---- 관리자 ----
  if (path === "/admin/setup" && method === "POST") {
    const cur = await getSetting(env, "admin_pw_hash", "SET_BY_SETUP");
    if (cur !== "SET_BY_SETUP") return bad("이미 설정되었습니다", 409);
    const pw = String(body.password || "");
    if (pw.length < 8) return bad("교사 비밀번호는 8자 이상으로 정해 주세요");
    await setSetting(env, "admin_pw_hash", await hashPw(pw));
    return json({ ok: true });
  }
  if (path === "/admin/login" && method === "POST") {
    const stored = await getSetting(env, "admin_pw_hash", "SET_BY_SETUP");
    if (stored === "SET_BY_SETUP") return bad("관리자 비밀번호가 아직 설정되지 않았어요", 400);
    const left = await lockedFor(env, "admin");
    if (left) return bad(lockMsg(left), 429);
    if (!(await verifyPw(String(body.password || ""), stored))) {
      const until = await failHit(env, "admin");
      return bad(until ? lockMsg(LOCK_SEC) : "비밀번호가 올바르지 않아요", until ? 429 : 401);
    }
    await failClear(env, "admin");
    return json({ token: await signToken({ role: "admin" }, env.APP_SECRET, TTL.admin) });
  }

  if (path.startsWith("/admin/")) {
    if (!(await authAdmin(req, env))) return bad("선생님 로그인이 필요해요", 401);

    if (path === "/admin/password" && method === "POST") {
      const stored = await getSetting(env, "admin_pw_hash", "");
      if (!(await verifyPw(String(body.current || ""), stored))) return bad("지금 비밀번호가 맞지 않아요", 401);
      if (String(body.next || "").length < 8) return bad("새 비밀번호는 8자 이상으로 정해 주세요");
      await setSetting(env, "admin_pw_hash", await hashPw(String(body.next)));
      return json({ ok: true });
    }
    if (path === "/admin/settings" && method === "GET") {
      const cfg = await publicConfig(env);
      return json({ ...cfg, familyCode: await getSetting(env, "family_code", "") });
    }
    if (path === "/admin/settings" && method === "POST") {
      const b = body;
      const put = [];
      const str = (v, n) => String(v ?? "").trim().slice(0, n);
      if (b.schoolName !== undefined) put.push(["school_name", str(b.schoolName, 40)]);
      if (b.schoolShort !== undefined) put.push(["school_short", str(b.schoolShort, 12)]);
      if (b.schoolEn !== undefined) put.push(["school_en", str(b.schoolEn, 60)]);
      if (b.challengeStart !== undefined) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(b.challengeStart)) return bad("시작일은 2026-11-02 처럼 적어 주세요");
        put.push(["challenge_start", b.challengeStart]);
      }
      if (b.challengeDays !== undefined) {
        const d = int(b.challengeDays);
        if (!(d >= 7 && d <= 60)) return bad("도전 기간은 7~60일");
        put.push(["challenge_days", String(d)]);
      }
      if (b.schoolGoal !== undefined) { const g = int(b.schoolGoal); if (!(g >= 10 && g <= 100000)) return bad("학교 목표 수를 확인해 주세요"); put.push(["school_goal", String(g)]); }
      if (b.emergencyPhone !== undefined) put.push(["emergency_phone", str(b.emergencyPhone, 20)]);
      if (b.familyCode !== undefined) {
        const fc = str(b.familyCode, 20);
        if (fc && fc.length < 4) return bad("가정 코드는 4자 이상");
        put.push(["family_code", fc]);
      }
      for (const [k, v] of put) await setSetting(env, k, v);
      return json({ ok: true, config: await publicConfig(env) });
    }
    if (path === "/admin/students" && method === "GET") {
      const rows = await env.DB.prepare(
        `SELECT s.id,s.grade,s.room,s.number,s.name,(s.pw_hash='RESET') AS needsPw,
                (SELECT COUNT(*) FROM certs WHERE student_id=s.id AND hidden=0) AS certs
         FROM students s ORDER BY s.grade,s.room,s.number`).all();
      return json({ students: rows.results });
    }
    if (path === "/admin/student/reset" && method === "POST") {
      const s = await env.DB.prepare("SELECT grade,room,number FROM students WHERE id=?").bind(int(body.id)).first();
      if (!s) return bad("없는 학생이에요", 404);
      await env.DB.prepare("UPDATE students SET pw_hash='RESET' WHERE id=?").bind(int(body.id)).run();
      await failClear(env, `stu:${s.grade}-${s.room}-${s.number}`);
      return json({ ok: true });
    }
    if (path === "/admin/student/delete" && method === "POST") {
      const sid = int(body.id);
      const s = await env.DB.prepare("SELECT id FROM students WHERE id=?").bind(sid).first();
      if (!s) return bad("없는 학생이에요", 404);
      const photos = await deletePhotosOf(env, sid);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM reactions WHERE cert_id IN (SELECT id FROM certs WHERE student_id=?) OR actor_id=?").bind(sid, sid),
        env.DB.prepare("DELETE FROM certs WHERE student_id=?").bind(sid),
        env.DB.prepare("DELETE FROM bonus WHERE student_id=?").bind(sid),
        env.DB.prepare("DELETE FROM fitness WHERE student_id=?").bind(sid),
        env.DB.prepare("DELETE FROM daylog WHERE student_id=?").bind(sid),
        env.DB.prepare("DELETE FROM students WHERE id=?").bind(sid),
      ]);
      return json({ ok: true, photos });
    }
    if (path === "/admin/export" && method === "GET") {
      const rows = await env.DB.prepare(
        `SELECT s.grade,s.room,s.number,s.name,c.date,c.area,c.note,c.source,c.hidden
         FROM certs c JOIN students s ON s.id=c.student_id ORDER BY c.date, s.grade, s.room, s.number`).all();
      const AREA = { r: "독서", a: "예술", s: "스포츠" };
      const lines = [["학년", "반", "번호", "이름", "날짜", "영역", "한마디", "입력", "숨김"].join(",")];
      for (const r of rows.results) lines.push([r.grade, r.room, r.number, r.name, r.date, AREA[r.area] || r.area, r.note, r.source === "kiosk" ? "공용태블릿" : "본인", r.hidden ? "숨김" : ""].map(csvCell).join(","));
      return new Response("\uFEFF" + lines.join("\n"), {
        headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": "attachment; filename=\"ras_records.csv\"", "cache-control": "no-store", ...SEC_HEADERS },
      });
    }
    if (path === "/admin/export-daylog" && method === "GET") {
      const rows = await env.DB.prepare(
        `SELECT s.grade,s.room,s.number,s.name,d.date,d.goal,d.minutes,d.note FROM daylog d JOIN students s ON s.id=d.student_id ORDER BY d.date, s.grade, s.room, s.number`).all();
      const lines = [["학년", "반", "번호", "이름", "날짜", "목표 도달", "폰 사용(분)", "한마디"].join(",")];
      for (const r of rows.results) lines.push([r.grade, r.room, r.number, r.name, r.date, r.goal, r.minutes ?? "", r.note].map(csvCell).join(","));
      return new Response("\uFEFF" + lines.join("\n"), {
        headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": "attachment; filename=\"ras_daylog.csv\"", "cache-control": "no-store", ...SEC_HEADERS },
      });
    }
    if (path === "/admin/grades" && method === "POST") {
      const gt = {};
      for (const g of ["1", "2", "3", "4", "5", "6"]) { const v = int((body.gradeTotals || {})[g]); if (v >= 0 && v <= 2000) gt[g] = v; }
      await setSetting(env, "grade_totals", JSON.stringify(gt));
      return json({ ok: true });
    }
    if (path === "/admin/hide" && method === "POST") {
      await env.DB.prepare("UPDATE certs SET hidden=? WHERE id=?").bind(body.hidden ? 1 : 0, int(body.certId)).run();
      return json({ ok: true });
    }
    if (path === "/admin/gallery" && method === "GET") { // 숨긴 글까지 보기
      const rows = await env.DB.prepare(
        `SELECT c.id,c.area,c.note,c.photo_key,c.hidden,c.date,s.grade,s.room,s.number,s.name FROM certs c JOIN students s ON s.id=c.student_id ORDER BY c.id DESC LIMIT 100`).all();
      const items = await Promise.all(rows.results.map(async (r) => ({ id: r.id, area: r.area, note: r.note, hidden: !!r.hidden, date: r.date, who: `${r.grade}-${r.room}-${r.number} ${r.name}`, photo: await photoUrl(r.photo_key, env) })));
      return json({ items });
    }
    if (path === "/admin/notice" && method === "POST") {
      const title = String(body.title || "").trim(), content = String(body.body || "").trim();
      if (!title) return bad("제목을 입력해 주세요");
      if (!content) return bad("내용을 입력해 주세요");
      const date = kstDate();
      const res = await env.DB.prepare("INSERT INTO notices(date,title,body) VALUES(?,?,?)").bind(date, title.slice(0, 120), content.slice(0, 2000)).run();
      return json({ ok: true, id: res.meta.last_row_id, date });
    }
    if (path === "/admin/notice/delete" && method === "POST") {
      await env.DB.prepare("DELETE FROM notices WHERE id=?").bind(int(body.id)).run();
      return json({ ok: true });
    }
    if (path === "/admin/book" && method === "POST") {
      const title = String(body.title || "").trim();
      if (!title) return bad("책 제목을 입력해 주세요");
      const author = String(body.author || "").trim().slice(0, 60);
      const emoji = Array.from(String(body.emoji || "📘")).slice(0, 2).join("") || "📘";
      const res = await env.DB.prepare("INSERT INTO books(title,author,emoji,created_at) VALUES(?,?,?,?)").bind(title.slice(0, 80), author, emoji, nowISO()).run();
      return json({ ok: true, id: res.meta.last_row_id });
    }
    if (path === "/admin/book/delete" && method === "POST") {
      await env.DB.prepare("DELETE FROM books WHERE id=?").bind(int(body.id)).run();
      return json({ ok: true });
    }
    if (path === "/admin/fitness" && method === "GET") {
      const rows = await env.DB.prepare(
        `SELECT s.grade, s.room, s.number, s.name, COALESCE(SUM(f.minutes),0) AS totalMin, COUNT(f.id) AS sessions
         FROM students s LEFT JOIN fitness f ON f.student_id = s.id GROUP BY s.id ORDER BY s.grade, s.room, s.number`).all();
      return json({ rows: rows.results });
    }
    return bad("알 수 없는 요청", 404);
  }

  // ---- 하루 실천 기록(목표 도달·폰 사용 시간) ----
  if (path === "/daylog" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    const date = String(body.date || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date > kstDate()) return bad("날짜를 확인해 주세요");
    const goal = String(body.goal || "").slice(0, 20);
    const m = body.minutes === "" || body.minutes == null ? null : Math.round(Number(body.minutes));
    if (m !== null && !(m >= 0 && m <= 1440)) return bad("사용 시간은 0~1440분으로 적어 주세요");
    await env.DB.prepare(`INSERT INTO daylog(student_id,date,goal,minutes,note,updated_at) VALUES(?,?,?,?,?,?)
      ON CONFLICT(student_id,date) DO UPDATE SET goal=excluded.goal, minutes=excluded.minutes, note=excluded.note, updated_at=excluded.updated_at`)
      .bind(id, date, goal, m, String(body.note || "").slice(0, 200), nowISO()).run();
    return json({ ok: true });
  }
  // ---- 가정 서약(보호자, 이름 없이 고른 약속만) ----
  if (path === "/pledge" && method === "POST") {
    const t = await auth(req, env);
    if (!t || t.role !== "parent") return bad("가정 코드를 먼저 입력해 주세요", 401);
    const items = (Array.isArray(body.items) ? body.items : []).map((x) => int(x)).filter((x) => x >= 0 && x < 20);
    if (!items.length) return bad("약속을 하나 이상 골라 주세요");
    await env.DB.prepare("INSERT OR REPLACE INTO family_pledges(pid,items,updated_at) VALUES(?,?,?)").bind(String(t.pid), JSON.stringify(items), nowISO()).run();
    const c = await env.DB.prepare("SELECT COUNT(*) AS c FROM family_pledges").first();
    return json({ ok: true, families: c.c });
  }

  if (path === "/books" && method === "GET") {
    const rows = await env.DB.prepare("SELECT id,title,author,emoji FROM books ORDER BY id DESC").all();
    return json({ books: rows.results });
  }
  if (path === "/fitness" && method === "POST") {
    const id = await authStudent(req, env);
    if (!id) return bad("로그인이 필요해요", 401);
    const kind = String(body.kind || "").trim().slice(0, 30);
    const minutes = Math.round(Number(body.minutes) || 0);
    if (!kind) return bad("운동 종류를 골라 주세요");
    if (!(minutes >= 1 && minutes <= 300)) return bad("운동 시간은 1~300분 사이로 입력해 주세요");
    await env.DB.prepare("INSERT INTO fitness(student_id,kind,minutes,date,created_at) VALUES(?,?,?,?,?)").bind(id, kind, minutes, kstDate(), nowISO()).run();
    const f = await env.DB.prepare("SELECT COALESCE(SUM(minutes),0) AS m, COUNT(*) AS c FROM fitness WHERE student_id=?").bind(id).first();
    return json({ ok: true, fitnessMin: f.m || 0, fitnessCount: f.c || 0 });
  }

  return bad("알 수 없는 요청", 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        if (!env.APP_SECRET) return bad("서버 설정이 끝나지 않았어요(APP_SECRET)", 500);
        await ensureSchema(env);
        return await handleApi(req, env, url);
      } catch (e) {
        console.error("api error", url.pathname, e && e.stack ? e.stack : String(e));
        return bad("잠시 문제가 생겼어요. 조금 뒤에 다시 해 주세요.", 500);
      }
    }
    const res = await env.ASSETS.fetch(req);
    const out = new Response(res.body, res);
    for (const [k, v] of Object.entries(SEC_HEADERS)) out.headers.set(k, v);
    return out;
  },
};
