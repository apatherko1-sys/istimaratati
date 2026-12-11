const crypto = require('crypto');

const COOKIE_NAME = 'istimarat_admin';
const SESSION_SECONDS = 30 * 24 * 60 * 60;

function json(res, status, data) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.end(JSON.stringify(data));
}

function config() {
  const url = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
  const key = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  const secret = process.env.ADMIN_SESSION_SECRET || '';
  if (!/^https:\/\/[\w.-]+\.supabase\.co$/.test(url) || !key || secret.length < 32) {
    throw new Error('إعدادات الخادم غير مكتملة. راجع متغيرات البيئة في Vercel.');
  }
  return { url, key, secret };
}

async function db(path, method = 'GET', body, prefer) {
  const { url, key } = config();
  const headers = { apikey: key, Accept: 'application/json' };
  // مفاتيح Supabase الجديدة sb_secret ليست JWT: ترسل في apikey فقط.
  // مفتاح service_role القديم JWT ويظل يقبل Authorization Bearer.
  if (!key.startsWith('sb_secret_')) headers.Authorization = `Bearer ${key}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (prefer) headers.Prefer = prefer;
  const response = await fetch(`${url}/rest/v1/${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const raw = await response.text();
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
  if (!response.ok) {
    const err = new Error(data?.message || data?.hint || `Database request failed (${response.status})`);
    err.status = response.status;
    throw err;
  }
  return data;
}

function cookieMap(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').map(x => x.trim()).filter(Boolean).map(part => {
    const i = part.indexOf('=');
    return [part.slice(0, i), decodeURIComponent(part.slice(i + 1))];
  }));
}

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}

function makeSession(username, secret, updatedAt) {
  const payload = Buffer.from(JSON.stringify({ sub: 'admin', username, updatedAt, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })).toString('base64url');
  return `${payload}.${sign(payload, secret)}`;
}

function readSession(req, secret) {
  const token = cookieMap(req)[COOKIE_NAME];
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const expected = Buffer.from(sign(parts[0], secret));
  const supplied = Buffer.from(parts[1]);
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    if (payload.sub !== 'admin' || !payload.username || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
}

function passwordHash(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('base64url');
}

function passwordMatches(password, record) {
  try {
    const expected = Buffer.from(record.password_hash, 'base64url');
    const actual = Buffer.from(passwordHash(password, record.salt), 'base64url');
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

async function getCredentials() {
  const rows = await db('admin_credentials?select=id,username,password_hash,salt,updated_at&limit=1');
  return rows?.[0] || null;
}

async function initializeCredentials(username, password) {
  const salt = crypto.randomBytes(16).toString('base64url');
  await db('admin_credentials?on_conflict=id', 'POST', {
    id: 1,
    username,
    password_hash: passwordHash(password, salt),
    salt,
    updated_at: new Date().toISOString(),
  }, 'resolution=ignore-duplicates,return=representation');
  return getCredentials();
}

function assertSameOrigin(req) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (!origin || !host) return false;
  try { return new URL(origin).host === host; } catch { return false; }
}

async function requireAdmin(req, res) {
  const { secret } = config();
  const session = readSession(req, secret);
  const record = await getCredentials();
  if (!session || !record || session.updatedAt !== record.updated_at) {
    json(res, 401, { error: 'انتهت الجلسة. سجّل الدخول من جديد.' });
    return null;
  }
  return session;
}

function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') return JSON.parse(req.body || '{}');
  return {};
}

module.exports = async function handler(req, res) {
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end(); }
  const action = String(req.query?.action || '');

  if (req.method === 'GET' && action === 'public-config') {
    const url = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
    const key = process.env.SUPABASE_PUBLISHABLE_KEY || process.env.SUPABASE_ANON_KEY || ''; 
    if (!/^https:\/\/[\w.-]+\.supabase\.co$/.test(url) || !key) return json(res, 503, { error: 'بيانات Supabase العامة غير مضبوطة في Vercel.' });
    return json(res, 200, { url, key });
  }

  if (req.method === 'GET' && action === 'session') {
    try {
      const { secret } = config();
      const session = readSession(req, secret);
      if (!session) return json(res, 401, { authenticated: false });
      const record = await getCredentials();
      if (!record || session.updatedAt !== record.updated_at) return json(res, 401, { authenticated: false });
      return json(res, 200, { authenticated: true, username: session.username });
    } catch (error) { return json(res, 503, { error: error.message }); }
  }

  if (req.method === 'POST' && !assertSameOrigin(req)) return json(res, 403, { error: 'مصدر الطلب غير موثوق.' });

  try {
    const body = req.method === 'POST' ? parseBody(req) : {};

    if (req.method === 'POST' && action === 'login') {
      const { secret } = config();
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || !password || username.length > 80 || password.length > 200) return json(res, 400, { error: 'أدخل اسم المستخدم وكلمة المرور.' });
      let record = await getCredentials();
      if (!record) {
        const initialUser = process.env.INITIAL_ADMIN_USERNAME || 'admin';
        const initialPassword = process.env.INITIAL_ADMIN_PASSWORD || '';
        if (!initialPassword || username !== initialUser || password !== initialPassword) return json(res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
        record = await initializeCredentials(initialUser, initialPassword);
      }
      if (!record || username !== record.username || !passwordMatches(password, record)) return json(res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
      setSessionCookie(res, makeSession(record.username, secret, record.updated_at));
      return json(res, 200, { ok: true, username: record.username });
    }

    if (req.method === 'POST' && action === 'logout') {
      clearSessionCookie(res);
      return json(res, 200, { ok: true });
    }

    if (req.method === 'POST' && action === 'change-credentials') {
      const session = await requireAdmin(req, res); if (!session) return;
      const { secret } = config();
      const record = await getCredentials();
      const currentPassword = String(body.currentPassword || '');
      const newUsername = String(body.username || '').trim();
      const newPassword = String(body.password || '');
      if (!record || !passwordMatches(currentPassword, record)) return json(res, 401, { error: 'كلمة المرور الحالية غير صحيحة.' });
      if (!/^[\p{L}\p{N}_.-]{3,40}$/u.test(newUsername)) return json(res, 400, { error: 'اسم المستخدم يجب أن يكون بين 3 و40 حرفاً.' });
      if (newPassword && (newPassword.length < 10 || newPassword.length > 200)) return json(res, 400, { error: 'كلمة المرور الجديدة يجب ألا تقل عن 10 أحرف.' });
      const updates = { username: newUsername, updated_at: new Date().toISOString() };
      if (newPassword) {
        const salt = crypto.randomBytes(16).toString('base64url');
        updates.password_hash = passwordHash(newPassword, salt);
        updates.salt = salt;
      }
      const changed = await db('admin_credentials?id=eq.1', 'PATCH', updates, 'return=representation');
      setSessionCookie(res, makeSession(newUsername, secret, changed?.[0]?.updated_at));
      return json(res, 200, { ok: true, username: newUsername });
    }

    const session = await requireAdmin(req, res); if (!session) return;

    if (req.method === 'GET' && action === 'forms') {
      const rows = await db('forms?select=id,slug,title,description,category,status,fields,settings,created_at,updated_at&order=updated_at.desc');
      const responseRows = await db('responses?select=form_id,submitted_at');
      const counts = {}, weekly = {}, week = Date.now() - 7 * 86400000;
      for (const row of (responseRows || [])) {
        counts[row.form_id] = (counts[row.form_id] || 0) + 1;
        if (new Date(row.submitted_at).getTime() >= week) weekly[row.form_id] = (weekly[row.form_id] || 0) + 1;
      }
      const forms = (rows || []).map(row => ({ ...row, responsesCount: counts[row.id] || 0, weeklyCount: weekly[row.id] || 0 }));
      return json(res, 200, { forms });
    }

    if (req.method === 'GET' && action === 'responses') {
      const id = String(req.query?.id || '');
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json(res, 400, { error: 'معرّف الاستمارة غير صحيح.' });
      const rows = await db(`responses?select=id,form_id,answers,submitted_at&form_id=eq.${encodeURIComponent(id)}&order=submitted_at.desc`);
      return json(res, 200, { responses: (rows || []).map(row => ({ id: row.id, submittedAt: row.submitted_at, answers: row.answers })) });
    }

    if (req.method === 'POST' && action === 'save-form') {
      const form = body.form || {};
      if (!form.id || !/^[0-9a-f-]{36}$/i.test(form.id) || !String(form.title || '').trim() || !Array.isArray(form.fields)) return json(res, 400, { error: 'بيانات الاستمارة غير مكتملة.' });
      const slug = String(form.slug || '').normalize('NFC').trim();
      if (!slug || slug.length > 80 || !/^[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)*$/u.test(slug)) {
        return json(res, 400, { error: 'اسم رابط الاستمارة غير صالح.' });
      }
      const payload = {
        id: form.id,
        slug,
        title: String(form.title).slice(0, 120),
        description: String(form.description || ''),
        category: String(form.category || 'عام'),
        status: ['مسودة', 'نشطة', 'مغلقة'].includes(form.status) ? form.status : 'مسودة',
        fields: form.fields,
        settings: form.settings || {},
        updated_at: new Date().toISOString(),
      };
      const rows = await db('forms?on_conflict=id', 'POST', payload, 'resolution=merge-duplicates,return=representation');
      return json(res, 200, { form: rows?.[0] || payload });
    }

    if (req.method === 'POST' && action === 'update-status') {
      const id = String(body.id || '');
      if (!/^[0-9a-f-]{36}$/i.test(id) || !['مسودة', 'نشطة', 'مغلقة'].includes(body.status)) return json(res, 400, { error: 'بيانات الحالة غير صحيحة.' });
      const rows = await db(`forms?id=eq.${encodeURIComponent(id)}`, 'PATCH', { status: body.status, updated_at: new Date().toISOString() }, 'return=representation');
      if (!rows?.length) return json(res, 404, { error: 'لم يتم العثور على الاستمارة.' });
      return json(res, 200, { ok: true });
    }

    if (req.method === 'POST' && action === 'delete-form') {
      const id = String(body.id || '');
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json(res, 400, { error: 'معرّف الاستمارة غير صحيح.' });
      await db(`forms?id=eq.${encodeURIComponent(id)}`, 'DELETE');
      return json(res, 200, { ok: true });
    }

    if (req.method === 'POST' && action === 'delete-response') {
      const id = String(body.id || '');
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json(res, 400, { error: 'معرّف الرد غير صحيح.' });
      await db(`responses?id=eq.${encodeURIComponent(id)}`, 'DELETE');
      return json(res, 200, { ok: true });
    }

    if (req.method === 'POST' && action === 'import-backup') {
      const imported = Array.isArray(body.forms) ? body.forms : [];
      if (imported.length > 300) return json(res, 400, { error: 'النسخة الاحتياطية كبيرة جداً.' });
      const usedSlugs = new Set();
      for (const form of imported) {
        if (!form.id || !Array.isArray(form.fields)) continue;
        const importedSlug = String(form.slug || form.id).normalize('NFC').trim();
        const baseSlug = /^[\p{L}\p{N}]+(?:-[\p{L}\p{N}]+)*$/u.test(importedSlug) && importedSlug.length <= 80 ? importedSlug : form.id;
        let safeSlug = baseSlug;
        let suffix = 2;
        while (usedSlugs.has(safeSlug)) safeSlug = `${baseSlug.slice(0, 75)}-${suffix++}`;
        usedSlugs.add(safeSlug);
        const payload = { id: form.id, slug: safeSlug, title: String(form.title || 'استمارة مستوردة').slice(0, 120), description: String(form.description || ''), category: String(form.category || 'عام'), status: ['مسودة', 'نشطة', 'مغلقة'].includes(form.status) ? form.status : 'مسودة', fields: form.fields, settings: form.settings || {}, updated_at: new Date().toISOString() };
        await db('forms?on_conflict=id', 'POST', payload, 'resolution=merge-duplicates,return=minimal');
        const responseRows = (Array.isArray(form.responses) ? form.responses : []).map(r => ({ form_id: form.id, answers: r.answers || {}, submitted_at: r.submittedAt || r.submitted_at || new Date().toISOString() }));
        if (responseRows.length) await db('responses', 'POST', responseRows, 'return=minimal');
      }
      return json(res, 200, { ok: true, count: imported.length });
    }

    return json(res, 404, { error: 'العملية غير معروفة.' });
  } catch (error) {
    console.error('Admin API error:', error.message);
    return json(res, error.status && error.status < 500 ? error.status : 500, { error: error.status && error.status < 500 ? error.message : 'حدث خطأ في الخادم. تحقق من إعدادات Vercel وSupabase.' });
  }
};
