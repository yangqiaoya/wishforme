// functions/api/[[path]].js
// 所有 /api/* 请求都进这里。D1 通过 env.DB 访问，密钥通过 env.JWT_SECRET，管理员密码通过 env.ADMIN_PASSWORD。

const enc = new TextEncoder();

/* ---------------- 日期：统一按 Asia/Shanghai 计算「今天」 ----------------
   wishes.date 存的是 YYYY-MM-DD 文本，用 UTC 计算会导致中国时间 00:00–08:00
   被算成前一天（当天写的祝福在「收到的祝福」里看不到、还能补写昨天）。
   需要别的时区改 TZ_OFFSET_MIN 即可。 */
const TZ_OFFSET_MIN = 8 * 60;
const todayStr = (offsetMin = TZ_OFFSET_MIN) =>
  new Date(Date.now() + offsetMin * 60000).toISOString().slice(0, 10);

/* ---------------- base64 / base64url ---------------- */
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) =>
  Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

// token 专用：base64url，不含 + / =，不会被 URL / Cookie 吃掉
const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '==='.slice((t.length + 3) % 4)), c => c.charCodeAt(0));
};

const hmacKey = async (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

/* ---------------- 密码哈希 ----------------
   存储格式统一为 `base64(salt):base64(hash)`，迭代 10 万次。
   ⚠️ 实测：15 万次 PBKDF2 在 Pages Functions 上会超出 CPU 预算导致派生失败，
   表现为「密码校验永远失败」且 ensureAdmin 静默建不出管理员，因此固定 10 万次。
   验证时仍兼容历史格式 `迭代次数.base64(salt).base64(hash)`。 */
const PBKDF2_ITER = 100000;
const PBKDF2_ITER_MIN = 100000;

async function deriveHash(password, salt, iter) {
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    await crypto.subtle.importKey('raw', enc.encode(String(password)), 'PBKDF2', false, ['deriveBits']), 256);
  return b64(bits);
}

async function hashPw(password, salt = crypto.getRandomValues(new Uint8Array(16)), iter = PBKDF2_ITER) {
  return b64(salt) + ':' + await deriveHash(password, salt, iter);
}

// 定长比较，避免通过响应时间猜哈希
const safeEqual = (a, b) => {
  const x = String(a == null ? '' : a), y = String(b == null ? '' : b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
};

async function verifyPw(password, stored) {
  const s = String(stored || '');
  let iter, saltB64, hash;
  const parts = s.split('.');
  if (parts.length === 3 && /^\d+$/.test(parts[0])) {
    iter = Number(parts[0]); saltB64 = parts[1]; hash = parts[2];   // 历史格式 `iter.salt.hash`
  } else {
    const old = s.split(':');                                        // 当前格式 `salt:hash`
    if (old.length !== 2) return false;
    iter = PBKDF2_ITER_MIN; saltB64 = old[0]; hash = old[1];
  }
  if (!(iter >= PBKDF2_ITER_MIN && iter <= 1000000)) return false;
  try {
    return safeEqual(await deriveHash(password, unb64(saltB64), iter), hash);
  } catch (e) {
    // 不再静默返回 false，否则运行时异常会被误判成「密码错误」
    console.error('[auth] verifyPw failed:', e && e.message ? e.message : e);
    return false;
  }
}

/* ---------------- 配置自检 ---------------- */
function requireSecret(env) {
  const s = env && env.JWT_SECRET;
  if (!s || String(s).trim().length < 8) {
    const e = new Error('SERVER_MISCONFIG: JWT_SECRET 未设置或过短');
    e.code = 'SERVER_MISCONFIG';
    throw e;
  }
  return String(s).trim();
}
function requireDB(env) {
  if (!env || !env.DB || typeof env.DB.prepare !== 'function') {
    const e = new Error('SERVER_MISCONFIG: D1 绑定缺失（需在 Pages 绑定 DB -> wish-db）');
    e.code = 'SERVER_MISCONFIG';
    throw e;
  }
  return env.DB;
}

/* ---------------- 签名 Payload ----------------
   访问 token： u.<id>.<exp>.<pv>
   重置 token： r.<id>.<exp>.<pv>
   pv 是当前 password_hash 的摘要 —— 改密码后所有旧 token / 旧重置凭证自动失效。 */
const sha256b64url = async (s) => b64url(await crypto.subtle.digest('SHA-256', enc.encode(String(s))));
const pwTag = async (passwordHash) => (await sha256b64url(passwordHash)).slice(0, 12);

const TOKEN_TTL = 2592000;   // 30 天
const RESET_TTL = 900;       // 重置凭证 15 分钟

async function signPayload(payload, secret) {
  return payload + '.' + b64url(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(payload)));
}
async function verifyPayload(token, secret) {
  const t = String(token || '').trim();
  const i = t.lastIndexOf('.');
  if (i < 1) return null;
  const payload = t.slice(0, i), sig = t.slice(i + 1);
  if (!payload || !sig) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64url(sig), enc.encode(payload));
    return ok ? payload : null;
  } catch { return null; }
}

async function signToken(user, secret) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL;
  const pv = await pwTag(user.password_hash);
  return signPayload('u.' + user.id + '.' + exp + '.' + pv, secret);
}
async function signResetToken(user, secret) {
  const exp = Math.floor(Date.now() / 1000) + RESET_TTL;
  const pv = await pwTag(user.password_hash);
  return signPayload('r.' + user.id + '.' + exp + '.' + pv, secret);
}

async function readPayload(token, secret, kind) {
  const payload = await verifyPayload(token, secret);
  if (!payload) return null;
  const parts = payload.split('.');
  if (parts.length !== 4) return null;
  const [k, id, exp, pv] = parts;
  if (k !== kind || !/^\d+$/.test(id) || !/^\d+$/.test(exp) || !pv) return null;
  if (Number(exp) < Math.floor(Date.now() / 1000)) return null;
  return { id: Number(id), pv };
}

/* ---------------- 邀请码 ---------------- */
const genInviteCode = () => Array.from(crypto.getRandomValues(new Uint8Array(5)))
  .map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();   // 10 位十六进制

async function uniqueInviteCode(DB) {
  for (let i = 0; i < 5; i++) {
    const code = genInviteCode();
    const hit = await DB.prepare('select 1 from users where invite_code=?').bind(code).first();
    if (!hit) return code;
  }
  return genInviteCode();
}

const MAX_WISH = 2000;   // 祝福长度上限，防写爆 D1

/* ---------------- 好友申请 ----------------
   加好友不再直接双向写入 friendships，而是先写 friend_requests（待对方同意）。
   表结构按需自建，避免忘记手动执行 schema.sql 时功能整体不可用。 */
let friendReqReady = false;
async function ensureFriendReq(DB) {
  if (friendReqReady) return;
  await DB.prepare(
    'create table if not exists friend_requests (' +
    ' from_id integer not null, to_id integer not null,' +
    ' created_at integer not null default (unixepoch()),' +
    ' primary key (from_id, to_id))'
  ).run();
  friendReqReady = true;
}

/* ---------------- 公共祝福池 ----------------
   所有登录用户可见。发表 / 夸夸都可选择「用账号昵称」或「游客身份」，
   游客身份只是展示昵称，仍记录 user_id 用于作者删除权限。
   表结构按需自建，避免忘记执行 schema.sql 时整块功能不可用。 */
let poolReady = false;
async function ensurePool(DB) {
  if (poolReady) return;
  await DB.prepare(
    'create table if not exists blessing_pool (' +
    ' id integer primary key autoincrement,' +
    ' user_id integer not null,' +
    ' display_name text not null,' +
    ' is_guest integer not null default 0,' +
    ' content text not null,' +
    ' created_at integer not null default (unixepoch()))'
  ).run();
  await DB.prepare(
    'create table if not exists pool_praises (' +
    ' id integer primary key autoincrement,' +
    ' pool_id integer not null,' +
    ' user_id integer not null,' +
    ' display_name text not null,' +
    ' is_guest integer not null default 0,' +
    ' content text not null,' +
    ' created_at integer not null default (unixepoch()))'
  ).run();
  await DB.prepare('create index if not exists idx_pool_praises_pool on pool_praises (pool_id)').run();
  poolReady = true;
}

/* ---------------- 游客留言写入 ----------------
   正常库 wishes.from_id 可空，游客留言存 null。
   早期手动建的库可能 from_id 既是 NOT NULL 又挂了外键，写 null / 负数都会失败：
   null 撞 NOT NULL，负数撞 FOREIGN KEY。后者无法在代码层绕过（唯一索引还限制同一天多游客），
   只能修表结构，这里返回明确提示。 */
async function insertGuestWish(DB, toId, name, date, text) {
  const sql = 'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?)';
  try {
    await DB.prepare(sql).bind(null, toId, name, date, text, 'bless').run();
    return;
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    if (!/NOT NULL/i.test(msg)) throw e;
  }
  try {
    const ghostId = -(Date.now() * 1000 + Math.floor(Math.random() * 1000));
    await DB.prepare(sql).bind(ghostId, toId, name, date, text, 'bless').run();
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    if (/FOREIGN KEY/i.test(msg)) {
      const err2 = new Error('游客留言暂不可用：需要先修复数据库表结构（wishes.from_id 允许为空并去掉外键），详见给站长的迁移 SQL');
      err2.code = 'GUEST_SCHEMA';
      throw err2;
    }
    throw e;
  }
}

/* ---------------- 限流（进程内，够挡住简单的爆破/刷屏；多实例下非全局精确） ---------------- */
const RL = new Map();
function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  if (RL.size > 5000) RL.clear();
  const rec = RL.get(key);
  if (!rec || rec.reset <= now) { RL.set(key, { n: 1, reset: now + windowMs }); return true; }
  if (rec.n >= limit) return false;
  rec.n++;
  return true;
}
const ipOf = (req) => (
  req.headers.get('cf-connecting-ip')
  || (req.headers.get('x-forwarded-for') || '').split(',')[0].trim()
  || 'unknown'
);

/* ---------------- 管理员（唯一：username === admin） ----------------
   不再内置默认密码：只有配置了 ADMIN_PASSWORD 才会自动建号。 */
const ADMIN_USERNAME = 'admin';
const isAdminUser = (u) => !!(u && u.username === ADMIN_USERNAME);

let adminChecked = false;          // 每个 isolate 只检查一次，避免每个请求都查库
async function ensureAdmin(env) {
  if (adminChecked) return;
  adminChecked = true;
  try {
    const pwd = env && env.ADMIN_PASSWORD;
    if (!pwd || String(pwd).length < 6) {
      console.log('[admin] 未配置 ADMIN_PASSWORD，跳过管理员初始化');
      return;
    }
    const db = requireDB(env);
    const row = await db.prepare('select id from users where username=?').bind(ADMIN_USERNAME).first();
    if (row) return;
    await db.prepare(
      'insert into users (username,password_hash,nickname,invite_code,security_q,security_a_hash) values (?,?,?,?,?,?)'
    ).bind(ADMIN_USERNAME, await hashPw(String(pwd)), ADMIN_USERNAME, await uniqueInviteCode(db), null, null).run();
    console.log('[admin] 已创建管理员账号');
  } catch (e) {
    console.log('[admin] ensureAdmin skipped:', e && e.message ? e.message : e);
  }
}

/* ---------------- 安全 JSON 返回 ---------------- */
function json(data, statusOrInit = 200, init = {}) {
  let status = 200, opts = {};
  if (typeof statusOrInit === 'number') status = statusOrInit;
  else if (statusOrInit && typeof statusOrInit === 'object') opts = statusOrInit;
  if (init && typeof init === 'object') opts = Object.assign({}, opts, init);

  const raw = opts.status !== undefined ? opts.status : status;
  const n = Number(raw);
  status = (Number.isInteger(n) && n >= 200 && n <= 599) ? n : 200;

  const headers = new Headers(opts.headers || {});
  if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  return new Response(JSON.stringify(data ?? {}), { status, headers });
}
const err = (status, msg, extra) =>
  json(Object.assign({ error: msg }, extra || {}), { status });

const getCookie = (req, name) =>
  (req.headers.get('cookie') || '').split('; ').find(c => c.startsWith(name + '='))?.split('=')[1];

function tokenCookie(token, url, maxAge) {
  const secure = (url && url.protocol === 'https:') ? '; Secure' : '';
  return `token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

/* ✅ 返回：{ user } 正常 / null 未登录 / { misconfig: true } 配置异常（调用方回 500，不伪装成 401） */
async function me(req, env) {
  const token = getCookie(req, 'token')
    || (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();

  if (!token) return null;

  let secret, db;
  try { secret = requireSecret(env); }
  catch (e) { console.log('[auth] misconfig:', e.message); return { misconfig: e.message }; }
  try { db = requireDB(env); }
  catch (e) { console.log('[auth] misconfig:', e.message); return { misconfig: e.message }; }

  const t = await readPayload(token, secret, 'u');
  if (!t) {
    console.log('[auth] token 无效或已过期');
    return null;
  }

  try {
    const row = await db.prepare(
      'select id,username,nickname,invite_code,password_hash from users where id=?'
    ).bind(t.id).first();
    if (!row) { console.log('[auth] user not found, id=', t.id); return null; }
    if (!safeEqual(await pwTag(row.password_hash), t.pv)) {
      console.log('[auth] token 已失效（密码已修改）, id=', t.id);
      return null;
    }
    return {
      id: row.id, username: row.username, nickname: row.nickname,
      invite_code: row.invite_code, isAdmin: isAdminUser(row),
    };
  } catch (e) {
    console.log('[auth] db error:', e && e.message ? e.message : e);
    return { misconfig: 'D1 查询失败: ' + (e && e.message ? e.message : 'unknown') };
  }
}

const publicUser = (row, extra) => Object.assign({
  id: row.id, username: row.username, nickname: row.nickname,
  invite_code: row.invite_code, isAdmin: isAdminUser(row),
}, extra || {});

/* ---------------- 主路由 ---------------- */
async function handle(context) {
  const { request: req, env } = context;

  // ✅ 预检提到最前：不查 D1、不跑业务，直接 204
  if (req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Max-Age': '86400',
      },
    });
  }

  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/api/, '');        // /api/login -> /login
  const body = (req.method === 'POST' || req.method === 'PUT')
    ? await req.json().catch(() => ({})) : {};
  const auth = await me(req, env);
  if (auth && auth.misconfig) return err(500, auth.misconfig);
  const user = auth && !auth.misconfig ? auth : null;

  // 自动确保管理员账号存在（幂等；只在配置了 ADMIN_PASSWORD 时生效）
  await ensureAdmin(env);

  /* ---- 退出登录：清掉 HttpOnly Cookie ---- */
  if (p === '/logout') {
    return json({ ok: true }, { headers: { 'Set-Cookie': tokenCookie('', url, 0) } });
  }

  /* ---- 注册（支持邀请码自动加好友） ---- */
  if (p === '/register' && req.method === 'POST') {
    if (!rateLimit('reg:' + ipOf(req), 10, 3600 * 1000)) return err(429, '注册太频繁，请稍后再试');

    const { username, password, nickname, inviteCode, securityQ, securityA } = body;
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || '')) return err(400, '账号需 3–20 位字母/数字/下划线');
    // 管理员账号只允许由 ADMIN_PASSWORD 初始化，不能被抢注
    if (String(username).toLowerCase() === ADMIN_USERNAME) return err(409, '该账号名已被保留');
    if ((password || '').length < 6) return err(400, '密码至少 6 位');
    const nick = String(nickname || '').trim().slice(0, 20) || username;
    // 安全问题选填：都留空则跳过；否则问题和答案必须成对填写
    const sq = (securityQ || '').trim();
    const sa = (securityA || '').trim();
    if (sq || sa) {
      if (!sq || !sa) return err(400, '安全问题和答案需同时填写');
      if (sq.length > 100) return err(400, '安全问题不超过 100 字');
      if (sa.length > 100) return err(400, '安全答案不超过 100 字');
    }

    const DB = requireDB(env);          // 缺绑定 -> 500，不会伪装成 401

    const exist = await DB.prepare('select 1 from users where username=?').bind(username).first();
    if (exist) return err(409, '账号已存在');

    // ✅ 邀请码先校验，无效直接拒绝，不再产生「建了号但邀请码没生效」的半成品
    let hostId = null;
    if (inviteCode) {
      const host = await DB.prepare('select id from users where invite_code=?')
        .bind(String(inviteCode).toUpperCase().trim()).first();
      if (!host) return err(400, '邀请码无效');
      hostId = host.id;
    }

    const invite_code = await uniqueInviteCode(DB);
    const pwHash = await hashPw(password);
    const secAHash = sa ? await hashPw(sa) : null;
    const r = await DB.prepare(
      'insert into users (username,password_hash,nickname,invite_code,security_q,security_a_hash) values (?,?,?,?,?,?)'
    ).bind(username, pwHash, nick, invite_code, sq || null, secAHash).run();

    const uid = r.meta && r.meta.last_row_id;
    if (!uid) return err(500, '建号失败，请重试');

    if (hostId && hostId !== uid) {
      // 邀请码只发起好友申请，需对方同意后才成为好友（好友功能已改为「需同意」）
      try {
        await ensureFriendReq(DB);
        await DB.prepare('insert or ignore into friend_requests (from_id,to_id) values (?,?)')
          .bind(uid, hostId).run();
      } catch (e) {
        console.log('[friends] 邀请码好友申请写入失败:', e && e.message ? e.message : e);
      }
    }

    const token = await signToken({ id: uid, password_hash: pwHash }, requireSecret(env));
    return json(
      { ok: true, token, user: publicUser({ id: uid, username, nickname: nick, invite_code }) },
      { headers: { 'Set-Cookie': tokenCookie(token, url, TOKEN_TTL) } }
    );
  }

  /* ---- 登录 ---- */
  if (p === '/login' && req.method === 'POST') {
    if (!rateLimit('login:' + ipOf(req) + ':' + String(body.username || ''), 20, 10 * 60 * 1000))
      return err(429, '尝试太频繁，请 10 分钟后再试');


    const { username, password } = body;
    const DB = requireDB(env);
    const row = await DB.prepare(
      'select id,username,nickname,password_hash,invite_code from users where username=?'
    ).bind(username).first();
    if (!row || !(await verifyPw(password || '', row.password_hash))) return err(401, '账号或密码不对');

    const token = await signToken(row, requireSecret(env));
    return json(
      { ok: true, token, user: publicUser(row) },
      { headers: { 'Set-Cookie': tokenCookie(token, url, TOKEN_TTL) } }
    );
  }

  /* ---- 主人信息（免登录） ---- */
  if (p.startsWith('/user/')) {
    const code = (p.split('/')[2] || '').trim();
    if (!code) return err(400, '链接无效');
    const DB = requireDB(env);
    const u = await DB.prepare('select id,nickname,username from users where invite_code=? or username=?')
      .bind(code.toUpperCase(), code).first();
    if (!u) return err(404, '链接无效');
    const c = await DB.prepare('select count(*) as n from wishes where to_id=?').bind(u.id).first();
    return json({ id: u.id, nickname: u.nickname, username: u.username, wishCount: (c && c.n) || 0 });
  }

  /* ---- 公开页（免登录，好友写给主人） ---- */
  if (p.startsWith('/public/')) {
    const code = (p.split('/')[2] || '').trim();
    if (!code) return err(400, '链接无效');
    const DB = requireDB(env);
    const u = await DB.prepare('select id,nickname,username from users where invite_code=? or username=?')
      .bind(code.toUpperCase(), code).first();
    if (!u) return err(404, '链接无效');

    // POST —— 写祝福
    if (req.method === 'POST') {
      if (!rateLimit('pubw:' + ipOf(req), 30, 3600 * 1000)) return err(429, '写得太快啦，歇一会儿再来');

      const { date, text, visitorName } = body;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return err(400, '日期参数不对');
      if (date < todayStr()) return err(400, '不能写过去的日期');
      const trimmedText = String(text || '').trim();
      if (!trimmedText) return err(400, '写点什么再发送吧');
      if (trimmedText.length > MAX_WISH) return err(400, `祝福太长啦（最多 ${MAX_WISH} 字）`);

      if (user) {
        // 同一天可以写多条，不再覆盖更新
        try {
          await DB.prepare(
            'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?)'
          ).bind(user.id, u.id, null, date, trimmedText, 'bless').run();
        } catch (e) {
          if (/UNIQUE constraint/i.test(String(e && e.message ? e.message : e)))
            return err(409, '同一天写多条需要先在 D1 执行：DROP INDEX IF EXISTS idx_wishes_from_to_date;');
          throw e;
        }
      } else {
        const name = String(visitorName || '').trim().slice(0, 20);
        if (!name) return err(400, '请填写你的昵称');
        // ⚠️ 不再按「昵称 + 日期」覆盖已有记录（那样任何人都能改掉别人的留言）。
        //    完全相同的昵称 + 日期 + 内容视为重复提交，直接返回成功。
        const dup = await DB.prepare(
          'select id from wishes where to_id=? and date=? and from_name=? and text=?'
        ).bind(u.id, date, name, trimmedText).first();
        if (!dup) {
          await insertGuestWish(DB, u.id, name, date, trimmedText);
        }
      }
      return json({ ok: true });
    }

    // GET —— 只返回「我」写给主人的（隔离）；未来日期只给条数，当天才解锁
    if (req.method === 'GET') {
      const y = parseInt(url.searchParams.get('year') || '0', 10);
      const m = parseInt(url.searchParams.get('month') || '0', 10);
      const pre = (y && m >= 1 && m <= 12) ? `${y}-${String(m).padStart(2, '0')}%` : null;
      const today = todayStr();

      // 一次 join 取到登录用户昵称，避免逐条查 users（N+1）
      const base = 'select w.id,w.date,w.text,w.from_id,w.from_name,w.wish_type,u.nickname ' +
        'from wishes w left join users u on u.id=w.from_id where w.to_id=?';
      let sql, params;
      if (user) {
        sql = base + ' and w.from_id=?';
        params = [u.id, user.id];
      } else {
        const visitorName = (url.searchParams.get('visitorName') || '').trim();
        if (!visitorName) {
          return json({ owner: u.nickname || u.username, username: u.username, list: [], counts: {} });
        }
        sql = base + ' and w.from_name=?';
        params = [u.id, visitorName.slice(0, 20)];
      }
      // 未来日期的内容不返回，只统计条数
      sql += ' and w.date<=?'; params.push(today);
      if (pre) { sql += ' and w.date like ?'; params.push(pre); }
      sql += ' order by w.date limit 500';

      const r = await DB.prepare(sql).bind(...params).all();
      const results = (r.results || []).map(w => ({
        id: w.id, date: w.date, text: w.text,
        fromId: w.from_id, fromName: w.from_name || w.nickname || '匿名', type: w.wish_type,
      }));

      // 当月每天的条数（含未来日期，仅用于格子上的数字）
      let cntSql = 'select date,count(*) as n from wishes where to_id=?';
      const cntParams = [u.id];
      if (user) { cntSql += ' and from_id=?'; cntParams.push(user.id); }
      else { cntSql += ' and from_name=?'; cntParams.push((url.searchParams.get('visitorName') || '').trim().slice(0, 20)); }
      if (pre) { cntSql += ' and date like ?'; cntParams.push(pre); }
      cntSql += ' group by date';
      const cnt = await DB.prepare(cntSql).bind(...cntParams).all();
      const counts = {};
      (cnt.results || []).forEach(c => { counts[c.date] = c.n; });

      return json({ owner: u.nickname || u.username, username: u.username, list: results, counts });
    }

    return err(405, 'method not allowed');
  }

  // ✅ 登录态自检：前端启动时用它判断 token 是否真被认可
  if (p === '/me') {
    if (!user) return err(401, '未登录');
    return json(publicUser(user));
  }

  /* ---- 使用人次（= 注册用户数，免登录；前端每天最多拉一次并本地缓存） ---- */
  if (p === '/stats' && req.method === 'GET') {
    const DB = requireDB(env);
    const c = await DB.prepare('select count(*) as n from users').first();
    return json({ users: (c && c.n) || 0 });
  }

  /* ---- 忘记密码三步（免登录） ---- */
  if (p === '/forgot/ask' && req.method === 'POST') {
    if (!rateLimit('fga:' + ipOf(req), 20, 10 * 60 * 1000)) return err(429, '尝试太频繁，请稍后再试');
    const { username } = body;
    if (!username) return err(400, '请填写账号');
    const DB = requireDB(env);
    const row = await DB.prepare('select id, security_q from users where username=?').bind(username).first();
    if (!row) return err(404, '用户不存在');
    if (!row.security_q) return err(400, '该账号未设置安全问题，请联系管理员');
    return json({ ok: true, securityQ: row.security_q });
  }

  if (p === '/forgot/verify' && req.method === 'POST') {
    if (!rateLimit('fgv:' + ipOf(req) + ':' + String(body.username || ''), 5, 10 * 60 * 1000))
      return err(429, '答案错误次数过多，请 10 分钟后再试');

    const { username, securityA } = body;
    if (!username) return err(400, '请填写账号');
    const DB = requireDB(env);
    const row = await DB.prepare('select id, password_hash, security_a_hash from users where username=?')
      .bind(username).first();
    if (!row) return err(404, '用户不存在');
    if (!row.security_a_hash) return err(400, '该账号未设置安全问题');
    if (!(await verifyPw(String(securityA || '').trim(), row.security_a_hash)))
      return err(401, '安全答案不对');
    const token = await signResetToken(row, requireSecret(env));
    return json({ ok: true, resetToken: token });
  }

  if (p === '/forgot/reset' && req.method === 'POST') {
    const { resetToken, newPassword } = body;
    if (!resetToken) return err(400, '缺少重置凭证');
    if ((newPassword || '').length < 6) return err(400, '密码至少 6 位');
    const secret = requireSecret(env);
    const DB = requireDB(env);

    const t = await readPayload(resetToken, secret, 'r');
    if (!t) return err(400, '重置凭证无效或已过期');

    const row = await DB.prepare('select id, password_hash from users where id=?').bind(t.id).first();
    // pv 绑定当前密码哈希：改过密码后凭证立即作废（不可重放）
    if (!row || !safeEqual(await pwTag(row.password_hash), t.pv))
      return err(400, '重置凭证无效或已过期');

    await DB.prepare('update users set password_hash=? where id=?').bind(await hashPw(newPassword), t.id).run();
    return json({ ok: true });
  }

  if (!user) return err(401, '未登录');

  /* ---- 公共祝福池：列表（含每条祝福下的弹幕夸夸） ---- */
  if (p === '/pool' && req.method === 'GET') {
    const DB = requireDB(env);
    await ensurePool(DB);
    const r = await DB.prepare(
      'select id,user_id,display_name,is_guest,content,created_at from blessing_pool order by id desc limit 100'
    ).all();
    const topics = r.results || [];
    const ids = topics.map(x => x.id);

    let pr = { results: [] };
    if (ids.length) {
      pr = await DB.prepare(
        'select id,pool_id,user_id,display_name,is_guest,content,created_at from pool_praises ' +
        'where pool_id in (' + ids.map(() => '?').join(',') + ') order by id limit 2000'
      ).bind(...ids).all();
    }
    const byPool = {};
    (pr.results || []).forEach(x => { (byPool[x.pool_id] = byPool[x.pool_id] || []).push(x); });
    const mine = (row) => row.user_id != null && Number(row.user_id) === Number(user.id);

    return json({
      items: topics.map(tp => ({
        id: tp.id,
        content: tp.content,
        displayName: tp.display_name,
        isGuest: !!tp.is_guest,
        isMine: mine(tp),
        createdAt: tp.created_at,
        praises: (byPool[tp.id] || []).map(pp => ({
          id: pp.id,
          content: pp.content,
          displayName: pp.display_name,
          isGuest: !!pp.is_guest,
          isMine: mine(pp),
          createdAt: pp.created_at,
        })),
      })),
    });
  }

  /* ---- 公共祝福池：发表一条祝福 ---- */
  if (p === '/pool' && req.method === 'POST') {
    if (!rateLimit('pool:' + user.id, 20, 3600 * 1000)) return err(429, '发表太频繁，请稍后再试');
    const content = String(body.content || '').trim();
    if (!content) return err(400, '写点什么再发表吧');
    if (content.length > 500) return err(400, '内容太长啦（最多 500 字）');

    let displayName, isGuest = body.asGuest ? 1 : 0;
    if (isGuest) {
      displayName = String(body.guestName || '').trim().slice(0, 20);
      if (!displayName) return err(400, '请填写游客昵称');
    } else {
      displayName = user.nickname || user.username;
    }

    const DB = requireDB(env);
    await ensurePool(DB);
    const r = await DB.prepare(
      'insert into blessing_pool (user_id,display_name,is_guest,content) values (?,?,?,?)'
    ).bind(user.id, displayName, isGuest, content).run();
    return json({ ok: true, id: (r.meta && r.meta.last_row_id) || null });
  }

  /* ---- 公共祝福池：给某条祝福夸夸 ---- */
  const poolPraise = p.match(/^\/pool\/(\d+)\/praises$/);
  if (poolPraise && req.method === 'POST') {
    const pid = parseInt(poolPraise[1], 10);
    if (!rateLimit('poolp:' + user.id, 60, 3600 * 1000)) return err(429, '夸夸太频繁，请稍后再试');
    const content = String(body.content || '').trim();
    if (!content) return err(400, '写点什么再夸夸吧');
    if (content.length > 200) return err(400, '夸夸内容太长啦（最多 200 字）');

    let displayName, isGuest = body.asGuest ? 1 : 0;
    if (isGuest) {
      displayName = String(body.guestName || '').trim().slice(0, 20);
      if (!displayName) return err(400, '请填写游客昵称');
    } else {
      displayName = user.nickname || user.username;
    }

    const DB = requireDB(env);
    await ensurePool(DB);
    const tp = await DB.prepare('select id from blessing_pool where id=?').bind(pid).first();
    if (!tp) return err(404, '祝福不存在');
    await DB.prepare(
      'insert into pool_praises (pool_id,user_id,display_name,is_guest,content) values (?,?,?,?,?)'
    ).bind(pid, user.id, displayName, isGuest, content).run();
    return json({ ok: true });
  }

  /* ---- 公共祝福池：删除自己的祝福（管理员可删任意） ---- */
  const poolDel = p.match(/^\/pool\/(\d+)$/);
  if (poolDel && req.method === 'DELETE') {
    const pid = parseInt(poolDel[1], 10);
    const DB = requireDB(env);
    await ensurePool(DB);
    const tp = await DB.prepare('select user_id from blessing_pool where id=?').bind(pid).first();
    if (!tp) return json({ ok: true });
    if (Number(tp.user_id) !== Number(user.id) && !isAdminUser(user)) return err(403, '无权限');
    await DB.batch([
      DB.prepare('delete from pool_praises where pool_id=?').bind(pid),
      DB.prepare('delete from blessing_pool where id=?').bind(pid),
    ]);
    return json({ ok: true });
  }

  /* ---- 日历：我写的 + 收到的 ---- */
  if (p === '/calendar') {
    const y = parseInt(url.searchParams.get('year') || new Date().getFullYear(), 10);
    const m = parseInt(url.searchParams.get('month') || (new Date().getMonth() + 1), 10); // 1-12
    if (!Number.isInteger(y) || !Number.isInteger(m) || m < 1 || m > 12) return err(400, '月份参数不对');

    const pre = `${y}-${String(m).padStart(2, '0')}`;
    const today = todayStr();
    const DB = requireDB(env);

    // 我写的（同一天可以多条）
    const mine = await DB.prepare(
      'select date,text,wish_type from wishes where from_id=? and date like ? order by id'
    ).bind(user.id, pre + '%').all();
    const mineMap = {};
    (mine.results || []).forEach(r => { (mineMap[r.date] = mineMap[r.date] || []).push(r.text); });

    // 收到的明细：只返回「今天及以前」；未来日期只给条数（当天才解锁）
    const rec = await DB.prepare(
      'select w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w ' +
      'left join users u on u.id=w.from_id where w.to_id=? and w.date like ? and w.date<=? ' +
      'and (w.from_id is null or w.from_id<>?)'
    ).bind(user.id, pre + '%', today, user.id).all();

    const recList = (rec.results || []).map(r => ({
      date: r.date, text: r.text, type: r.wish_type,
      fromName: r.from_name || r.nickname || '匿名',
    }));

    // 按日期统计条数：自己的 + 别人写的（含未来日期，仅用于日历上的数字）
    const mineCnt = await DB.prepare(
      'select date,count(*) as n from wishes where from_id=? and date like ? group by date'
    ).bind(user.id, pre + '%').all();
    const recvCnt = await DB.prepare(
      'select date,count(*) as n from wishes where to_id=? and date like ? and (from_id is null or from_id<>?) group by date'
    ).bind(user.id, pre + '%', user.id).all();
    const counts = {}, recvCounts = {};
    (mineCnt.results || []).forEach(r => { counts[r.date] = (counts[r.date] || 0) + r.n; });
    (recvCnt.results || []).forEach(r => {
      recvCounts[r.date] = (recvCounts[r.date] || 0) + r.n;
      counts[r.date] = (counts[r.date] || 0) + r.n;
    });

    return json({
      mine: mineMap,
      received: recList.reduce((a, r) => ((a[r.date] = a[r.date] || []).push(r), a), {}),
      counts,
      recvCounts,
      friends: recList.map(r => ({ date: r.date, text: r.text, ownerName: r.fromName })),
    });
  }

  /* ---- 写 / 更新祝福 ---- */
  if (p === '/wishes' && req.method === 'POST') {
    const { date, text, toId, type } = body;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return err(400, '日期参数不对');
    if (date < todayStr()) return err(400, '不能写过去的日期');
    const trimmedText = String(text || '').trim();
    if (!trimmedText) return err(400, '写点什么再保存吧');
    if (trimmedText.length > MAX_WISH) return err(400, `祝福太长啦（最多 ${MAX_WISH} 字）`);

    const to = parseInt(toId, 10) || user.id;
    if (to !== user.id) {
      const target = await env.DB.prepare('select 1 from users where id=?').bind(to).first();
      if (!target) return err(400, '收件人不存在');
    }
    const wishType = (type === 'bless' || type === 'praise') ? type : 'bless';
    // 同一天可以写多条，不再覆盖更新
    try {
      await env.DB.prepare(
        'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?)'
      ).bind(user.id, to, null, date, trimmedText, wishType).run();
    } catch (e) {
      if (/UNIQUE constraint/i.test(String(e && e.message ? e.message : e)))
        return err(409, '同一天写多条需要先在 D1 执行：DROP INDEX IF EXISTS idx_wishes_from_to_date;');
      throw e;
    }
    return json({ ok: true });
  }

  /* ---- 删除祝福：自己写的，或别人写到自己日历上的（主人可清理访客留言） ---- */
  if (p.startsWith('/wishes/') && req.method === 'DELETE') {
    const id = parseInt(p.split('/')[2], 10);
    if (!id) return err(400, '参数不对');
    await env.DB.prepare('delete from wishes where id=? and (from_id=? or to_id=?)')
      .bind(id, user.id, user.id).run();
    return json({ ok: true });
  }

  /* ---- 列表 ---- */
  if (p === '/wishes' && req.method === 'GET') {
    const r = await env.DB.prepare(
      'select id,date,text,wish_type,to_id from wishes where from_id=? order by date limit 500'
    ).bind(user.id).all();
    return json((r.results || []).map(x => ({
      id: x.id, date: x.date, text: x.text, type: x.wish_type, toId: x.to_id,
    })));
  }

  if (p === '/wishes/received') {
    const today = todayStr();
    // 收到的祝福：排除自己写给自己的（避免与「我写的祝福」重复展示）
    const r = await env.DB.prepare(
      'select w.id,w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w ' +
      'left join users u on u.id=w.from_id where w.to_id=? and w.date<=? ' +
      'and (w.from_id is null or w.from_id<>?) order by w.created_at desc limit 500'
    ).bind(user.id, today, user.id).all();
    return json((r.results || []).map(x => ({
      id: x.id, date: x.date, text: x.text, type: x.wish_type,
      fromName: x.from_name || x.nickname || '匿名',
    })));
  }

  /* ---- 好友 / 搜索 ---- */
  if (p === '/users/search') {
    const kw = (url.searchParams.get('kw') || '').trim();
    if (!kw) return json([]);
    const DB = requireDB(env);
    await ensureFriendReq(DB);
    const r = await DB.prepare(
      'select id,username,nickname from users where (nickname like ? or username like ?) and id!=? limit 20'
    ).bind('%' + kw + '%', '%' + kw + '%', user.id).all();
    const fr = await DB.prepare('select friend_id from friendships where user_id=?').bind(user.id).all();
    const fset = new Set((fr.results || []).map(x => x.friend_id));
    // 我已经申请过的人（等待对方同意）/ 已经申请过我的人（可以直接同意）
    const outReq = await DB.prepare('select to_id from friend_requests where from_id=?').bind(user.id).all();
    const outSet = new Set((outReq.results || []).map(x => x.to_id));
    const inReq = await DB.prepare('select from_id from friend_requests where to_id=?').bind(user.id).all();
    const inSet = new Set((inReq.results || []).map(x => x.from_id));
    return json((r.results || []).map(u => ({
      ...u,
      isFriend: fset.has(u.id),
      reqOut: outSet.has(u.id),
      reqIn: inSet.has(u.id),
    })));
  }

  if (p === '/friends' && req.method === 'GET') {
    const r = await env.DB.prepare(
      'select u.id,u.username,u.nickname,u.invite_code from friendships f ' +
      'join users u on u.id=f.friend_id where f.user_id=?'
    ).bind(user.id).all();
    return json(r.results || []);
  }

  /* ---- 收到的（待处理）好友申请 ---- */
  if (p === '/friends/requests' && req.method === 'GET') {
    const DB = requireDB(env);
    await ensureFriendReq(DB);
    const r = await DB.prepare(
      'select u.id,u.username,u.nickname from friend_requests q ' +
      'join users u on u.id=q.from_id where q.to_id=? order by q.created_at desc'
    ).bind(user.id).all();
    return json(r.results || []);
  }

  /* ---- 同意好友申请：双向建立好友关系并清掉申请 ---- */
  if (p === '/friends/accept' && req.method === 'POST') {
    const fid = parseInt(body.fromId, 10);
    if (!fid) return err(400, '参数不对');
    const DB = requireDB(env);
    await ensureFriendReq(DB);
    const req = await DB.prepare(
      'select 1 from friend_requests where from_id=? and to_id=?'
    ).bind(fid, user.id).first();
    if (!req) return err(404, '申请不存在或已被处理');
    await DB.batch([
      DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(user.id, fid),
      DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(fid, user.id),
      DB.prepare('delete from friend_requests where (from_id=? and to_id=?) or (from_id=? and to_id=?)')
        .bind(fid, user.id, user.id, fid),
    ]);
    return json({ ok: true });
  }

  /* ---- 拒绝好友申请 ---- */
  if (p === '/friends/reject' && req.method === 'POST') {
    const fid = parseInt(body.fromId, 10);
    if (!fid) return err(400, '参数不对');
    const DB = requireDB(env);
    await ensureFriendReq(DB);
    await DB.prepare('delete from friend_requests where from_id=? and to_id=?')
      .bind(fid, user.id).run();
    return json({ ok: true });
  }

  /* ---- 删除好友：双向解除关系，并清掉双向的待处理申请 ---- */
  if (p.startsWith('/friends/') && req.method === 'DELETE') {
    const fid = parseInt(p.split('/')[2], 10);
    if (!fid) return err(400, '参数不对');
    const DB = requireDB(env);
    await DB.prepare(
      'delete from friendships where (user_id=? and friend_id=?) or (user_id=? and friend_id=?)'
    ).bind(user.id, fid, fid, user.id).run();
    try {
      await ensureFriendReq(DB);
      await DB.prepare(
        'delete from friend_requests where (from_id=? and to_id=?) or (from_id=? and to_id=?)'
      ).bind(user.id, fid, fid, user.id).run();
    } catch (e) {
      console.log('[friends] 清理好友申请失败:', e && e.message ? e.message : e);
    }
    return json({ ok: true });
  }

  if (p === '/friends' && req.method === 'POST') {
    const pid = parseInt(body.peerId, 10);
    if (!pid) return err(400, '参数不对');
    if (pid === user.id) return err(400, '不能加自己');
    if (!rateLimit('fr:' + user.id, 20, 10 * 60 * 1000)) return err(429, '操作太频繁，请稍后再试');
    const DB = requireDB(env);
    await ensureFriendReq(DB);
    const target = await DB.prepare('select 1 from users where id=?').bind(pid).first();
    if (!target) return err(400, '用户不存在');
    const already = await DB.prepare(
      'select 1 from friendships where user_id=? and friend_id=?'
    ).bind(user.id, pid).first();
    if (already) return json({ ok: true, already: true });
    // 对方已经申请过我 → 直接视为同意，双向成为好友
    const reverse = await DB.prepare(
      'select 1 from friend_requests where from_id=? and to_id=?'
    ).bind(pid, user.id).first();
    if (reverse) {
      await DB.batch([
        DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(user.id, pid),
        DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(pid, user.id),
        DB.prepare('delete from friend_requests where (from_id=? and to_id=?) or (from_id=? and to_id=?)')
          .bind(pid, user.id, user.id, pid),
      ]);
      return json({ ok: true, accepted: true });
    }
    // 普通情况：只记录申请，等对方同意
    await DB.prepare('insert or ignore into friend_requests (from_id,to_id) values (?,?)')
      .bind(user.id, pid).run();
    return json({ ok: true, pending: true });
  }

  /* ---- 安全问题：登录后补设 / 修改（忘记密码靠它重置） ---- */
  if (p === '/security' && req.method === 'GET') {
    const row = await env.DB.prepare('select security_q from users where id=?').bind(user.id).first();
    return json({ hasQuestion: !!(row && row.security_q), securityQ: (row && row.security_q) || '' });
  }

  if (p === '/security' && req.method === 'POST') {
    if (!rateLimit('sec:' + user.id, 10, 10 * 60 * 1000)) return err(429, '尝试太频繁，请稍后再试');

    const { securityQ, securityA, password } = body;
    const sq = String(securityQ || '').trim();
    const sa = String(securityA || '').trim();
    if (!sq || !sa) return err(400, '安全问题和答案需同时填写');
    if (sq.length > 100) return err(400, '安全问题不超过 100 字');
    if (sa.length > 100) return err(400, '安全答案不超过 100 字');
    if (!password) return err(400, '请输入当前密码');

    const row = await env.DB.prepare('select password_hash from users where id=?').bind(user.id).first();
    if (!row || !(await verifyPw(String(password), row.password_hash))) return err(401, '当前密码不对');

    await env.DB.prepare('update users set security_q=?, security_a_hash=? where id=?')
      .bind(sq, await hashPw(sa), user.id).run();
    return json({ ok: true });
  }

  /* ---- 反馈留言板（登录用户提交 / 查看自己的） ---- */
  if (p === '/feedback' && req.method === 'POST') {
    if (!rateLimit('fb:' + user.id, 10, 3600 * 1000)) return err(429, '提交太频繁，请稍后再试');
    const content = String(body.content || '').trim();
    const contact = String(body.contact || '').trim();
    if (!content) return err(400, '反馈内容不能为空');
    if (content.length > 2000) return err(400, '反馈内容不超过 2000 字');
    if (contact.length > 200) return err(400, '联系方式不超过 200 字');
    await env.DB.prepare(
      'insert into feedback (user_id, username, contact, content) values (?,?,?,?)'
    ).bind(user.id, user.username, contact || null, content).run();
    return json({ ok: true });
  }

  if (p === '/feedback/mine') {
    const r = await env.DB.prepare(
      'select id, content, contact, is_read, admin_reply, created_at from feedback where user_id=? order by id desc limit 100'
    ).bind(user.id).all();
    return json({ list: r.results || [] });
  }

  /* ---- 反馈管理（仅管理员 admin） ---- */
  if (p === '/admin/feedback') {
    if (!isAdminUser(user)) return err(403, '无权限');
    const r = await env.DB.prepare(
      'select id, user_id, username, contact, content, is_read, admin_reply, created_at from feedback order by id desc limit 300'
    ).all();
    const list = r.results || [];
    const unread = list.filter(x => !x.is_read).length;
    return json({ list, unread });
  }

  if (p === '/admin/feedback/read' && req.method === 'POST') {
    if (!isAdminUser(user)) return err(403, '无权限');
    const id = parseInt(body.id, 10);
    if (!id) return err(400, '参数不对');
    await env.DB.prepare('update feedback set is_read=? where id=?').bind(body.read === false ? 0 : 1, id).run();
    return json({ ok: true });
  }

  if (p === '/admin/feedback/reply' && req.method === 'POST') {
    if (!isAdminUser(user)) return err(403, '无权限');
    const id = parseInt(body.id, 10);
    const reply = String(body.reply || '').trim();
    if (!id) return err(400, '参数不对');
    if (reply.length > 2000) return err(400, '回复不超过 2000 字');
    await env.DB.prepare('update feedback set admin_reply=?, is_read=1 where id=?').bind(reply || null, id).run();
    return json({ ok: true });
  }

  if (p === '/admin/feedback/delete' && req.method === 'POST') {
    if (!isAdminUser(user)) return err(403, '无权限');
    const id = parseInt(body.id, 10);
    if (!id) return err(400, '参数不对');
    await env.DB.prepare('delete from feedback where id=?').bind(id).run();
    return json({ ok: true });
  }

  return err(404, 'not found');
}

export async function onRequest(context) {
  try {
    return await handle(context);
  } catch (e) {
    // ✅ 配置类错误单独识别，返回可读的 500，而不是伪装成「未登录」
    if (e && e.code === 'SERVER_MISCONFIG') {
      console.error('[api] misconfig:', e.message);
      return err(500, e.message);
    }
    console.error('[api] error:', e && e.stack ? e.stack : e);
    return err(500, String(e && e.message ? e.message : 'server error'));
  }
}


