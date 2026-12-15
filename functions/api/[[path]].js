// functions/api/[[path]].js
// 所有 /api/* 请求都进这里。D1 通过 env.DB 访问，密钥通过 env.JWT_SECRET。
// ✅ 最终版：清理 visitor_key / 认证区分日志 / id 校验 / 配置自检（不再把配置异常伪装成「未登录」）

const enc = new TextEncoder();

/* ---------------- base64 / base64url ---------------- */
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) =>
  Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

// ✅ token 专用：base64url，不含 + / =，不会被 URL / Cookie 吃掉
const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '==='.slice((t.length + 3) % 4)), c => c.charCodeAt(0));
};

const hmacKey = async (secret) =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

/* ---------------- 密码哈希 ---------------- */
async function hashPw(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']), 256);
  return b64(salt) + ':' + b64(bits);
}
const verifyPw = async (password, stored) => {
  if (!stored || !String(stored).includes(':')) return false;
  const [s, h] = String(stored).split(':');
  const check = await hashPw(password, unb64(s));
  return check.split(':')[1] === h;
};

/* ---------------- Token：`<sig>.<uid>` ----------------
   ✅ 签名用 base64url，整体只含 [A-Za-z0-9_.-]，URL / Cookie 安全
   ⚠️ 密钥缺失时直接抛错，不再静默回落 'dev'（否则会签发一把验不过的假凭证） */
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

const signToken = async (id, secret) =>
  `${id}.${b64url(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(String(id))))}`;

const signResetToken = async (id, secret) => {
  const exp = Math.floor(Date.now() / 1000) + 900;
  const payload = `${id}.${exp}`;
  const sig = b64url(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(payload)));
  return `${payload}.${sig}`;
};

const verifyResetToken = async (token, secret) => {
  const t = String(token || '').trim();
  const parts = t.split('.');
  if (parts.length !== 3) return null;
  const [id, exp, sig] = parts;
  if (!/^\d+$/.test(id) || !/^\d+$/.test(exp)) return null;
  if (Number(exp) < Math.floor(Date.now() / 1000)) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64url(sig), enc.encode(id + '.' + exp));
    return ok ? Number(id) : null;
  } catch { return null; }
};

const verifyToken = async (token, secret) => {
  const t = String(token || '').trim();
  const i = t.lastIndexOf('.');
  if (i < 1) return false;
  const id = t.slice(0, i), sig = t.slice(i + 1);
  if (!/^\d+$/.test(id) || !sig) return false;          // ✅ id 必须纯数字，杜绝脏值进 SQL
  try {
    return await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64url(sig), enc.encode(id));
  } catch { return false; }
};

const genCode = () => Math.random().toString(36).slice(2, 10).toUpperCase();
const MAX_WISH = 2000;   // 祝福长度上限，防写爆 D1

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
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  return new Response(JSON.stringify(data ?? {}), { status, headers });
}
const err = (status, msg, extra) =>
  json(Object.assign({ error: msg }, extra || {}), { status });

const getCookie = (req, name) =>
  (req.headers.get('cookie') || '').split('; ').find(c => c.startsWith(name + '='))?.split('=')[1];

/* ✅ 返回：{ user } 正常 / null 未登录 / { misconfig: true } 配置异常（调用方回 500，不伪装成 401） */
async function me(req, env) {
  const token = getCookie(req, 'token')
    || (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();

  if (!token) {
    console.log('[auth] no token');
    return null;
  }

  let secret;
  try { secret = requireSecret(env); }
  catch (e) { console.log('[auth] misconfig:', e.message); return { misconfig: e.message }; }

  let db;
  try { db = requireDB(env); }
  catch (e) { console.log('[auth] misconfig:', e.message); return { misconfig: e.message }; }

  if (!(await verifyToken(token, secret))) {
    console.log('[auth] verify FAILED | secretSet=' + !!env.JWT_SECRET +
                ' | tokenHead=' + token.slice(0, 24));
    return null;
  }

  const id = token.slice(0, token.lastIndexOf('.'));
  if (!/^\d+$/.test(id)) {
    console.log('[auth] bad id in token:', id);
    return null;
  }

  try {
    const row = await db.prepare('select id, username, nickname, invite_code from users where id=?')
      .bind(id).first();
    if (!row) console.log('[auth] user not found, id=', id);
    return row || null;
  } catch (e) {
    console.log('[auth] db error:', e && e.message ? e.message : e);
    return { misconfig: 'D1 查询失败: ' + (e && e.message ? e.message : 'unknown') };
  }
}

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

  /* ---- 注册（支持邀请码自动加好友） ---- */
  if (p === '/register' && req.method === 'POST') {
    const { username, password, nickname, inviteCode, securityQ, securityA } = body;
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || '')) return err(400, '账号需 3–20 位字母/数字/下划线');
    if ((password || '').length < 6) return err(400, '密码至少 6 位');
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

    const invite_code = genCode();
    const secQ = sq || null;
    const secAHash = sa ? await hashPw(sa) : null;
    const r = await DB.prepare(
      'insert into users (username,password_hash,nickname,invite_code,security_q,security_a_hash) values (?,?,?,?,?,?)'
    ).bind(username, await hashPw(password), nickname || username, invite_code, secQ, secAHash).run();

    const uid = r.meta && r.meta.last_row_id;
    if (!uid) return err(500, '建号失败，请重试');

    if (hostId && hostId !== uid) {
      await DB.batch([
        DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(uid, hostId),
        DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(hostId, uid),
      ]);
    }

    const token = await signToken(uid, requireSecret(env));
    return json(
      { ok: true, token, user: { id: uid, username, nickname: nickname || username, invite_code } },
      { headers: { 'Set-Cookie': `token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } }
    );
  }

  /* ---- 登录 ---- */
  if (p === '/login' && req.method === 'POST') {
    const { username, password } = body;
    const DB = requireDB(env);
    const row = await DB.prepare(
      'select id,username,nickname,password_hash,invite_code from users where username=?'
    ).bind(username).first();
    if (!row || !(await verifyPw(password || '', row.password_hash))) return err(401, '账号或密码不对');

    const token = await signToken(row.id, requireSecret(env));
    return json(
      { ok: true, token, user: { id: row.id, username: row.username, nickname: row.nickname, invite_code: row.invite_code } },
      { headers: { 'Set-Cookie': `token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000` } }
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

  /* ---- 公开页（免登录，好友写给主人）
     ✅ 已彻底移除 visitor_key，完全兼容现有 wishes 表结构，无需任何 alter table ---- */
  if (p.startsWith('/public/')) {
    const code = (p.split('/')[2] || '').trim();
    if (!code) return err(400, '链接无效');
    const DB = requireDB(env);
    const u = await DB.prepare('select id,nickname,username from users where invite_code=? or username=?')
      .bind(code.toUpperCase(), code).first();
    if (!u) return err(404, '链接无效');

    // POST —— 写祝福
    if (req.method === 'POST') {
      const { date, text, visitorName } = body;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return err(400, '日期参数不对');
      const today = new Date().toISOString().slice(0, 10);
      if (date < today) return err(400, '不能写过去的日期');
      const trimmedText = String(text || '').trim();
      if (!trimmedText) return err(400, '写点什么再发送吧');
      if (trimmedText.length > MAX_WISH) return err(400, `祝福太长啦（最多 ${MAX_WISH} 字）`);

      if (user) {
        await DB.prepare(
          'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?) ' +
          'on conflict(from_id,to_id,date) do update set text=excluded.text, created_at=unixepoch()'
        ).bind(user.id, u.id, null, date, trimmedText, 'bless').run();
      } else {
        const name = (visitorName || '').trim();
        if (!name) return err(400, '请填写你的昵称');
        const vname = name.slice(0, 20);
        // 同一昵称同一天只留一条，重复写则覆盖
        const ex = await DB.prepare(
          'select id from wishes where to_id=? and date=? and from_name=?'
        ).bind(u.id, date, vname).first();
        if (ex) {
          await DB.prepare('update wishes set text=?, created_at=unixepoch() where id=?')
            .bind(trimmedText, ex.id).run();
        } else {
          await DB.prepare(
            'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?)'
          ).bind(null, u.id, vname, date, trimmedText, 'bless').run();
        }
      }
      return json({ ok: true });
    }

    // GET —— 只返回「我」写给主人的（隔离）
    if (req.method === 'GET') {
      const y = parseInt(url.searchParams.get('year') || '0', 10);
      const m = parseInt(url.searchParams.get('month') || '0', 10);
      const pre = (y && m >= 1 && m <= 12) ? `${y}-${String(m).padStart(2, '0')}%` : null;

      let sql, params;
      if (user) {
        sql = pre
          ? 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_id=? and date like ? order by date'
          : 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_id=? order by date';
        params = pre ? [u.id, user.id, pre] : [u.id, user.id];
      } else {
        const visitorName = (url.searchParams.get('visitorName') || '').trim();
        if (!visitorName) {
          return json({ owner: u.nickname || u.username, username: u.username, list: [] });
        }
        sql = pre
          ? 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_name=? and date like ? order by date'
          : 'select id,date,text,from_id,from_name,wish_type from wishes where to_id=? and from_name=? order by date';
        params = pre ? [u.id, visitorName.slice(0, 20), pre] : [u.id, visitorName.slice(0, 20)];
      }

      const r = await DB.prepare(sql).bind(...params).all();
      const names = {}, results = [];
      for (const w of (r.results || [])) {
        let fromName = w.from_name || null;
        if (!fromName && w.from_id != null) {
          if (!names[w.from_id]) {
            names[w.from_id] = (await DB.prepare('select nickname from users where id=?')
              .bind(w.from_id).first())?.nickname || null;
          }
          fromName = names[w.from_id];
        }
        results.push({
          id: w.id, date: w.date, text: w.text,
          fromId: w.from_id, fromName: fromName || '匿名', type: w.wish_type,
        });
      }
      return json({ owner: u.nickname || u.username, username: u.username, list: results });
    }

    return err(405, 'method not allowed');
  }

  // ✅ 登录态自检：前端可用它判断 token 是否真被认可，而不是靠业务 401 猜
  if (p === '/me') {
    if (!user) return err(401, '未登录');
    return json({ id: user.id, username: user.username, nickname: user.nickname, invite_code: user.invite_code });
  }

  /* ---- 忘记密码三步（免登录） ---- */
  if (p === '/forgot/ask' && req.method === 'POST') {
    const { username } = body;
    if (!username) return err(400, '请填写账号');
    const DB = requireDB(env);
    const row = await DB.prepare('select id, security_q from users where username=?').bind(username).first();
    if (!row) return err(404, '用户不存在');
    if (!row.security_q) return err(400, '该账号未设置安全问题，请联系管理员');
    return json({ ok: true, securityQ: row.security_q });
  }

  if (p === '/forgot/verify' && req.method === 'POST') {
    const { username, securityA } = body;
    if (!username) return err(400, '请填写账号');
    const DB = requireDB(env);
    const row = await DB.prepare('select id, security_a_hash from users where username=?').bind(username).first();
    if (!row) return err(404, '用户不存在');
    if (!row.security_a_hash) return err(400, '该账号未设置安全问题');
    if (!(await verifyPw(String(securityA || '').trim(), row.security_a_hash)))
      return err(401, '安全答案不对');
    const token = await signResetToken(row.id, requireSecret(env));
    return json({ ok: true, resetToken: token });
  }

  if (p === '/forgot/reset' && req.method === 'POST') {
    const { resetToken, newPassword } = body;
    if (!resetToken) return err(400, '缺少重置凭证');
    if ((newPassword || '').length < 6) return err(400, '密码至少 6 位');
    const secret = requireSecret(env);
    const uid = await verifyResetToken(resetToken, secret);
    if (!uid) return err(400, '重置凭证无效或已过期');
    const DB = requireDB(env);
    await DB.prepare('update users set password_hash=? where id=?').bind(await hashPw(newPassword), uid).run();
    return json({ ok: true });
  }

  if (!user) return err(401, '未登录');

  /* ---- 日历：我写的 + 收到的 ---- */
  if (p === '/calendar') {
    const y = parseInt(url.searchParams.get('year') || new Date().getFullYear(), 10);
    const m = parseInt(url.searchParams.get('month') || (new Date().getMonth() + 1), 10); // 1-12
    if (!Number.isInteger(y) || !Number.isInteger(m) || m < 1 || m > 12) return err(400, '月份参数不对');

    const pre = `${y}-${String(m).padStart(2, '0')}`;
    const today = new Date().toISOString().slice(0, 10);
    const mine = await env.DB.prepare(
      'select date,text,wish_type from wishes where from_id=? and date like ?'
    ).bind(user.id, pre + '%').all();
    // 收到的祝福：排除自己写给自己的（已在 mine 里以「我自己」展示，避免重复）
    const rec = await env.DB.prepare(
      'select w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w ' +
      'left join users u on u.id=w.from_id where w.to_id=? and w.date like ? and w.date<=? ' +
      'and (w.from_id is null or w.from_id<>?)'
    ).bind(user.id, pre + '%', today, user.id).all();

    const recList = (rec.results || []).map(r => ({
      date: r.date, text: r.text, type: r.wish_type,
      fromName: r.from_name || r.nickname || '匿名',
    }));

    return json({
      mine: Object.fromEntries((mine.results || []).map(r => [r.date, r.text])),
      received: recList.reduce((a, r) => ((a[r.date] = a[r.date] || []).push(r), a), {}),
      friends: recList.map(r => ({ date: r.date, text: r.text, ownerName: r.fromName })),
    });
  }

  /* ---- 写 / 更新祝福 ---- */
  if (p === '/wishes' && req.method === 'POST') {
    const { date, text, toId, type } = body;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return err(400, '日期参数不对');
    const today = new Date().toISOString().slice(0, 10);
    if (date < today) return err(400, '不能写过去的日期');
    const trimmedText = String(text || '').trim();
    if (!trimmedText) return err(400, '写点什么再保存吧');
    if (trimmedText.length > MAX_WISH) return err(400, `祝福太长啦（最多 ${MAX_WISH} 字）`);

    const to = parseInt(toId, 10) || user.id;
    if (to !== user.id) {
      const target = await env.DB.prepare('select 1 from users where id=?').bind(to).first();
      if (!target) return err(400, '收件人不存在');
    }
    const wishType = (type === 'bless' || type === 'praise') ? type : 'bless';
    await env.DB.prepare(
      'insert into wishes (from_id,to_id,from_name,date,text,wish_type) values (?,?,?,?,?,?) ' +
      'on conflict(from_id,to_id,date) do update set text=excluded.text, wish_type=excluded.wish_type, created_at=unixepoch()'
    ).bind(user.id, to, null, date, trimmedText, wishType).run();
    return json({ ok: true });
  }

  if (p.startsWith('/wishes/') && req.method === 'DELETE') {
    const id = parseInt(p.split('/')[2], 10);
    if (!id) return err(400, '参数不对');
    await env.DB.prepare('delete from wishes where id=? and from_id=?').bind(id, user.id).run();
    return json({ ok: true });
  }

  /* ---- 列表 ---- */
  if (p === '/wishes' && req.method === 'GET') {
    const r = await env.DB.prepare(
      'select id,date,text,wish_type,to_id from wishes where from_id=? order by date'
    ).bind(user.id).all();
    return json((r.results || []).map(x => ({
      id: x.id, date: x.date, text: x.text, type: x.wish_type, toId: x.to_id,
    })));
  }

  if (p === '/wishes/received') {
    const today = new Date().toISOString().slice(0, 10);
    // 收到的祝福：排除自己写给自己的（避免与「我写的祝福」重复展示）
    const r = await env.DB.prepare(
      'select w.id,w.date,w.text,w.wish_type,w.from_name,u.nickname from wishes w ' +
      'left join users u on u.id=w.from_id where w.to_id=? and w.date<=? ' +
      'and (w.from_id is null or w.from_id<>?) order by w.created_at desc'
    ).bind(user.id, today, user.id).all();
    return json((r.results || []).map(x => ({
      id: x.id, date: x.date, text: x.text, type: x.wish_type,
      fromName: x.from_name || x.nickname || '匿名',
    })));
  }

  /* ---- 好友 / 搜索 ---- */
  if (p === '/friends' && req.method === 'GET') {
    const r = await env.DB.prepare(
      'select u.id,u.username,u.nickname,u.invite_code from friendships f ' +
      'join users u on u.id=f.friend_id where f.user_id=?'
    ).bind(user.id).all();
    return json(r.results || []);
  }

  if (p === '/users/search') {
    const kw = (url.searchParams.get('kw') || '').trim();
    if (!kw) return json([]);
    const r = await env.DB.prepare(
      'select id,username,nickname from users where (nickname like ? or username like ?) and id!=? limit 20'
    ).bind('%' + kw + '%', '%' + kw + '%', user.id).all();
    const fr = await env.DB.prepare('select friend_id from friendships where user_id=?').bind(user.id).all();
    const fset = new Set((fr.results || []).map(x => x.friend_id));
    return json((r.results || []).map(u => ({ ...u, isFriend: fset.has(u.id) })));
  }

  if (p === '/friends' && req.method === 'POST') {
    const pid = parseInt(body.peerId, 10);
    if (!pid) return err(400, '参数不对');
    if (pid === user.id) return err(400, '不能加自己');
    const target = await env.DB.prepare('select 1 from users where id=?').bind(pid).first();
    if (!target) return err(400, '用户不存在');
    await env.DB.batch([
      env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(user.id, pid),
      env.DB.prepare('insert or ignore into friendships (user_id,friend_id) values (?,?)').bind(pid, user.id),
    ]);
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
