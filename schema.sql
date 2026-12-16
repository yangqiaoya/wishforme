-- 圣诞祝福日历 · Cloudflare D1 建表脚本
-- 用法（首次部署 / 换新库时执行一次）：
--   wrangler d1 execute wish-db --remote --file=./schema.sql
-- 如果库里已有重复的 (from_id,to_id,date) 记录，先清理再建唯一索引，否则会报错。

CREATE TABLE IF NOT EXISTS users (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  username        TEXT    NOT NULL UNIQUE,
  password_hash   TEXT    NOT NULL,
  nickname        TEXT,
  invite_code     TEXT    UNIQUE,
  security_q      TEXT,
  security_a_hash TEXT,
  created_at      INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS wishes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id    INTEGER,                      -- 访客留言时为 NULL
  to_id      INTEGER NOT NULL,
  from_name  TEXT,                         -- 访客昵称；登录用户为 NULL
  date       TEXT    NOT NULL,             -- YYYY-MM-DD（按 Asia/Shanghai 计算）
  text       TEXT    NOT NULL,
  wish_type  TEXT    NOT NULL DEFAULT 'bless',
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 同一个人同一天可以写多条祝福，因此不再需要 (from_id,to_id,date) 唯一索引。
-- 老库如果还有这个唯一索引，需要执行：DROP INDEX IF EXISTS idx_wishes_from_to_date;
CREATE INDEX        IF NOT EXISTS idx_wishes_from_to_date ON wishes (from_id, to_id, date);
CREATE INDEX        IF NOT EXISTS idx_wishes_to_date      ON wishes (to_id, date);
CREATE INDEX        IF NOT EXISTS idx_wishes_from         ON wishes (from_id);

CREATE TABLE IF NOT EXISTS friendships (
  user_id    INTEGER NOT NULL,
  friend_id  INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (user_id, friend_id)
);

-- 好友申请（加好友需对方同意）：同意后写入 friendships，申请记录删除。
-- from_id 发起申请，to_id 接收申请。
CREATE TABLE IF NOT EXISTS friend_requests (
  from_id    INTEGER NOT NULL,
  to_id      INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  PRIMARY KEY (from_id, to_id)
);

CREATE INDEX IF NOT EXISTS idx_friend_requests_to ON friend_requests (to_id);

CREATE TABLE IF NOT EXISTS feedback (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER NOT NULL,
  username    TEXT,
  contact     TEXT,
  content     TEXT    NOT NULL,
  is_read     INTEGER NOT NULL DEFAULT 0,
  admin_reply TEXT,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_feedback_user ON feedback (user_id);

-- 公共祝福池：登录用户发表的公开祝福（可选用游客昵称展示）
CREATE TABLE IF NOT EXISTS blessing_pool (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id      INTEGER NOT NULL,              -- 发表者账号 id（游客身份也记录，用于删除权限）
  display_name TEXT    NOT NULL,              -- 展示昵称：账号昵称或游客昵称
  is_guest     INTEGER NOT NULL DEFAULT 0,    -- 1 = 以游客身份展示
  content      TEXT    NOT NULL,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);

-- 每条祝福下面的夸夸（弹幕池）
CREATE TABLE IF NOT EXISTS pool_praises (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  pool_id      INTEGER NOT NULL,
  user_id      INTEGER NOT NULL,
  display_name TEXT    NOT NULL,
  is_guest     INTEGER NOT NULL DEFAULT 0,
  content      TEXT    NOT NULL,
  created_at   INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_pool_praises_pool ON pool_praises (pool_id);
