const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL?.includes('localhost') ? false : { rejectUnauthorized: false } });
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const BOT_USERNAME = (process.env.BOT_USERNAME || 'babydoge_earn_bot').replace(/^@/,'');
const APP_SHORT_NAME = process.env.TELEGRAM_APP_SHORT_NAME || '';
const CHANNEL_ID = process.env.TELEGRAM_CHANNEL_ID || '@BABYDOGEPAYMEN';
const SUPPORT_USERNAME = process.env.SUPPORT_USERNAME || '@BonkersHub';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const POSTBACK_SECRET = process.env.MONETAG_POSTBACK_SECRET;
const AD_REWARD = 400000n, REF_REWARD = 10000000n, MIN_WITHDRAW = 40000000n;
const ADSGRAM_REWARD = 3000000n, ADSGRAM_DAILY_LIMIT = 30, ADSGRAM_MIN_MS = 10000, ADSGRAM_COOLDOWN_SECONDS = 30;
const ADSGRAM_VIDEO_REWARD = 5000000n, ADSGRAM_VIDEO_DAILY_LIMIT = 20, ADSGRAM_VIDEO_MIN_MS = 10000, ADSGRAM_VIDEO_COOLDOWN_SECONDS = 30;
if (!process.env.DATABASE_URL || !BOT_TOKEN || !ADMIN_PASSWORD || !SESSION_SECRET) {
  console.warn('Missing required env vars. Set DATABASE_URL, TELEGRAM_BOT_TOKEN, ADMIN_PASSWORD and SESSION_SECRET in Render.');
}
if (!POSTBACK_SECRET) console.warn('MONETAG_POSTBACK_SECRET is missing: optional Monetag postbacks are disabled; rewards use the server-side 15-second timer.');
if (!APP_SHORT_NAME) console.warn('TELEGRAM_APP_SHORT_NAME is missing: referral links will be disabled until the Telegram Mini App short name is configured.');
app.set('trust proxy', 1);
// Allow the GitHub Pages Mini App frontend to call this Render API.
const allowedOrigins = new Set([
 'https://dhrutivirani907-blip.github.io',
 'https://helipedo.onrender.com'
]);
app.use((req,res,next)=>{
 const origin=req.get('Origin');
 if(origin && allowedOrigins.has(origin)){
  res.setHeader('Access-Control-Allow-Origin',origin);
  res.setHeader('Vary','Origin');
  res.setHeader('Access-Control-Allow-Methods','GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers','Content-Type,X-Telegram-Init-Data,X-Telegram-Start-Param');
 }
 if(req.method==='OPTIONS') return res.sendStatus(origin && allowedOrigins.has(origin) ? 204 : 403);
 next();
});
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: SESSION_SECRET || 'development-only-change-this',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8*60*60*1000 }
}));
const userLimiter = rateLimit({ windowMs: 60*1000, limit: 300, standardHeaders: true, legacyHeaders: false });
app.use('/api', (req,res,next)=>{
 // Mini App account/referral responses must never be served from a stale browser cache.
 res.set('Cache-Control','no-store, no-cache, must-revalidate, proxy-revalidate');
 res.set('Pragma','no-cache');
 res.set('Expires','0');
 const raw=req.get('X-Telegram-Init-Data')||'';
 console.info('[API]',req.method,req.path,'telegramInitDataPresent='+Boolean(raw),'telegramInitDataLength='+raw.length);
 res.on('finish',()=>console.info('[API RESULT]',req.method,req.path,'status='+res.statusCode));
 next();
});
app.use('/api', userLimiter);

async function dbInit() {
 await pool.query(`
 CREATE TABLE IF NOT EXISTS app_users (
  id BIGSERIAL PRIMARY KEY, telegram_id TEXT UNIQUE NOT NULL, user_code TEXT UNIQUE NOT NULL,
  first_name TEXT, username TEXT, balance NUMERIC(30,0) NOT NULL DEFAULT 0,
  total_earned NUMERIC(30,0) NOT NULL DEFAULT 0, valid_ads INTEGER NOT NULL DEFAULT 0,
  referral_count INTEGER NOT NULL DEFAULT 0, referred_by BIGINT REFERENCES app_users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS weekly_contest_users (user_id BIGINT PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE, points INTEGER NOT NULL DEFAULT 0, ads INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
 CREATE TABLE IF NOT EXISTS weekly_ad_sessions (id TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'pending', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), finished_at TIMESTAMPTZ);
  CREATE TABLE IF NOT EXISTS adsgram_ad_sessions (
   id TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
   status TEXT NOT NULL DEFAULT 'pending', reward NUMERIC(30,0) NOT NULL DEFAULT 1000000,
   created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), finished_at TIMESTAMPTZ
  );
 CREATE TABLE IF NOT EXISTS adsgram_video_sessions (
  id TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending', reward NUMERIC(30,0) NOT NULL DEFAULT 5000000,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), started_at TIMESTAMPTZ, finished_at TIMESTAMPTZ
 );
 CREATE TABLE IF NOT EXISTS ad_events (
  id BIGSERIAL PRIMARY KEY, ymid TEXT UNIQUE NOT NULL, user_id BIGINT REFERENCES app_users(id),
  status TEXT NOT NULL DEFAULT 'pending', reward NUMERIC(30,0) NOT NULL,
  event_type TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), confirmed_at TIMESTAMPTZ
 );
 CREATE TABLE IF NOT EXISTS app_tasks (
  id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, link TEXT NOT NULL, chat_id TEXT NOT NULL,
  description TEXT, reward NUMERIC(30,0) NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS task_claims (
  id BIGSERIAL PRIMARY KEY, task_id BIGINT REFERENCES app_tasks(id), user_id BIGINT REFERENCES app_users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(task_id,user_id)
 );
 CREATE TABLE IF NOT EXISTS withdrawals (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES app_users(id), amount NUMERIC(30,0) NOT NULL,
  wallet_address TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', admin_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE TABLE IF NOT EXISTS admin_logs (
  id BIGSERIAL PRIMARY KEY, action TEXT NOT NULL, details JSONB, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );`);
 // Explicit migrations also cover databases created by older app versions.
 await pool.query('ALTER TABLE app_users ADD COLUMN IF NOT EXISTS referral_count INTEGER NOT NULL DEFAULT 0');
 await pool.query('ALTER TABLE app_users ADD COLUMN IF NOT EXISTS referred_by BIGINT REFERENCES app_users(id)');
 await pool.query('ALTER TABLE ad_events ADD COLUMN IF NOT EXISTS client_duration_ms INTEGER');
  await pool.query('CREATE INDEX IF NOT EXISTS adsgram_sessions_user_created_idx ON adsgram_ad_sessions(user_id,created_at DESC)');
  await pool.query('CREATE INDEX IF NOT EXISTS adsgram_sessions_user_status_idx ON adsgram_ad_sessions(user_id,status,finished_at DESC)');
  await pool.query('CREATE INDEX IF NOT EXISTS adsgram_video_user_created_idx ON adsgram_video_sessions(user_id,created_at DESC)');
  await pool.query('CREATE INDEX IF NOT EXISTS adsgram_video_user_status_idx ON adsgram_video_sessions(user_id,status,finished_at DESC)');
 // Additive compatibility migrations for older withdrawal tables; existing rows are preserved.
 await pool.query(`ALTER TABLE withdrawals
  ADD COLUMN IF NOT EXISTS account_id BIGINT REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS user_id BIGINT REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS address TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS amount NUMERIC(30,0) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS wallet_address TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending',
  ADD COLUMN IF NOT EXISTS admin_note TEXT,
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`);
 // Keep both legacy wallet column names synchronized. Some deployed databases
 // require `address`, while this app/admin UI also reads `wallet_address`.
 // Older deployments may have an account_id foreign key pointing at the
 // unrelated legacy job_accounts table. This app's authenticated account is
 // app_users.id, so remove only that obsolete FK and synchronize account_id
 // with user_id. No withdrawal rows are deleted.
 await pool.query(`DO $$
 DECLARE fk RECORD;
 BEGIN
   FOR fk IN
     SELECT c.conname
     FROM pg_constraint c
     WHERE c.conrelid = 'public.withdrawals'::regclass
       AND c.contype = 'f'
       AND pg_get_constraintdef(c.oid) ILIKE '%REFERENCES job_accounts%'
   LOOP
     EXECUTE format('ALTER TABLE public.withdrawals DROP CONSTRAINT %I', fk.conname);
   END LOOP;
 END $$`);
 await pool.query(`UPDATE withdrawals
  SET account_id = user_id
  WHERE user_id IS NOT NULL AND account_id IS DISTINCT FROM user_id`);

 await pool.query(`UPDATE withdrawals
  SET address = COALESCE(NULLIF(address,''), wallet_address, ''),
      wallet_address = COALESCE(NULLIF(wallet_address,''), address, '')
  WHERE address IS NULL OR address = '' OR wallet_address IS NULL OR wallet_address = ''`);
 // Replace the legacy amount check once. The API enforces the configured
 // 5,000,000 minimum; the database check only rejects zero/negative amounts.
 const positiveAmountCheck = await pool.query(`
  SELECT 1 FROM pg_constraint
  WHERE conrelid = 'withdrawals'::regclass
    AND conname = 'withdrawals_amount_positive_check'
    AND contype = 'c'
 `);
 if (!positiveAmountCheck.rowCount) {
  await pool.query('ALTER TABLE withdrawals DROP CONSTRAINT IF EXISTS withdrawals_amount_check');
  await pool.query('ALTER TABLE withdrawals ADD CONSTRAINT withdrawals_amount_positive_check CHECK (amount > 0)');
 }

 // Repair older task schemas in-place. These are additive migrations: existing
 // task rows, user balances, claims and withdrawal records are not dropped.
 await pool.query(`ALTER TABLE app_tasks
  ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT 'Task',
  ADD COLUMN IF NOT EXISTS link TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS chat_id TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS description TEXT,
  ADD COLUMN IF NOT EXISTS reward NUMERIC(30,0) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`);

 // Ensure the claim table and the columns used by the API exist, even when an
 // older deployment created only part of this schema.
 await pool.query(`CREATE TABLE IF NOT EXISTS task_claims (
  id BIGSERIAL PRIMARY KEY,
  task_id BIGINT REFERENCES app_tasks(id),
  user_id BIGINT REFERENCES app_users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 )`);
 await pool.query(`ALTER TABLE task_claims
  ADD COLUMN IF NOT EXISTS id BIGSERIAL,
  ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES app_tasks(id),
  ADD COLUMN IF NOT EXISTS user_id BIGINT REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS account_id BIGINT REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`);
 // Older installations may have a required account_id column on task_claims.
 // Keep it populated with the authenticated app_users.id as well as user_id.
 await pool.query(`DO $$
 DECLARE fk RECORD;
 BEGIN
   FOR fk IN
     SELECT c.conname FROM pg_constraint c
     WHERE c.conrelid='public.task_claims'::regclass AND c.contype='f'
       AND pg_get_constraintdef(c.oid) ILIKE '%REFERENCES job_accounts%'
   LOOP EXECUTE format('ALTER TABLE public.task_claims DROP CONSTRAINT %I',fk.conname); END LOOP;
 END $$`);

 // Repair any legacy task_id foreign key that points to an old task table.
 // The live task list and claim API both use app_tasks, so task_claims.task_id
 // must reference app_tasks(id). NOT VALID preserves historical claim rows
 // while enforcing the correct relationship for every new claim.
 await pool.query(`DO $$
 DECLARE fk RECORD;
 BEGIN
   FOR fk IN
     SELECT c.conname
     FROM pg_constraint c
     JOIN unnest(c.conkey) AS k(attnum) ON TRUE
     JOIN pg_attribute a
       ON a.attrelid = c.conrelid AND a.attnum = k.attnum
     WHERE c.conrelid = 'public.task_claims'::regclass
       AND c.contype = 'f'
       AND a.attname = 'task_id'
   LOOP
     EXECUTE format('ALTER TABLE public.task_claims DROP CONSTRAINT %I', fk.conname);
   END LOOP;
 END $$`);
 await pool.query(`ALTER TABLE public.task_claims
  ADD CONSTRAINT task_claims_task_id_fkey
  FOREIGN KEY (task_id) REFERENCES public.app_tasks(id) NOT VALID`);

 await pool.query(`UPDATE task_claims SET user_id=account_id WHERE user_id IS NULL AND account_id IS NOT NULL`);
 await pool.query(`UPDATE task_claims SET account_id=user_id WHERE user_id IS NOT NULL AND account_id IS DISTINCT FROM user_id`);
 // Track that a user clicked JOIN. This deliberately does not claim to verify membership.
 await pool.query(`CREATE TABLE IF NOT EXISTS task_unlocks (
  task_id BIGINT NOT NULL REFERENCES app_tasks(id),
  user_id BIGINT NOT NULL REFERENCES app_users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(task_id,user_id)
 )`);

 // Keep existing claim rows and prevent duplicate claims going forward.
 // A partial unique index avoids blocking migration if legacy rows contain NULLs.
 await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS task_claims_id_uidx ON task_claims(id)`);
 await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS task_claims_task_user_uidx
  ON task_claims(task_id,user_id) WHERE task_id IS NOT NULL AND user_id IS NOT NULL`);
 await pool.query(`CREATE INDEX IF NOT EXISTS withdrawals_user_id_id_idx
  ON withdrawals(user_id,id DESC)`);
 await pool.query(`CREATE INDEX IF NOT EXISTS app_tasks_active_id_idx
  ON app_tasks(active,id DESC)`);
}
function safeEqual(a,b){const aa=Buffer.from(String(a||'')),bb=Buffer.from(String(b||''));return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb)}
function validateTelegram(initData) {
 if(!BOT_TOKEN || !initData) throw new Error('Open this Mini App from Telegram.');
 const p=new URLSearchParams(initData), hash=p.get('hash'); if(!hash) throw new Error('Missing Telegram signature.');
 p.delete('hash');
 const data=[...p.entries()].sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>`${k}=${v}`).join('\n');
 const secret=crypto.createHmac('sha256','WebAppData').update(BOT_TOKEN).digest();
 const calculated=crypto.createHmac('sha256',secret).update(data).digest('hex');
 if(!safeEqual(calculated,hash)) throw new Error('Telegram authentication failed.');
 const authDate=Number(p.get('auth_date')||0);
 if(!authDate || Math.abs(Date.now()/1000-authDate)>86400) throw new Error('Telegram session expired. Reopen the Mini App.');
 const user=JSON.parse(p.get('user')||'{}'); if(!user.id) throw new Error('Telegram user not found.');
 return user;
}
function requireUser(req,res,next){try{req.tgUser=validateTelegram(req.get('X-Telegram-Init-Data'));next()}catch(e){console.warn('[TELEGRAM AUTH FAILED]',e.message);res.status(401).json({error:e.message,code:'TELEGRAM_AUTH_FAILED'})}}
function getTelegramStartParam(req){
 const initData=req.get('X-Telegram-Init-Data')||'';
 const initParams=new URLSearchParams(initData);
 const candidates=[
  req.query?.startapp, req.query?.start_param, req.query?.tgWebAppStartParam,
  req.get('X-Telegram-Start-Param'), req.body?.start_param, req.body?.startapp,
  initParams.get('start_param')
 ];
 for(const value of candidates){
  const candidate=String(Array.isArray(value)?value[0]??'':value??'').trim();
  if(candidate) return candidate.slice(0,64);
 }
 return '';
}
function requireAdmin(req,res,next){if(req.session?.isAdmin)return next();res.status(401).json({error:'Unauthorized'})}
function userCode(){return 'CVG'+crypto.randomBytes(5).toString('hex').toUpperCase().slice(0,7)}
async function telegram(method,payload){if(!BOT_TOKEN)throw new Error('Telegram bot token is not configured');const r=await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});const d=await r.json();if(!d.ok)throw new Error(d.description||'Telegram API error');return d.result}
async function log(action,details){await pool.query('INSERT INTO admin_logs(action,details) VALUES($1,$2)',[action,JSON.stringify(details||{})])}
async function getOrCreateUser(tg, startParam) {
 const client=await pool.connect();
 try{
  await client.query('BEGIN');
  let q=await client.query('SELECT * FROM app_users WHERE telegram_id=$1 FOR UPDATE',[String(tg.id)]);
  // Read the referral payload from Telegram start_param or the explicit API fallback.
  const referralParam=String(startParam||'').trim();
  const match=referralParam.match(/^ref_([A-Za-z0-9]+)$/i);
  let ref=null;
  if(match) {
   const r=await client.query('SELECT id,telegram_id FROM app_users WHERE UPPER(user_code)=UPPER($1) FOR UPDATE',[match[1]]);
   if(r.rowCount && r.rows[0].telegram_id!==String(tg.id)) ref=r.rows[0];
  }
  console.info('[REFERRAL CHECK] payloadPresent='+Boolean(referralParam)+' formatValid='+Boolean(match)+' referrerFound='+Boolean(ref)+' existingUser='+Boolean(q.rowCount));
  if(q.rowCount){
   const existing=q.rows[0];
   await client.query('UPDATE app_users SET first_name=$2,username=$3 WHERE id=$1',[existing.id,tg.first_name||'',tg.username||'']);
   // Repair a missed first-launch attribution only for recently-created, still-unreferred accounts.
   // The referred_by column is set once, so this cannot pay a second inviter later.
   if(ref && !existing.referred_by && new Date(existing.created_at).getTime() >= Date.now()-24*60*60*1000){
    const attached=await client.query(
     'UPDATE app_users SET referred_by=$1 WHERE id=$2 AND referred_by IS NULL RETURNING id',
     [ref.id,existing.id]
    );
    if(attached.rowCount){
     await client.query(
      'UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1,referral_count=referral_count+1 WHERE id=$2',
      [REF_REWARD.toString(),ref.id]
     );
     console.info('[REFERRAL APPLIED] existing recently-created account attributed once');
    }
   }
   await client.query('COMMIT');
   return (await pool.query('SELECT * FROM app_users WHERE id=$1',[existing.id])).rows[0];
  }
  let code=userCode();
  for(let i=0;i<5;i++){const c=await client.query('SELECT 1 FROM app_users WHERE user_code=$1',[code]);if(!c.rowCount)break;code=userCode()}
  const inserted=await client.query(`INSERT INTO app_users(telegram_id,user_code,first_name,username,referred_by)
   VALUES($1,$2,$3,$4,$5) RETURNING *`,[String(tg.id),code,tg.first_name||'',tg.username||'',ref?.id||null]);
  if(ref){
   await client.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1,referral_count=referral_count+1 WHERE id=$2',[REF_REWARD.toString(),ref.id]);
   console.info('[REFERRAL APPLIED] new account attributed once');
  }
  await client.query('COMMIT');return inserted.rows[0];
 }catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}
}
app.get('/api/health',(_req,res)=>res.json({ok:true,service:'BabyDoge Reward API'}));
app.get('/api/me',requireUser,async(req,res)=>{try{
 const start=getTelegramStartParam(req);
 console.info('[REFERRAL START PARAM] present='+Boolean(start)+' validFormat='+/^ref_[A-Za-z0-9]+$/i.test(start));
 const u=await getOrCreateUser(req.tgUser,start);
 // Do not generate a bot-chat link as a fallback: it cannot reliably launch the Mini App.
 const link=APP_SHORT_NAME?`https://t.me/${BOT_USERNAME}/${APP_SHORT_NAME}?startapp=ref_${u.user_code}`:null;
 res.json({user:{user_code:u.user_code,first_name:u.first_name,balance:u.balance,total_earned:u.total_earned,valid_ads:u.valid_ads,referral_count:u.referral_count},referral_link:link,referral_setup_required:!APP_SHORT_NAME,support:SUPPORT_USERNAME});
 }catch(e){console.error(e);res.status(500).json({error:'Could not load account'})}});
app.get('/api/weekly',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const q=await pool.query('SELECT points,ads FROM weekly_contest_users WHERE user_id=$1',[u.id]);const v=q.rows[0]||{points:0,ads:0};res.json({points:Number(v.points),ads:Number(v.ads),qualified:Number(v.ads)>=700})}catch(e){res.status(500).json({error:'Could not load weekly contest'})}});
app.get('/api/weekly/leaderboard',requireUser,async(req,res)=>{try{const q=await pool.query(`SELECT u.user_code,COALESCE(w.points,0)::int points,COALESCE(w.ads,0)::int ads,(COALESCE(w.ads,0)>=700) qualified FROM app_users u LEFT JOIN weekly_contest_users w ON w.user_id=u.id WHERE COALESCE(w.points,0)>0 ORDER BY COALESCE(w.points,0) DESC,COALESCE(w.ads,0) DESC,u.created_at ASC LIMIT 100`);res.json({rows:q.rows})}catch(e){res.status(500).json({error:'Could not load leaderboard'})}});
app.post('/api/weekly/start',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const sessionId=crypto.randomUUID();await pool.query('INSERT INTO weekly_ad_sessions(id,user_id) VALUES($1,$2)',[sessionId,u.id]);res.json({sessionId})}catch(e){res.status(500).json({error:'Could not start weekly ad'})}});
app.post('/api/weekly/finish/:id',requireUser,async(req,res)=>{const c=await pool.connect();try{const u=await getOrCreateUser(req.tgUser,'');await c.query('BEGIN');const q=await c.query('SELECT *,EXTRACT(EPOCH FROM (NOW()-created_at))*1000 elapsed_ms FROM weekly_ad_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE',[req.params.id,u.id]);if(!q.rowCount)throw new Error('Weekly ad session not found');const a=q.rows[0];if(a.status==='credited'){await c.query('COMMIT');return res.json({status:'credited'})}if(Number(a.elapsed_ms)<15000){await c.query("UPDATE weekly_ad_sessions SET status='too_short',finished_at=NOW() WHERE id=$1",[a.id]);await c.query('COMMIT');return res.json({status:'too_short'})}await c.query("UPDATE weekly_ad_sessions SET status='credited',finished_at=NOW() WHERE id=$1",[a.id]);await c.query(`INSERT INTO weekly_contest_users(user_id,points,ads) VALUES($1,1,1) ON CONFLICT(user_id) DO UPDATE SET points=weekly_contest_users.points+1,ads=weekly_contest_users.ads+1,updated_at=NOW()`,[u.id]);await c.query('COMMIT');res.json({status:'credited'})}catch(e){try{await c.query('ROLLBACK')}catch(_){}res.status(400).json({error:e.message||'Could not finish weekly ad'})}finally{c.release()}});
app.get('/api/tasks',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const q=await pool.query(`SELECT t.*, (c.id IS NOT NULL) completed, (x.task_id IS NOT NULL) unlocked FROM app_tasks t LEFT JOIN task_claims c ON c.task_id=t.id AND c.user_id=$1 LEFT JOIN task_unlocks x ON x.task_id=t.id AND x.user_id=$1 WHERE t.active=TRUE ORDER BY t.id DESC`,[u.id]);res.json({tasks:q.rows})}catch(e){console.error('[TASKS DATABASE ERROR]',e.code||'',e.message||e,e.detail||'');res.status(500).json({error:'Could not load tasks'})}});
app.post('/api/tasks/:id/unlock',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const t=await pool.query('SELECT id FROM app_tasks WHERE id=$1 AND active=TRUE',[req.params.id]);if(!t.rowCount)return res.status(404).json({error:'Task is not available'});await pool.query('INSERT INTO task_unlocks(task_id,user_id) VALUES($1,$2) ON CONFLICT(task_id,user_id) DO NOTHING',[req.params.id,u.id]);res.json({ok:true,unlocked:true})}catch(e){console.error('[TASK UNLOCK ERROR]',e.code||'',e.message||e,e.detail||'');res.status(500).json({error:'Could not unlock task'})}});
app.post('/api/tasks/:id/claim',requireUser,async(req,res)=>{const client=await pool.connect();try{const u=await getOrCreateUser(req.tgUser,'');await client.query('BEGIN');const t=await client.query('SELECT * FROM app_tasks WHERE id=$1 AND active=TRUE FOR UPDATE',[req.params.id]);if(!t.rowCount)throw new Error('Task is not available');const task=t.rows[0];const unlocked=await client.query('SELECT 1 FROM task_unlocks WHERE task_id=$1 AND user_id=$2',[task.id,u.id]);if(!unlocked.rowCount)throw new Error('Please click JOIN first.');const claim=await client.query('INSERT INTO task_claims(task_id,user_id,account_id) VALUES($1,$2,$2) ON CONFLICT DO NOTHING RETURNING id',[task.id,u.id]);if(!claim.rowCount)throw new Error('You have already claimed this task.');await client.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1 WHERE id=$2',[task.reward,u.id]);await client.query('COMMIT');res.json({ok:true})}catch(e){try{await client.query('ROLLBACK')}catch(rollbackError){console.error('[TASK CLAIM ROLLBACK ERROR]',rollbackError.message||rollbackError)}console.error('[TASK CLAIM ERROR]',e.code||'',e.constraint||'',e.message||e,e.detail||'');res.status(e.code==='23503'?500:400).json({error:e.code==='23503'?'Task database link is being repaired. Please try again after the server redeploys.':e.message})}finally{client.release()}});

// AdsGram Reward block endpoints. Separate from the existing Monetag/weekly ad systems.
async function getAdsgramDailyCount(client,userId){
 // Every actual Task-button attempt consumes one of the user's 30 daily attempts,
 // including early returns and completed tasks that do not qualify for a reward.
 const q=await client.query(`SELECT COUNT(*)::int AS count
  FROM adsgram_ad_sessions
  WHERE user_id=$1
    AND created_at >= (date_trunc('day', NOW() AT TIME ZONE 'Asia/Kolkata') AT TIME ZONE 'Asia/Kolkata')`,[userId]);
 return Number(q.rows[0]?.count||0);
}
async function getAdsgramCooldown(client,userId){
 // Cooldown begins when the user returns and the attempt is finalized, regardless of reward.
 const q=await client.query(`SELECT GREATEST(0, CEIL(30-EXTRACT(EPOCH FROM (NOW()-finished_at))))::int AS seconds
  FROM adsgram_ad_sessions WHERE user_id=$1 AND finished_at IS NOT NULL
  ORDER BY finished_at DESC LIMIT 1`,[userId]);
 return Number(q.rows[0]?.seconds||0);
}
app.get('/api/adsgram/status',requireUser,async(req,res)=>{
 try{
  const u=await getOrCreateUser(req.tgUser,'');
  const c=await pool.connect();
  try{
   // This endpoint is polled while a task is active. Do not finalize pending attempts here.
   const [todayCount,cooldownSeconds]=await Promise.all([getAdsgramDailyCount(c,u.id),getAdsgramCooldown(c,u.id)]);
   res.json({todayCount,cooldownSeconds,dailyLimit:ADSGRAM_DAILY_LIMIT,reward:ADSGRAM_REWARD.toString(),minimumSeconds:10});
  }finally{c.release()}
 }catch(e){res.status(500).json({error:'Could not load AdsGram status'})}
});
app.post('/api/adsgram/start',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  const u=await getOrCreateUser(req.tgUser,'');
  await c.query('BEGIN');
  await c.query('SELECT id FROM app_users WHERE id=$1 FOR UPDATE',[u.id]);
  // Close abandoned attempts so a force-closed Mini App cannot block the user forever.
  await c.query(`UPDATE adsgram_ad_sessions SET status='not_completed',finished_at=NOW()
   WHERE user_id=$1 AND status='pending' AND created_at<=NOW()-INTERVAL '10 minutes'`,[u.id]);
  const todayCount=await getAdsgramDailyCount(c,u.id);
  if(todayCount>=ADSGRAM_DAILY_LIMIT){await c.query('COMMIT');return res.status(429).json({error:'Daily AdsGram task-attempt limit reached',status:'daily_limit'})}
  const cooldownSeconds=await getAdsgramCooldown(c,u.id);
  if(cooldownSeconds>0){await c.query('COMMIT');return res.status(429).json({error:'Please wait '+cooldownSeconds+' seconds before the next AdsGram attempt',status:'cooldown',cooldownSeconds})}
  const pending=await c.query("SELECT 1 FROM adsgram_ad_sessions WHERE user_id=$1 AND status='pending' AND created_at>NOW()-INTERVAL '10 minutes' LIMIT 1",[u.id]);
  if(pending.rowCount){await c.query('COMMIT');return res.status(409).json({error:'An AdsGram task attempt is already active. Return to the app first.'})}
  const sessionId=crypto.randomUUID();
  await c.query('INSERT INTO adsgram_ad_sessions(id,user_id,reward) VALUES($1,$2,$3)',[sessionId,u.id,ADSGRAM_REWARD.toString()]);
  await c.query('COMMIT');res.json({sessionId,todayCount:todayCount+1,dailyLimit:ADSGRAM_DAILY_LIMIT});
 }catch(e){try{await c.query('ROLLBACK')}catch(_){}res.status(500).json({error:'Could not start AdsGram attempt'})}
 finally{c.release()}
});
app.post('/api/adsgram/finish/:id',requireUser,async(req,res)=>{
 const c=await pool.connect();
 try{
  const u=await getOrCreateUser(req.tgUser,'');
  await c.query('BEGIN');
  await c.query('SELECT id FROM app_users WHERE id=$1 FOR UPDATE',[u.id]);
  const q=await c.query(`SELECT *,EXTRACT(EPOCH FROM (NOW()-created_at))*1000 AS elapsed_ms
   FROM adsgram_ad_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`,[req.params.id,u.id]);
  if(!q.rowCount)throw new Error('AdsGram attempt not found');
  const a=q.rows[0];
  if(a.status==='credited'){await c.query('COMMIT');return res.json({status:'credited'})}
  if(a.status!=='pending'){await c.query('COMMIT');return res.json({status:a.status})}
  const elapsed=Number(a.elapsed_ms||0);
  // A Task ad only produces the `reward` event after AdsGram confirms task completion.
  // The 10-second minimum is an additional publisher rule checked using PostgreSQL time.
  if(req.body.completed!==true){
   await c.query("UPDATE adsgram_ad_sessions SET status='not_completed',finished_at=NOW() WHERE id=$1",[a.id]);
   await c.query('COMMIT');
   return res.json({status:'not_completed',attemptCounted:true});
  }
  if(elapsed<ADSGRAM_MIN_MS){
   await c.query("UPDATE adsgram_ad_sessions SET status='too_short',finished_at=NOW() WHERE id=$1",[a.id]);
   await c.query('COMMIT');
   return res.json({status:'too_short',attemptCounted:true,elapsedMs:Math.floor(elapsed)});
  }
  await c.query("UPDATE adsgram_ad_sessions SET status='credited',finished_at=NOW() WHERE id=$1",[a.id]);
  await c.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1,valid_ads=valid_ads+1 WHERE id=$2',[a.reward,u.id]);
  await c.query('COMMIT');res.json({status:'credited',reward:a.reward,attemptCounted:true});
 }catch(e){try{await c.query('ROLLBACK')}catch(_){}res.status(400).json({error:e.message||'Could not finish AdsGram attempt'})}
 finally{c.release()}
});


// AdsGram Interstitial video ads use their own daily counter and cooldown.
async function getAdsgramVideoDailyCount(client,userId){
 const q=await client.query(`SELECT COUNT(*)::int AS count FROM adsgram_video_sessions
  WHERE user_id=$1 AND started_at IS NOT NULL AND created_at >= (date_trunc('day', NOW() AT TIME ZONE 'Asia/Kolkata') AT TIME ZONE 'Asia/Kolkata')`,[userId]);
 return Number(q.rows[0]?.count||0);
}
async function getAdsgramVideoCooldown(client,userId){
 const q=await client.query(`SELECT GREATEST(0, CEIL(30-EXTRACT(EPOCH FROM (NOW()-finished_at))))::int AS seconds
  FROM adsgram_video_sessions WHERE user_id=$1 AND started_at IS NOT NULL AND finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1`,[userId]);
 return Number(q.rows[0]?.seconds||0);
}
app.get('/api/adsgram/video/status',requireUser,async(req,res)=>{
 try{const u=await getOrCreateUser(req.tgUser,'');const c=await pool.connect();try{
  const [todayCount,cooldownSeconds]=await Promise.all([getAdsgramVideoDailyCount(c,u.id),getAdsgramVideoCooldown(c,u.id)]);
  res.json({todayCount,cooldownSeconds,dailyLimit:ADSGRAM_VIDEO_DAILY_LIMIT,reward:ADSGRAM_VIDEO_REWARD.toString(),minimumSeconds:10});
 }finally{c.release()}}catch(e){res.status(500).json({error:'Could not load AdsGram video status'})}
});
app.post('/api/adsgram/video/start',requireUser,async(req,res)=>{
 const c=await pool.connect();try{const u=await getOrCreateUser(req.tgUser,'');await c.query('BEGIN');await c.query('SELECT id FROM app_users WHERE id=$1 FOR UPDATE',[u.id]);
  await c.query(`UPDATE adsgram_video_sessions SET status='not_completed',finished_at=NOW() WHERE user_id=$1 AND status='pending' AND created_at<=NOW()-INTERVAL '10 minutes'`,[u.id]);
  const todayCount=await getAdsgramVideoDailyCount(c,u.id);if(todayCount>=ADSGRAM_VIDEO_DAILY_LIMIT){await c.query('COMMIT');return res.status(429).json({error:'Daily video ad limit reached'})}
  const cooldownSeconds=await getAdsgramVideoCooldown(c,u.id);if(cooldownSeconds>0){await c.query('COMMIT');return res.status(429).json({error:'Please wait '+cooldownSeconds+' seconds before the next video ad',cooldownSeconds})}
  const pending=await c.query("SELECT 1 FROM adsgram_video_sessions WHERE user_id=$1 AND status='pending' AND created_at>NOW()-INTERVAL '10 minutes' LIMIT 1",[u.id]);if(pending.rowCount){await c.query('COMMIT');return res.status(409).json({error:'A video ad attempt is already active'})}
  const sessionId=crypto.randomUUID();await c.query('INSERT INTO adsgram_video_sessions(id,user_id,reward) VALUES($1,$2,$3)',[sessionId,u.id,ADSGRAM_VIDEO_REWARD.toString()]);await c.query('COMMIT');res.json({sessionId,todayCount:todayCount+1,dailyLimit:ADSGRAM_VIDEO_DAILY_LIMIT});
 }catch(e){try{await c.query('ROLLBACK')}catch(_){}res.status(500).json({error:'Could not start video ad'})}finally{c.release()}
});
app.post('/api/adsgram/video/started/:id',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const q=await pool.query("UPDATE adsgram_video_sessions SET started_at=COALESCE(started_at,NOW()) WHERE id=$1 AND user_id=$2 AND status='pending' RETURNING id",[req.params.id,u.id]);if(!q.rowCount)return res.status(404).json({error:'Video ad session not found'});res.json({ok:true})}catch(e){res.status(500).json({error:'Could not mark video ad as started'})}});
app.post('/api/adsgram/video/finish/:id',requireUser,async(req,res)=>{
 const c=await pool.connect();try{const u=await getOrCreateUser(req.tgUser,'');await c.query('BEGIN');await c.query('SELECT id FROM app_users WHERE id=$1 FOR UPDATE',[u.id]);
  const q=await c.query(`SELECT *,CASE WHEN started_at IS NULL THEN 0 ELSE EXTRACT(EPOCH FROM (NOW()-started_at))*1000 END AS elapsed_ms FROM adsgram_video_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`,[req.params.id,u.id]);
  if(!q.rowCount)throw new Error('Video ad attempt not found');const a=q.rows[0];if(a.status==='credited'){await c.query('COMMIT');return res.json({status:'credited',reward:a.reward})}if(a.status!=='pending'){await c.query('COMMIT');return res.json({status:a.status})}
  const elapsed=Number(a.elapsed_ms||0);if(req.body.completed!==true){await c.query("UPDATE adsgram_video_sessions SET status='not_completed',finished_at=NOW() WHERE id=$1",[a.id]);await c.query('COMMIT');return res.json({status:'not_completed',attemptCounted:true})}
  if(!a.started_at||elapsed<ADSGRAM_VIDEO_MIN_MS){await c.query("UPDATE adsgram_video_sessions SET status='too_short',finished_at=NOW() WHERE id=$1",[a.id]);await c.query('COMMIT');return res.json({status:'too_short',attemptCounted:true,elapsedMs:Math.floor(elapsed)})}
  await c.query("UPDATE adsgram_video_sessions SET status='credited',finished_at=NOW() WHERE id=$1",[a.id]);await c.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1,valid_ads=valid_ads+1 WHERE id=$2',[a.reward,u.id]);await c.query('COMMIT');res.json({status:'credited',reward:a.reward,attemptCounted:true});
 }catch(e){try{await c.query('ROLLBACK')}catch(_){}res.status(400).json({error:e.message||'Could not finish video ad'})}finally{c.release()}
});

app.post('/api/ads/start',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const ymid=crypto.randomUUID().replace(/-/g,'');await pool.query('INSERT INTO ad_events(ymid,user_id,reward) VALUES($1,$2,$3)',[ymid,u.id,AD_REWARD.toString()]);res.json({ymid})}catch(e){res.status(500).json({error:'Could not start ad session'})}});
async function creditAdEvent(client, ev) {
 await client.query("UPDATE ad_events SET status='credited',confirmed_at=NOW() WHERE id=$1",[ev.id]);
 await client.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1,valid_ads=valid_ads+1 WHERE id=$2',[ev.reward,ev.user_id]);
}
app.post('/api/ads/:ymid/finish',requireUser,async(req,res)=>{
 const client=await pool.connect();
 try{
  const u=await getOrCreateUser(req.tgUser,'');
  const duration=Number(req.body.durationMs||0);
  if(!Number.isFinite(duration)||duration<0||duration>600000)
   return res.status(400).json({error:'Invalid ad duration'});
  await client.query('BEGIN');
  const q=await client.query(
   'SELECT *, EXTRACT(EPOCH FROM (NOW()-created_at))*1000 AS elapsed_ms FROM ad_events WHERE ymid=$1 AND user_id=$2 FOR UPDATE',
   [req.params.ymid,u.id]
  );
  if(!q.rowCount)throw new Error('Ad session not found');
  const ev=q.rows[0];
  if(ev.status==='too_short'){
   await client.query('COMMIT');
   return res.json({status:'too_short'});
  }
  if(ev.status==='credited'){
   await client.query('COMMIT');
   return res.json({status:'credited'});
  }
  // The 15-second eligibility check is measured by the server database clock.
  const serverElapsed=Number(ev.elapsed_ms||0);
  if(serverElapsed<15000){
   await client.query(
    "UPDATE ad_events SET status='too_short',client_duration_ms=$2,confirmed_at=NOW() WHERE id=$1",
    [ev.id,Math.round(duration)]
   );
   await client.query('COMMIT');
   return res.json({status:'too_short'});
  }
  await client.query(
   "UPDATE ad_events SET client_duration_ms=$2,event_type='time_verified' WHERE id=$1",
   [ev.id,Math.round(duration)]
  );
  await creditAdEvent(client,{...ev,event_type:'time_verified'});
  await client.query('COMMIT');
  return res.json({status:'credited'});
 }catch(e){
  try{await client.query('ROLLBACK')}catch(rollbackError){console.error('[AD FINISH ROLLBACK ERROR]',rollbackError.message||rollbackError)}
  res.status(400).json({error:e.message||'Could not finish ad session'});
 }finally{client.release()}
});
app.get('/api/ads/:ymid',requireUser,async(req,res)=>{try{
 const u=await getOrCreateUser(req.tgUser,'');
 const q=await pool.query('SELECT status FROM ad_events WHERE ymid=$1 AND user_id=$2',[req.params.ymid,u.id]);
 if(!q.rowCount)return res.status(404).json({error:'Ad session not found'});
 res.json({status:q.rows[0].status});
 }catch(e){res.status(500).json({error:'Could not check ad reward status'})}});
app.get('/monetag/postback',async(req,res)=>{const client=await pool.connect();try{
 if(!POSTBACK_SECRET || !safeEqual(req.query.key,POSTBACK_SECRET))return res.status(403).send('forbidden');
 const {ymid,reward_event_type,event_type}=req.query;
 if(!ymid || reward_event_type!=='valued')return res.status(200).send('ignored');
 await client.query('BEGIN');
 const q=await client.query('SELECT * FROM ad_events WHERE ymid=$1 FOR UPDATE',[ymid]);
 if(!q.rowCount || ['credited','too_short'].includes(q.rows[0].status)){await client.query('COMMIT');return res.status(200).send('duplicate_or_ineligible')}
 const ev=q.rows[0];
 // The browser may finish before the postback; use the recorded valid duration.
 if(Number(ev.client_duration_ms)>=12000){
   await client.query('UPDATE ad_events SET event_type=$2 WHERE id=$1',[ev.id,event_type||'valued']);
   await creditAdEvent(client,{...ev,event_type:event_type||'valued'});
   await client.query('COMMIT');return res.status(200).send('credited');
 }
 await client.query("UPDATE ad_events SET status='postback_received',event_type=$2 WHERE id=$1",[ev.id,event_type||'valued']);
 await client.query('COMMIT');res.status(200).send('postback_received_waiting_for_finish');
 }catch(e){await client.query('ROLLBACK');console.error('Postback error',e);res.status(500).send('error')}finally{client.release()}});
app.post('/api/withdrawals',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const address=String(req.body.address||'').trim();let amount;try{amount=BigInt(String(req.body.amount||'0'))}catch(_){return res.status(400).json({error:'Enter a valid withdrawal amount'})}if(!/^0x[a-fA-F0-9]{40}$/.test(address))return res.status(400).json({error:'Enter a valid BEP-20 address'});if(amount<MIN_WITHDRAW)return res.status(400).json({error:'Minimum withdrawal is 40,000,000 BABYDOGE'});const c=await pool.connect();try{await c.query('BEGIN');const locked=await c.query('SELECT balance FROM app_users WHERE id=$1 FOR UPDATE',[u.id]);if(!locked.rowCount)throw new Error('User account not found');if(BigInt(locked.rows[0].balance)<amount)throw new Error('Insufficient available balance');await c.query('UPDATE app_users SET balance=balance-$1 WHERE id=$2',[amount.toString(),u.id]);const w=await c.query('INSERT INTO withdrawals(account_id,user_id,address,wallet_address,amount) VALUES($1,$1,$2,$2,$3) RETURNING id',[u.id,address,amount.toString()]);await c.query('COMMIT');res.json({ok:true,id:w.rows[0].id})}catch(e){await c.query('ROLLBACK');console.error('[WITHDRAWAL SUBMIT ERROR]',e.code||'',e.message||e,e.detail||'');throw e}finally{c.release()}}catch(e){res.status(500).json({error:e.message||'Could not submit withdrawal'})}});
app.get('/api/withdrawals',requireUser,async(req,res)=>{try{const u=await getOrCreateUser(req.tgUser,'');const q=await pool.query('SELECT id,amount,wallet_address,status,admin_note,created_at FROM withdrawals WHERE user_id=$1 ORDER BY id DESC',[u.id]);res.json({requests:q.rows})}catch(e){console.error('[WITHDRAWAL HISTORY ERROR]',e.code||'',e.message||e);res.status(500).json({error:'Could not load withdrawal history'})}});

app.get('/admin',(_req,res)=>res.sendFile(require('path').join(__dirname,'index.html')));
app.get('/admin/api/session',(req,res)=>req.session?.isAdmin?res.json({ok:true}):res.status(401).json({error:'Unauthorized'}));
app.post('/admin/api/login',rateLimit({windowMs:15*60*1000,limit:100}), (req,res)=>{if(!ADMIN_PASSWORD||!safeEqual(req.body.password,ADMIN_PASSWORD))return res.status(401).json({error:'Incorrect password'});req.session.regenerate(err=>{if(err)return res.status(500).json({error:'Could not create admin session'});req.session.isAdmin=true;req.session.save(()=>res.json({ok:true}))})});
app.use('/admin/api',requireAdmin);
app.get('/admin/api/weekly',async(_req,res)=>{try{const q=await pool.query(`SELECT u.user_code,COALESCE(w.points,0)::int points,COALESCE(w.ads,0)::int ads FROM app_users u LEFT JOIN weekly_contest_users w ON w.user_id=u.id ORDER BY points DESC,ads DESC LIMIT 300`);res.json({rows:q.rows})}catch(e){res.status(500).json({error:'Could not load contest data'})}});
app.post('/admin/api/weekly/reset',async(_req,res)=>{try{await pool.query('DELETE FROM weekly_ad_sessions');await pool.query('DELETE FROM weekly_contest_users');await log('weekly_contest_reset',{});res.json({ok:true})}catch(e){res.status(500).json({error:'Could not reset weekly contest'})}});
app.post('/admin/api/weekly/reward',async(req,res)=>{const code=String(req.body.user_code||'').trim();let amount;try{amount=BigInt(String(req.body.amount||'0'))}catch(_){return res.status(400).json({error:'Enter a valid reward amount'})}if(!code||amount<=0n)return res.status(400).json({error:'Enter a user ID and positive reward amount'});try{const q=await pool.query('UPDATE app_users SET balance=balance+$1,total_earned=total_earned+$1 WHERE UPPER(user_code)=UPPER($2) RETURNING user_code',[amount.toString(),code]);if(!q.rowCount)return res.status(404).json({error:'User ID not found'});await log('weekly_contest_reward',{user_code:q.rows[0].user_code,amount:amount.toString()});res.json({ok:true})}catch(e){res.status(500).json({error:'Could not add contest reward'})}});
app.get('/admin/api/dashboard',async(_req,res)=>{try{const [users,ads,pending,rejected,withdrawals]=await Promise.all([
 pool.query('SELECT COUNT(*) n FROM app_users'),pool.query("SELECT COUNT(*) n FROM ad_events WHERE status='credited'"),pool.query("SELECT COUNT(*) n FROM withdrawals WHERE status='pending'"),pool.query("SELECT COUNT(*) n FROM withdrawals WHERE status='rejected'"),
 pool.query(`SELECT w.*,u.user_code,u.first_name FROM withdrawals w JOIN app_users u ON u.id=w.user_id ORDER BY w.id DESC LIMIT 200`)]);
 res.json({stats:{users:users.rows[0].n,ads:ads.rows[0].n,pending:pending.rows[0].n,rejected:rejected.rows[0].n},withdrawals:withdrawals.rows})}catch(e){res.status(500).json({error:'Dashboard query failed'})}});
app.post('/admin/api/withdrawals/:id',async(req,res)=>{
 const status=req.body.status;
 const note=String(req.body.note||'').slice(0,500);
 if(!['pending','completed','rejected'].includes(status))return res.status(400).json({error:'Invalid status'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const q=await c.query(
   'SELECT w.*,u.telegram_id,u.user_code FROM withdrawals w JOIN app_users u ON u.id=w.user_id WHERE w.id=$1 FOR UPDATE',
   [req.params.id]
  );
  if(!q.rowCount)throw new Error('Request not found');
  const w=q.rows[0];
  if(w.status!=='pending' && status!==w.status)throw new Error('Only pending requests can be changed');
  const changed=w.status!==status;
  if(changed && w.status==='pending' && status==='rejected'){
   await c.query('UPDATE app_users SET balance=balance+$1 WHERE id=$2',[w.amount,w.user_id]);
  }
  if(changed){
   await c.query('UPDATE withdrawals SET status=$1,admin_note=$2,updated_at=NOW() WHERE id=$3',[status,note,req.params.id]);
  } else if(note!==String(w.admin_note||'')){
   await c.query('UPDATE withdrawals SET admin_note=$1,updated_at=NOW() WHERE id=$2',[note,req.params.id]);
  }
  await c.query('COMMIT');
  if(changed) await log('withdrawal_status',{id:req.params.id,status,amount:w.amount,user_code:w.user_code});
  let notification_sent=null, notification_error=null;
  // Notify only once, on a real transition to completed/rejected.
  if(changed && (status==='completed'||status==='rejected')){
   // Telegram HTML parse mode keeps emoji/Unicode intact and formats bold/code safely.
   const escapeHtml=(value)=>String(value??'').replace(/[&<>\"]/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[ch]));
   const safeUser=escapeHtml(w.user_code);
   const safeWallet=escapeHtml(w.wallet_address || w.address || 'Not available');
   const safeAmount=escapeHtml(Number(w.amount).toLocaleString('en-US'));
   const message = status === 'completed'
    ? [
       `ðŸ¶ <b>BABYDOGE REWARD â€” WITHDRAWAL SUCCESSFULLY PAID!</b> ðŸŽ‰âœ…`,
       `â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”`,
       ``,
       `ðŸ’Ž <b>PAYMENT CONFIRMATION</b>`,
       `ðŸ†” <b>User ID:</b> <code>${safeUser}</code>`,
       `ðŸ’° <b>Amount Paid:</b> ${safeAmount} BABYDOGE`,
       `ðŸ‘› <b>Wallet Address:</b>`,
       `<code>${safeWallet}</code>`,
       `ðŸŸ¢ <b>Payment Status:</b> COMPLETED`,
       `â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”`
      ].join('\n')
    : [
       `ðŸ¶ <b>BABYDOGE REWARD â€” WITHDRAWAL REJECTED</b>`,
       `â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”`,
       ``,
       `ðŸ’Ž <b>WITHDRAWAL UPDATE</b>`,
       `ðŸ†” <b>User ID:</b> <code>${safeUser}</code>`,
       `ðŸ’° <b>Amount:</b> ${safeAmount} BABYDOGE`,
       `ðŸ‘› <b>Wallet Address:</b>`,
       `<code>${safeWallet}</code>`,
       `ðŸ”´ <b>Payment Status:</b> REJECTED`,
       note ? `ðŸ“ <b>Reason:</b> ${escapeHtml(note)}` : '',
       `â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”`
      ].filter(Boolean).join('\n');
   try{
    await telegram('sendMessage',{chat_id:CHANNEL_ID,text:message,parse_mode:'HTML'});
    notification_sent=true;
   }catch(e){
    notification_sent=false;
    notification_error=e.message;
    console.error('Payment channel notification failed:',e.message);
   }
  }
  res.json({ok:true,notification_sent,notification_error});
 }catch(e){
  await c.query('ROLLBACK');
  res.status(400).json({error:e.message});
 }finally{c.release()}
});
app.post('/admin/api/withdrawals/:id/address',async(req,res)=>{const address=String(req.body.address||'').trim();if(!/^0x[a-fA-F0-9]{40}$/.test(address))return res.status(400).json({error:'Invalid BEP-20 address'});try{const q=await pool.query("UPDATE withdrawals SET address=$1,wallet_address=$1,updated_at=NOW() WHERE id=$2 AND status='pending' RETURNING id",[address,req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Pending request not found'});await log('withdrawal_address_edit',{id:req.params.id});res.json({ok:true})}catch(e){res.status(500).json({error:'Could not update address'})}});
app.post('/admin/api/tasks',async(req,res)=>{const name=String(req.body.name||'').trim(),link=String(req.body.link||'').trim(),chat=String(req.body.chat_id||'').trim(),description=String(req.body.description||'').trim();const reward=String(req.body.reward||'');if(!name||!(/^(https?:\/\/|tg:)/i.test(link))||(chat&&!(/^\d+$|^@[\w]{5,}$/.test(chat)))||!/^\d+$/.test(reward)||BigInt(reward)<=0n)return res.status(400).json({error:'Enter a task name, valid task URL and positive reward'});try{await pool.query('INSERT INTO app_tasks(name,link,chat_id,description,reward) VALUES($1,$2,$3,$4,$5)',[name,link,chat,description,reward]);await log('task_created',{name,reward});res.json({ok:true})}catch(e){console.error('[TASK CREATE ERROR]',e);res.status(500).json({error:'Could not create task'})}});
app.post('/admin/api/users/reset',async(req,res)=>{const code=String(req.body.user_code||'').trim();try{const q=await pool.query('UPDATE app_users SET balance=0,total_earned=0,valid_ads=0,referral_count=0 WHERE user_code=$1 RETURNING id',[code]);if(!q.rowCount)return res.status(404).json({error:'User not found'});await log('user_reset',{user_code:code});res.json({ok:true})}catch(e){res.status(500).json({error:'Reset failed'})}});
app.post('/admin/api/broadcast',async(req,res)=>{const message=String(req.body.message||'').trim().slice(0,3500);if(!message)return res.status(400).json({error:'Message is required'});const users=await pool.query('SELECT telegram_id FROM app_users ORDER BY id');let sent=0,failed=0;for(const u of users.rows){try{await telegram('sendMessage',{chat_id:u.telegram_id,text:message});sent++}catch(e){failed++}await new Promise(r=>setTimeout(r,45))}await log('broadcast',{sent,failed});res.json({sent,failed})});
// Unknown API endpoints must return JSON, never the HTML app shell.
app.use('/api',(req,res)=>res.status(404).json({error:'API endpoint not found',path:req.path}));
// Unknown API endpoints must return JSON, never the HTML Mini App shell.
app.use('/api',(req,res)=>res.status(404).json({error:`API route not found: ${req.method} ${req.originalUrl}`,code:'API_ROUTE_NOT_FOUND'}));
app.use('/admin/api',(req,res)=>res.status(404).json({error:`Admin API route not found: ${req.method} ${req.originalUrl}`}));
app.use(express.static(__dirname,{index:'index.html',dotfiles:'deny'}));
// Keep the SPA fallback away from API/admin paths. A RegExp route works across Express 4/5.
app.get(/^\/(?!api(?:\/|$)|admin(?:\/|$)).*/,(_req,res)=>res.sendFile(require('path').join(__dirname,'index.html')));
dbInit().then(()=>app.listen(PORT,()=>console.log(`BabyDoge Reward server listening on ${PORT}`))).catch(e=>{console.error('Database initialization failed',e);process.exit(1)});
