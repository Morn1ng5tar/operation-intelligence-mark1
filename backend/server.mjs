import { createServer } from 'node:http';
import { createReadStream } from 'node:fs';
import { mkdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_DIR = path.join(ROOT, 'backend', 'data');
const DB_PATH = path.join(DATA_DIR, 'venusai.sqlite');
const PORT = Number(process.env.PORT || 4173);
const HOST = process.env.HOST || '127.0.0.1';
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_HOURS || 168) * 60 * 60 * 1000;
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MIME = { '.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml','.png':'image/png','.jpg':'image/jpeg','.ico':'image/x-icon' };

await mkdir(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','consultant','member')),
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS users_tenant_idx ON users(tenant_id);
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS workspace_state (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    state_json TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    ip_address TEXT,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS audit_tenant_created_idx ON audit_events(tenant_id, created_at DESC);
`);

const rate = new Map();
const now = () => new Date().toISOString();
const id = () => randomBytes(16).toString('hex');
const hash = value => createHash('sha256').update(value).digest('hex');
const json = (res, status, data, headers = {}) => {
  res.writeHead(status, { 'content-type':'application/json; charset=utf-8', 'cache-control':'no-store', ...headers });
  res.end(JSON.stringify(data));
};
const cookieHeader = (token, maxAge) => `venusai_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${COOKIE_SECURE ? '; Secure' : ''}`;
const parseCookies = raw => Object.fromEntries(String(raw || '').split(';').map(part => part.trim()).filter(Boolean).map(part => { const i = part.indexOf('='); return i < 0 ? [part, ''] : [part.slice(0,i), decodeURIComponent(part.slice(i+1))]; }));
function audit(tenantId, userId, eventType, details, ip) {
  db.prepare('INSERT INTO audit_events(id,tenant_id,user_id,event_type,detail_json,ip_address,created_at) VALUES(?,?,?,?,?,?,?)')
    .run(id(), tenantId, userId, eventType, JSON.stringify(details || {}), ip || null, now());
}
function sessionFor(req) {
  const token = parseCookies(req.headers.cookie).venusai_session;
  if (!token) return null;
  const row = db.prepare(`SELECT u.id AS user_id,u.tenant_id,u.email,u.display_name,u.role,t.name AS tenant_name,s.expires_at
    FROM sessions s JOIN users u ON u.id=s.user_id JOIN tenants t ON t.id=s.tenant_id
    WHERE s.token_hash=? AND s.expires_at>?`).get(hash(token), Date.now());
  if (!row) return null;
  return { id:row.user_id, tenantId:row.tenant_id, email:row.email, name:row.display_name, role:row.role, tenantName:row.tenant_name };
}
function requireOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}
async function body(req) {
  const chunks=[]; let size=0;
  for await (const chunk of req) { size += chunk.length; if (size > MAX_BODY_BYTES) { const error=new Error('Request body is too large.'); error.status=413; throw error; } chunks.push(chunk); }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { const error=new Error('Request body must be valid JSON.'); error.status=400; throw error; }
}
function limited(req, key) {
  const ip=req.socket.remoteAddress || 'unknown'; const k=`${key}:${ip}`; const t=Date.now();
  const recent=(rate.get(k)||[]).filter(n=>t-n<15*60*1000);
  if (recent.length>=8) return false;
  recent.push(t); rate.set(k,recent); return true;
}
function passwordHash(password, salt=randomBytes(16).toString('hex')) {
  return { salt, digest:scryptSync(password,salt,64).toString('hex') };
}
function passwordMatches(password, saved) {
  try { const expected=Buffer.from(saved,'hex'); const actual=scryptSync(password,saved.slice(0,32),64); return expected.length===actual.length && timingSafeEqual(expected,actual); } catch { return false; }
}
function issueSession(user, res) {
  const token=randomBytes(32).toString('base64url'); const expires=Date.now()+SESSION_TTL_MS;
  db.prepare('INSERT INTO sessions(token_hash,user_id,tenant_id,expires_at,created_at) VALUES(?,?,?,?,?)').run(hash(token),user.id,user.tenant_id,expires,now());
  res.setHeader('set-cookie',cookieHeader(token,Math.floor(SESSION_TTL_MS/1000)));
}
const userView = user => ({ id:user.id, email:user.email, name:user.display_name, role:user.role, tenant:{id:user.tenant_id,name:user.tenant_name} });

async function api(req,res,url) {
  const method=req.method || 'GET'; const route=url.pathname;
  if (route==='/api/health' && method==='GET') return json(res,200,{ok:true,service:'venusAI',storage:'sqlite',time:now()});
  if (route==='/api/auth/register' && method==='POST') {
    if (!requireOrigin(req)) return json(res,403,{error:'Origin check failed.'});
    if (!limited(req,'register')) return json(res,429,{error:'Too many account attempts. Try again later.'});
    const input=await body(req); const name=String(input.name||'').trim(); const email=String(input.email||'').trim().toLowerCase(); const company=String(input.company||'').trim(); const password=String(input.password||'');
    if (!name || name.length>100 || !company || company.length>160 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254 || password.length<12 || password.length>256)
      return json(res,400,{error:'Enter your name, company, valid email, and a password of at least 12 characters.'});
    if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return json(res,409,{error:'An account already exists for that email.'});
    const tenantId=id(),userId=id(),salt=randomBytes(16).toString('hex'),digest=scryptSync(password,salt,64).toString('hex');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('INSERT INTO tenants(id,name,created_at) VALUES(?,?,?)').run(tenantId,company,now());
      db.prepare('INSERT INTO users(id,tenant_id,email,display_name,password_hash,role,created_at) VALUES(?,?,?,?,?,?,?)').run(userId,tenantId,email,name,`${salt}:${digest}`,'owner',now());
      const user={id:userId,tenant_id:tenantId,email,display_name:name,role:'owner'}; issueSession(user,res); audit(tenantId,userId,'account.registered',{company},req.socket.remoteAddress); db.exec('COMMIT');
      return json(res,201,{user:userView({...user,tenant_name:company}),workspace:null});
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  if (route==='/api/auth/login' && method==='POST') {
    if (!requireOrigin(req)) return json(res,403,{error:'Origin check failed.'});
    if (!limited(req,'login')) return json(res,429,{error:'Too many sign-in attempts. Try again later.'});
    const input=await body(req),email=String(input.email||'').trim().toLowerCase(),password=String(input.password||'');
    const row=db.prepare(`SELECT u.*,t.name AS tenant_name FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.email=?`).get(email);
    const [salt,digest]=row?.password_hash?.split(':')||['',''];
    if (!row || !passwordMatches(password,`${salt}${digest}`)) return json(res,401,{error:'Email or password is incorrect.'});
    issueSession(row,res); audit(row.tenant_id,row.id,'auth.login',{},req.socket.remoteAddress);
    const stored=db.prepare('SELECT state_json,revision,updated_at FROM workspace_state WHERE tenant_id=?').get(row.tenant_id);
    return json(res,200,{user:userView(row),workspace:stored?{state:JSON.parse(stored.state_json),revision:stored.revision,updatedAt:stored.updated_at}:null});
  }
  if (route==='/api/auth/logout' && method==='POST') {
    if (!requireOrigin(req)) return json(res,403,{error:'Origin check failed.'});
    const token=parseCookies(req.headers.cookie).venusai_session; const user=sessionFor(req); if(token)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(token));
    if(user)audit(user.tenantId,user.id,'auth.logout',{},req.socket.remoteAddress);
    return json(res,200,{ok:true},{'set-cookie':cookieHeader('',0)});
  }
  const user=sessionFor(req);
  if (route==='/api/auth/me' && method==='GET') return user?json(res,200,{user:userView({...user,tenant_id:user.tenantId,tenant_name:user.tenantName})}):json(res,401,{error:'Sign in required.'});
  if (!user) return json(res,401,{error:'Sign in required.'});
  if (route==='/api/workspace' && method==='GET') {
    const stored=db.prepare('SELECT state_json,revision,updated_at FROM workspace_state WHERE tenant_id=?').get(user.tenantId);
    return json(res,200,{workspace:stored?{state:JSON.parse(stored.state_json),revision:stored.revision,updatedAt:stored.updated_at}:null});
  }
  if (route==='/api/workspace' && method==='PUT') {
    if (!requireOrigin(req)) return json(res,403,{error:'Origin check failed.'});
    const input=await body(req); if (!input.state || typeof input.state!=='object' || Array.isArray(input.state)) return json(res,400,{error:'Workspace state must be a JSON object.'});
    const encoded=JSON.stringify(input.state); if(Buffer.byteLength(encoded)>MAX_BODY_BYTES) return json(res,413,{error:'Workspace state is too large.'});
    const current=db.prepare('SELECT revision FROM workspace_state WHERE tenant_id=?').get(user.tenantId); const revision=(current?.revision||0)+1; const updated=now();
    db.prepare(`INSERT INTO workspace_state(tenant_id,state_json,revision,updated_at) VALUES(?,?,?,?)
      ON CONFLICT(tenant_id) DO UPDATE SET state_json=excluded.state_json,revision=excluded.revision,updated_at=excluded.updated_at`).run(user.tenantId,encoded,revision,updated);
    audit(user.tenantId,user.id,'workspace.saved',{revision,bytes:Buffer.byteLength(encoded)},req.socket.remoteAddress);
    return json(res,200,{revision,updatedAt:updated});
  }
  if (route==='/api/audit' && method==='GET') {
    const limit=Math.min(100,Math.max(1,Number(url.searchParams.get('limit')||30)));
    const events=db.prepare('SELECT id,event_type,detail_json,created_at FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?').all(user.tenantId,limit).map(x=>({...x,details:JSON.parse(x.detail_json)}));
    return json(res,200,{events});
  }
  return json(res,404,{error:'API route not found.'});
}

async function serveStatic(req,res,url) {
  let pathname;
  try { pathname=decodeURIComponent(url.pathname); } catch { res.writeHead(400);res.end('Bad request');return; }
  if (pathname==='/') pathname='/index.html';
  const full=path.resolve(ROOT,'.'+pathname);
  if (!full.startsWith(ROOT+path.sep) || full.startsWith(path.join(ROOT,'backend')+path.sep)) { res.writeHead(404);res.end('Not found');return; }
  try {
    const info=await stat(full); if(!info.isFile())throw new Error('not file');
    res.writeHead(200,{'content-type':MIME[path.extname(full).toLowerCase()]||'application/octet-stream','cache-control':path.extname(full)==='.html'?'no-cache':'no-cache'});
    createReadStream(full).pipe(res);
  } catch { res.writeHead(404,{'content-type':'text/plain; charset=utf-8'});res.end('Not found'); }
}

const server=createServer(async(req,res)=>{
  res.setHeader('x-content-type-options','nosniff');res.setHeader('x-frame-options','DENY');res.setHeader('referrer-policy','strict-origin-when-cross-origin');
  res.setHeader('content-security-policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
  const url=new URL(req.url||'/',`http://${req.headers.host||'127.0.0.1'}`);
  try { if(url.pathname.startsWith('/api/'))await api(req,res,url);else await serveStatic(req,res,url); }
  catch(error){console.error(error);if(!res.headersSent)json(res,error.status||500,{error:error.status?error.message:'The server could not complete that request.'});else res.end();}
});

server.listen(PORT,HOST,()=>console.log(`venusAI listening at http://${HOST}:${PORT}`));
function shutdown(){server.close(()=>{db.close();process.exit(0)});setTimeout(()=>process.exit(1),5000).unref()}
process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
