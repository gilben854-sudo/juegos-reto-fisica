const fs = require('fs');
const path = require('path');

const DB_PATH = path.join(__dirname, 'data', 'db.json');
const DB_SEED_PATH = path.join(__dirname, 'db-template.json');
const SUPABASE_URL = String(process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_KEY = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '');
const REMOTE = Boolean(SUPABASE_URL && SUPABASE_KEY);

let memoryDb = null;
let writeQueue = Promise.resolve();

function normalizeDb(db) {
  if (!db || typeof db !== 'object') db = {};
  if (!db.admin || typeof db.admin !== 'object') db.admin = {};
  if (!db.teachers || typeof db.teachers !== 'object' || Array.isArray(db.teachers)) db.teachers = {};
  if (!db.sessions || typeof db.sessions !== 'object' || Array.isArray(db.sessions)) db.sessions = {};
  if (!db.studentSessions || typeof db.studentSessions !== 'object' || Array.isArray(db.studentSessions)) db.studentSessions = {};
  if (!Array.isArray(db.results)) db.results = [];
  if (!db.classrooms || typeof db.classrooms !== 'object' || Array.isArray(db.classrooms)) db.classrooms = {};
  if (!db.licenses || typeof db.licenses !== 'object' || Array.isArray(db.licenses)) db.licenses = {};
  return db;
}

function readLocalDb() {
  if (!fs.existsSync(DB_PATH)) {
    if (!fs.existsSync(DB_SEED_PATH)) throw new Error('Base de datos no inicializada');
    fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
    fs.copyFileSync(DB_SEED_PATH, DB_PATH);
  }
  return normalizeDb(JSON.parse(fs.readFileSync(DB_PATH, 'utf8')));
}

function remoteHeaders(extra) {
  return Object.assign({
    apikey: SUPABASE_KEY,
    Authorization: 'Bearer ' + SUPABASE_KEY,
    'Content-Type': 'application/json'
  }, extra || {});
}

async function remoteRequest(url, options) {
  const response = await fetch(url, options);
  const text = await response.text();
  if (!response.ok) throw new Error('Supabase ' + response.status + ': ' + text.slice(0, 500));
  return text ? JSON.parse(text) : null;
}

async function initDb() {
  if (!REMOTE) {
    memoryDb = readLocalDb();
    return { remote: false };
  }

  const rows = await remoteRequest(SUPABASE_URL + '/rest/v1/app_state?id=eq.1&select=state', {
    method: 'GET', headers: remoteHeaders()
  });
  if (Array.isArray(rows) && rows.length && rows[0].state) {
    memoryDb = normalizeDb(rows[0].state);
    return { remote: true, created: false };
  }

  memoryDb = readLocalDb();
  await remoteRequest(SUPABASE_URL + '/rest/v1/app_state', {
    method: 'POST', headers: remoteHeaders({ Prefer: 'resolution=merge-duplicates,return=minimal' }),
    body: JSON.stringify({ id: 1, state: memoryDb })
  });
  return { remote: true, created: true };
}

function loadDb() {
  if (!memoryDb) throw new Error('La base de datos aún no está inicializada');
  return memoryDb;
}

function saveDb(db) {
  memoryDb = normalizeDb(db);
  if (!REMOTE) {
    fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
    const serialized = JSON.stringify(memoryDb, null, 2);
    try {
      const backupDir = path.join(path.dirname(DB_PATH), 'backups');
      fs.mkdirSync(backupDir, { recursive: true });
      if (fs.existsSync(DB_PATH)) fs.copyFileSync(DB_PATH, path.join(backupDir, 'db-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json'));
      const backups = fs.readdirSync(backupDir).filter(x => x.endsWith('.json')).sort();
      while (backups.length > 10) fs.unlinkSync(path.join(backupDir, backups.shift()));
    } catch (_) {}
    fs.writeFileSync(DB_PATH, serialized);
    return Promise.resolve();
  }

  const snapshot = JSON.parse(JSON.stringify(memoryDb));
  writeQueue = writeQueue.then(() => remoteRequest(SUPABASE_URL + '/rest/v1/app_state?id=eq.1', {
    method: 'PATCH', headers: remoteHeaders({ Prefer: 'return=minimal' }),
    body: JSON.stringify({ state: snapshot, updated_at: new Date().toISOString() })
  })).catch(error => {
    console.error('[storage] No se pudo guardar en Supabase:', error.message);
  });
  return writeQueue;
}

module.exports = { initDb, loadDb, saveDb, isRemote: REMOTE };
