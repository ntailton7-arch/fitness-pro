const express = require('express'), bcrypt = require('bcryptjs'), crypto = require('crypto'), path = require('path');
const { createClient } = require('@libsql/client');

// aceita os nomes com ou sem o prefixo que a Vercel adiciona (ex.: STORAGE_TURSO_DATABASE_URL)
const env = nome => process.env[nome] || process.env[Object.keys(process.env).find(k => k.endsWith('_' + nome))];
const URL_BANCO = env('TURSO_DATABASE_URL'), TOKEN = env('TURSO_AUTH_TOKEN');
if (process.env.VERCEL && !URL_BANCO) throw new Error('Conecte o banco Turso ao projeto na Vercel.');
const db = createClient({ url: URL_BANCO || 'file:fitness.db', authToken: TOKEN });
const sql = async (q, ...args) => db.execute({ sql: q, args });
let pronto;
const preparar = () => pronto ||= db.batch([
  'CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, senha TEXT NOT NULL, dados TEXT)',
  'CREATE TABLE IF NOT EXISTS sessoes(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expira INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS tentativas(ip TEXT PRIMARY KEY, n INTEGER NOT NULL, ate INTEGER NOT NULL)'
], 'write').catch(e => { pronto = null; throw e; });

const app = express(), DIA = 864e5, PROD = process.env.NODE_ENV === 'production';
require('express-async-errors');
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use('/api', async (req, res, next) => { await preparar(); next(); });
const hash = t => crypto.createHash('sha256').update(t).digest('hex');
const cookie = req => (req.headers.cookie || '').match(/(?:^|; )sid=([a-f0-9]{64})/)?.[1];
const opts = { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' };

// no máximo 10 tentativas por IP a cada 15 minutos (guardado no banco, vale para todas as instâncias)
async function limite(req, res, next) {
  const agora = Date.now();
  const r = await sql(`INSERT INTO tentativas VALUES(?,1,?) ON CONFLICT(ip) DO UPDATE SET
    n = CASE WHEN ate < ? THEN 1 ELSE n + 1 END, ate = CASE WHEN ate < ? THEN excluded.ate ELSE ate END RETURNING n`,
    req.ip, agora + 9e5, agora, agora);
  if (Number(r.rows[0].n) > 10) return res.status(429).json({ erro: 'Muitas tentativas. Aguarde 15 minutos.' });
  next();
}
async function abrirSessao(res, id) {
  const token = crypto.randomBytes(32).toString('hex');
  await sql('DELETE FROM sessoes WHERE expira < ?', Date.now());
  await sql('INSERT INTO sessoes VALUES(?,?,?)', hash(token), id, Date.now() + 7 * DIA);
  res.cookie('sid', token, { ...opts, maxAge: 7 * DIA }).json({ ok: true });
}
function credenciais(req, res) {
  const email = String(req.body?.email || '').trim().toLowerCase(), senha = String(req.body?.senha || '');
  if (/^\S+@\S+\.\S+$/.test(email) && senha.length >= 8 && Buffer.byteLength(senha) <= 72) return { email, senha };
  res.status(400).json({ erro: 'Informe um e-mail válido e uma senha de 8 a 72 caracteres.' });
}
app.post('/api/cadastro', limite, async (req, res) => {
  const c = credenciais(req, res); if (!c) return;
  try {
    const r = await sql('INSERT INTO users(email,senha) VALUES(?,?) RETURNING id', c.email, await bcrypt.hash(c.senha, 12));
    await abrirSessao(res, r.rows[0].id);
  } catch { res.status(409).json({ erro: 'Não foi possível cadastrar. Esse e-mail pode já estar em uso.' }); }
});
app.post('/api/login', limite, async (req, res) => {
  const c = credenciais(req, res); if (!c) return;
  const u = (await sql('SELECT * FROM users WHERE email=?', c.email)).rows[0];
  if (!u || !(await bcrypt.compare(c.senha, u.senha))) return res.status(401).json({ erro: 'E-mail ou senha incorretos.' });
  await abrirSessao(res, u.id);
});
app.post('/api/logout', async (req, res) => {
  const t = cookie(req); if (t) await sql('DELETE FROM sessoes WHERE token=?', hash(t));
  res.clearCookie('sid', opts).json({ ok: true });
});
async function auth(req, res, next) {
  const t = cookie(req);
  const s = t && (await sql('SELECT user_id FROM sessoes WHERE token=? AND expira>?', hash(t), Date.now())).rows[0];
  if (!s) return res.status(401).json({ erro: 'Faça login.' });
  req.userId = s.user_id; next();
}
app.get('/api/dados', auth, async (req, res) => {
  const r = await sql('SELECT dados FROM users WHERE id=?', req.userId);
  res.json({ dados: JSON.parse(r.rows[0]?.dados || 'null') });
});
app.put('/api/dados', auth, async (req, res) => {
  await sql('UPDATE users SET dados=? WHERE id=?', JSON.stringify(req.body), req.userId);
  res.json({ ok: true });
});
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ erro: 'Erro no servidor. Tente novamente.' }); });
if (require.main === module) app.listen(process.env.PORT || 3000, () => console.log('FITNESS PRO em http://localhost:' + (process.env.PORT || 3000)));
module.exports = app;
