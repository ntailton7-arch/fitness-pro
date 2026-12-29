const express = require('express'), bcrypt = require('bcryptjs'), crypto = require('crypto'), path = require('path');
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'fitness.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, senha TEXT NOT NULL, dados TEXT);
CREATE TABLE IF NOT EXISTS sessoes(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expira INTEGER NOT NULL);`);

const app = express(), DIA = 864e5, PROD = process.env.NODE_ENV === 'production';
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
const hash = t => crypto.createHash('sha256').update(t).digest('hex');
const cookie = req => (req.headers.cookie || '').match(/(?:^|; )sid=([a-f0-9]{64})/)?.[1];
const opts = { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' };

// no máximo 10 tentativas por IP a cada 15 minutos
const tentativas = new Map();
function limite(req, res, next) {
  const agora = Date.now();
  let t = tentativas.get(req.ip);
  if (!t || agora > t.ate) tentativas.set(req.ip, t = { n: 0, ate: agora + 9e5 });
  if (++t.n > 10) return res.status(429).json({ erro: 'Muitas tentativas. Aguarde 15 minutos.' });
  next();
}
function abrirSessao(res, id) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('DELETE FROM sessoes WHERE expira < ?').run(Date.now());
  db.prepare('INSERT INTO sessoes VALUES(?,?,?)').run(hash(token), id, Date.now() + 7 * DIA);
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
    const r = db.prepare('INSERT INTO users(email,senha) VALUES(?,?)').run(c.email, await bcrypt.hash(c.senha, 12));
    abrirSessao(res, r.lastInsertRowid);
  } catch { res.status(409).json({ erro: 'Não foi possível cadastrar. Esse e-mail pode já estar em uso.' }); }
});
app.post('/api/login', limite, async (req, res) => {
  const c = credenciais(req, res); if (!c) return;
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(c.email);
  if (!u || !(await bcrypt.compare(c.senha, u.senha))) return res.status(401).json({ erro: 'E-mail ou senha incorretos.' });
  abrirSessao(res, u.id);
});
app.post('/api/logout', (req, res) => {
  const t = cookie(req); if (t) db.prepare('DELETE FROM sessoes WHERE token=?').run(hash(t));
  res.clearCookie('sid', opts).json({ ok: true });
});
function auth(req, res, next) {
  const t = cookie(req);
  const s = t && db.prepare('SELECT user_id FROM sessoes WHERE token=? AND expira>?').get(hash(t), Date.now());
  if (!s) return res.status(401).json({ erro: 'Faça login.' });
  req.userId = s.user_id; next();
}
app.get('/api/dados', auth, (req, res) =>
  res.json({ dados: JSON.parse(db.prepare('SELECT dados FROM users WHERE id=?').get(req.userId).dados || 'null') }));
app.put('/api/dados', auth, (req, res) => {
  db.prepare('UPDATE users SET dados=? WHERE id=?').run(JSON.stringify(req.body), req.userId);
  res.json({ ok: true });
});
app.use(express.static(path.join(__dirname, 'public')));
app.listen(process.env.PORT || 3000, () => console.log('FITNESS PRO em http://localhost:' + (process.env.PORT || 3000)));
