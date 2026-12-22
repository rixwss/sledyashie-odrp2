require('dotenv').config();
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const SteamStrategy = require('passport-steam').Strategy;
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '5mb' }));

app.use(session({
  secret: process.env.SESSION_SECRET || 'change-me-' + Date.now(),
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    sameSite: 'none',
    maxAge: 30 * 24 * 60 * 60 * 1000,
  },
}));

app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((user, done) => done(null, user));

// Универсальный парсер любого формата Steam ID в чистый SteamID64 (17 цифр)
function toSteamId64(steam) {
  if (!steam) return null;
  const s = String(steam).trim();

  // 1) Если это уже SteamID64 или ссылка, содержащая его
  const m64 = s.match(/(7656119\d{10})/);
  if (m64) return m64[1];

  // 2) Формат STEAM_0:Y:Z
  let m = s.match(/^STEAM_[0-5]:([01]):(\d+)$/i);
  if (m) return String(76561197960265728n + BigInt(parseInt(m[2], 10) * 2 + parseInt(m[1], 10)));

  // 3) Формат [U:1:Z]
  m = s.match(/^\[U:1:(\d+)\]$/i);
  if (m) return String(76561197960265728n + BigInt(m[1]));

  return null;
}

passport.use(new SteamStrategy({
  returnURL: process.env.BASE_URL + '/auth/steam/return',
  realm: process.env.BASE_URL + '/',
  apiKey: process.env.STEAM_API_KEY,
}, (identifier, profile, done) => {
  // profile.id — это чистый SteamID64 (17 цифр). Берём его, а если нет — парсим identifier
  const steamId64 = (profile && profile.id) ? String(profile.id) : toSteamId64(identifier);
  return done(null, { steamId: steamId64, profile });
}));

async function fetchData() {
  const res = await fetch(`https://api.jsonbin.io/v3/b/${process.env.JSONBIN_BIN_ID}/latest`, {
    headers: { 'X-Master-Key': process.env.JSONBIN_MASTER_KEY },
  });
  if (!res.ok) throw new Error('jsonbin GET ' + res.status);
  const j = await res.json();
  return j.record || j;
}

async function putData(record) {
  const res = await fetch(`https://api.jsonbin.io/v3/b/${process.env.JSONBIN_BIN_ID}`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/json',
      'X-Master-Key': process.env.JSONBIN_MASTER_KEY,
    },
    body: JSON.stringify(record),
  });
  if (!res.ok) throw new Error('jsonbin PUT ' + res.status);
  return res.json();
}

async function isAllowed(steamId64) {
  const clean = toSteamId64(steamId64);
  if (!clean) return false;

  // Разрешаем ID из переменной ADMIN_STEAM_ID (можно несколько через запятую)
  if (process.env.ADMIN_STEAM_ID) {
    const admins = process.env.ADMIN_STEAM_ID
      .split(',')
      .map(x => toSteamId64(x))
      .filter(Boolean);
    if (admins.includes(clean)) return true;
  }

  try {
    const data = await fetchData();
    const people = data?.people || [];
    if (people.length === 0) return true;
    return people.some(p => toSteamId64(p.steam) === clean);
  } catch (e) {
    console.error('isAllowed failed:', e);
    return false;
  }
}

function requireAuth(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.status(401).json({ error: 'not_authenticated' });
}

app.get('/auth/steam', passport.authenticate('steam'));

app.get('/auth/steam/return',
  passport.authenticate('steam', { failureRedirect: '/?auth=failed' }),
  async (req, res) => {
    const sid = toSteamId64(req.user.steamId);
    const ok = await isAllowed(sid);
    if (!ok) {
      console.log('AUTH DENIED. SteamID64:', sid, 'Profile:', req.user.profile?.displayName);
      try {
        const data = await fetchData();
        console.log('Roster:', JSON.stringify((data?.people || []).map(p => ({
          name: p.name,
          steam: p.steam,
          parsed: toSteamId64(p.steam)
        }))));
      } catch (e) {}
      req.logout(() => {});
      return res.redirect('/?auth=denied&sid=' + encodeURIComponent(sid || ''));
    }
    res.redirect('/?auth=ok');
  }
);

app.get('/api/me', (req, res) => {
  res.json(req.isAuthenticated() ? {
    steamId: toSteamId64(req.user.steamId),
    profile: req.user.profile
  } : null);
});

app.post('/auth/logout', (req, res) => {
  req.logout(() => res.json({ ok: true }));
});

app.get('/api/data', requireAuth, async (req, res) => {
  try { res.json(await fetchData()); }
  catch (e) { console.error(e); res.status(500).json({ error: 'upstream_failed' }); }
});

app.put('/api/data', requireAuth, async (req, res) => {
  try {
    if (!(await isAllowed(req.user.steamId))) return res.status(403).json({ error: 'not_in_roster' });
    await putData(req.body);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'upstream_failed' }); }
});

app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 8080;
app.listen(PORT, '0.0.0.0', () => console.log('Listening on ' + PORT));
