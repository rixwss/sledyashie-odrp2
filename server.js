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

passport.use(new SteamStrategy({
  returnURL: process.env.BASE_URL + '/auth/steam/return',
  realm: process.env.BASE_URL + '/',
  apiKey: process.env.STEAM_API_KEY,
}, (identifier, profile, done) => {
  return done(null, { steamId: identifier, profile });
}));

function toSteamId64(steam) {
  if (!steam) return null;
  const s = String(steam).trim();
  if (/^7656119\d{10}$/.test(s)) return s;

  let m = s.match(/^STEAM_[0-5]:([01]):(\d+)$/i);
  if (m) return String(76561197960265728n + BigInt(parseInt(m[2], 10) * 2 + parseInt(m[1], 10)));

  m = s.match(/^\[U:1:(\d+)\]$/i);
  if (m) return String(76561197960265728n + BigInt(m[1]));

  m = s.match(/steamcommunity\.com\/profiles\/(\d{17})/i);
  if (m) return m[1];

  return null;
}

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
  // 1) Разрешаем ID из переменной ADMIN_STEAM_ID (через запятую, любой формат)
  if (process.env.ADMIN_STEAM_ID) {
    const admins = process.env.ADMIN_STEAM_ID
      .split(',')
      .map(x => toSteamId64(x))
      .filter(Boolean);
    if (admins.includes(steamId64)) return true;
  }

  try {
    const data = await fetchData();
    const people = data?.people || [];
    if (people.length === 0) return true;
    return people.some(p => toSteamId64(p.steam) === steamId64);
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
    const sid = req.user.steamId;
    const ok = await isAllowed(sid);
    if (!ok) {
      console.log('AUTH DENIED. SteamID64:', sid, 'Profile:', req.user.profile?.displayName);
      try {
        const data = await fetchData();
        console.log('Roster steam values:', JSON.stringify((data?.people || []).map(p => ({ name: p.name, steam: p.steam, parsed: toSteamId64(p.steam) }))));
      } catch (e) {}
      req.logout(() => {});
      return res.redirect('/?auth=denied&sid=' + encodeURIComponent(sid));
    }
    res.redirect('/?auth=ok');
  }
);

app.get('/api/me', (req, res) => {
  res.json(req.isAuthenticated() ? { steamId: req.user.steamId, profile: req.user.profile } : null);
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
