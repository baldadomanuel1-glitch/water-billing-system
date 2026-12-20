require('dotenv').config();

const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const crypto = require('crypto');

const app = express();
app.disable('x-powered-by');
if (process.env.NODE_ENV === 'production') {
  app.set('trust proxy', 1);
}
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.tailwindcss.com'],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", 'data:'],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'", 'https://cdn.tailwindcss.com'],
      formAction: ["'self'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    const normalizeOrigin = value => String(value || '').trim().replace(/\/+$/, '');
    const normalizedOrigin = normalizeOrigin(origin);
    const configuredOrigins = String(process.env.ALLOWED_ORIGINS || '')
      .split(',')
      .map(normalizeOrigin)
      .filter(Boolean);
    const allowedOrigins = new Set([
      'http://localhost:5000',
      'http://127.0.0.1:5000',
      'https://hydroflow-water-billing.onrender.com',
      normalizeOrigin(process.env.PUBLIC_APP_URL),
      normalizeOrigin(process.env.RENDER_EXTERNAL_URL),
      ...configuredOrigins
    ]);
    allowedOrigins.delete('');
    if (allowedOrigins.has(normalizedOrigin)) return callback(null, true);
    if (/^https:\/\/(?:[^.]+\.)*hydroflow\.site$/.test(normalizedOrigin)) {
      return callback(null, true);
    }
    return callback(new Error('Origin is not allowed'));
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 600
}));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' }
});
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again later.' }
});
app.use('/api', apiLimiter);

const JWT_SECRET = process.env.JWT_SECRET ||
  (process.env.NODE_ENV === 'production'
    ? null
    : crypto.randomBytes(32).toString('hex'));
if (!JWT_SECRET) throw new Error('JWT_SECRET is required in production');
if (process.env.NODE_ENV !== 'production' && JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must contain at least 32 characters');
}
const PORT = process.env.PORT || 5000;
const RATE_PER_M3 = 45.00;

if (!process.env.DATABASE_URL && process.env.NODE_ENV === 'production') {
  throw new Error('DATABASE_URL is required in production');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    cb(null, ['image/jpeg', 'image/png'].includes(file.mimetype));
  }
});

function cleanText(value, maxLength = 500) {
  return String(value || '')
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLength);
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value) && value.length <= 254;
}

function isValidDateOnly(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function isValidPassword(value) {
  return typeof value === 'string'
    && value.length >= 12
    && value.length <= 128
    && /[a-z]/.test(value)
    && /[A-Z]/.test(value)
    && /\d/.test(value)
    && /[^A-Za-z0-9]/.test(value);
}

function isValidImageDataUrl(value) {
  if (typeof value !== 'string') return false;
  const match = /^data:(image\/(?:jpeg|png));base64,(.+)$/i.exec(value);
  if (!match) return false;
  const bytes = Buffer.from(match[2], 'base64');
  if (bytes.length < 8 || bytes.length > 5 * 1024 * 1024) return false;
  const jpeg = bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const png = bytes.length >= 8
    && bytes.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  return jpeg || png;
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      account_number VARCHAR(50) UNIQUE NOT NULL,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(100) UNIQUE NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      role TEXT NOT NULL DEFAULT 'client',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query('ALTER TABLE users ALTER COLUMN email TYPE VARCHAR(254)');
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(30)`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS address TEXT`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS tariffs (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL UNIQUE,
      rate_per_m3 NUMERIC(10,2) NOT NULL DEFAULT 45,
      minimum_charge NUMERIC(10,2) NOT NULL DEFAULT 0,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      effective_from DATE NOT NULL DEFAULT CURRENT_DATE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    INSERT INTO tariffs (name, rate_per_m3) VALUES ('Residential', 45)
    ON CONFLICT (name) DO NOTHING
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id SERIAL PRIMARY KEY,
      actor_id INTEGER REFERENCES users(id),
      action VARCHAR(100) NOT NULL,
      entity_type VARCHAR(50),
      entity_id VARCHAR(50),
      details JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS service_notices (
      id SERIAL PRIMARY KEY,
      title VARCHAR(150) NOT NULL,
      message TEXT NOT NULL,
      notice_type VARCHAR(30) NOT NULL DEFAULT 'announcement',
      starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      ends_at TIMESTAMPTZ,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      title VARCHAR(150) NOT NULL,
      message TEXT NOT NULL,
      notification_type VARCHAR(30) NOT NULL DEFAULT 'announcement',
      target_role VARCHAR(20) NOT NULL DEFAULT 'all',
      target_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ,
      created_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS notification_reads (
      notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (notification_id, user_id)
    );
  `);
  await pool.query(`
    INSERT INTO notifications
      (title, message, notification_type, target_role, expires_at, created_by, created_at)
    SELECT sn.title, sn.message, sn.notice_type, 'all', sn.ends_at, sn.created_by, sn.created_at
    FROM service_notices sn
    WHERE sn.is_active = TRUE
      AND NOT EXISTS (
        SELECT 1
        FROM notifications n
        WHERE n.title = sn.title
          AND n.message = sn.message
          AND n.created_at = sn.created_at
      )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS meters (
      id SERIAL PRIMARY KEY,
      user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      previous_reading NUMERIC(10,2) NOT NULL DEFAULT 0,
      current_reading NUMERIC(10,2) NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS meter_readings (
      id SERIAL PRIMARY KEY,
      meter_id INTEGER NOT NULL REFERENCES meters(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      previous_reading NUMERIC(10,2) NOT NULL,
      current_reading NUMERIC(10,2) NOT NULL,
      consumption NUMERIC(10,2) NOT NULL,
      proof_data TEXT,
      checker_id INTEGER REFERENCES users(id),
      billing_month VARCHAR(50),
      due_date DATE,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS bills (
      id SERIAL PRIMARY KEY,
      bill_number VARCHAR(50) UNIQUE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      billing_month VARCHAR(50),
      previous_reading NUMERIC(10,2) NOT NULL DEFAULT 0,
      current_reading NUMERIC(10,2) NOT NULL DEFAULT 0,
      consumption NUMERIC(10,2) NOT NULL DEFAULT 0,
      total_amount NUMERIC(10,2) NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'unpaid',
      proof_of_payment TEXT,
      proof_data TEXT,
      meter_proof_data TEXT,
      depositor_name VARCHAR(100),
      payment_method VARCHAR(50),
      account_details TEXT,
      rejection_reason TEXT,
      checker_id INTEGER REFERENCES users(id),
      due_date DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`ALTER TABLE bills ADD COLUMN IF NOT EXISTS amount_adjustment NUMERIC(10,2) NOT NULL DEFAULT 0`);
  await pool.query(`ALTER TABLE bills ADD COLUMN IF NOT EXISTS adjustment_reason TEXT`);
  await pool.query(`ALTER TABLE bills ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ`);
  await pool.query(`ALTER TABLE bills ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ`);
  await pool.query(`ALTER TABLE bills ADD COLUMN IF NOT EXISTS notes TEXT`);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_meter_readings_user_billing_month
    ON meter_readings (user_id, billing_month)
  `);
  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_bills_user_billing_month
    ON bills (user_id, billing_month)
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS privacy_terms (
      id SERIAL PRIMARY KEY,
      section_key VARCHAR(50) UNIQUE NOT NULL,
      title VARCHAR(100) NOT NULL,
      content TEXT NOT NULL,
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS payment_transactions (
      id SERIAL PRIMARY KEY,
      bill_id INTEGER NOT NULL REFERENCES bills(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(10,2) NOT NULL,
      payment_method VARCHAR(50),
      depositor_name VARCHAR(100),
      account_details TEXT,
      proof_data TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      reviewed_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ
    );
  `);

  await pool.query(`
    INSERT INTO privacy_terms (section_key, title, content) VALUES
      ('privacy_policy', 'Privacy Policy', 'HydroFlow collects account, meter-reading, billing, and payment-verification information for utility account administration and service processing.'),
      ('data_protection', 'Data Protection', 'Keep login credentials confidential. Uploaded payment proofs and meter images should contain only information required for verification.'),
      ('terms_of_use', 'Terms of Use', 'Users must provide accurate reading and payment information. Billing records remain subject to administrator verification.')
    ON CONFLICT (section_key) DO NOTHING
  `);

  const adminEmail = process.env.ADMIN_EMAIL || 'admin@water.com';
  const adminPassword = process.env.ADMIN_PASSWORD || crypto.randomBytes(24).toString('base64url');
  const existing = await pool.query('SELECT id FROM users WHERE email = $1', [adminEmail]);
  if (existing.rows.length === 0) {
    const hash = await bcrypt.hash(adminPassword, 12);
    await pool.query(
      `INSERT INTO users (account_number, name, email, password_hash, role)
       VALUES ($1, $2, $3, $4, 'admin')`,
      ['ADMIN001', 'Default Administrator', adminEmail, hash]
    );
  } else {
    const current = await pool.query(
      'SELECT password_hash FROM users WHERE id = $1',
      [existing.rows[0].id]
    );
    const passwordMatches = await bcrypt.compare(
      adminPassword,
      current.rows[0].password_hash
    );
    if (!passwordMatches) {
      const hash = await bcrypt.hash(adminPassword, 12);
      await pool.query(
        `UPDATE users SET password_hash=$1, role='admin', status='active'
         WHERE id=$2`,
        [hash, existing.rows[0].id]
      );
    } else {
      await pool.query(
        `UPDATE users SET role='admin', status='active' WHERE id=$1`,
        [existing.rows[0].id]
      );
    }
  }

  const checkerEmail = process.env.CHECKER_EMAIL || 'checker@water.com';
  const checkerPassword = process.env.CHECKER_PASSWORD || crypto.randomBytes(24).toString('base64url');
  const checkerExisting = await pool.query('SELECT id FROM users WHERE email = $1', [checkerEmail]);
  if (checkerExisting.rows.length === 0) {
    const hash = await bcrypt.hash(checkerPassword, 12);
    await pool.query(
      `INSERT INTO users (account_number, name, email, password_hash, role)
       VALUES ($1, $2, $3, $4, 'checker')`,
      ['CHECKER001', 'Default Meter Checker', checkerEmail, hash]
    );
  } else {
    const current = await pool.query(
      'SELECT password_hash FROM users WHERE id = $1',
      [checkerExisting.rows[0].id]
    );
    const passwordMatches = await bcrypt.compare(
      checkerPassword,
      current.rows[0].password_hash
    );
    if (!passwordMatches) {
      const hash = await bcrypt.hash(checkerPassword, 12);
      await pool.query(
        `UPDATE users SET password_hash=$1, role='checker', status='active'
         WHERE id=$2`,
        [hash, checkerExisting.rows[0].id]
      );
    } else {
      await pool.query(
        `UPDATE users SET role='checker', status='active' WHERE id=$1`,
        [checkerExisting.rows[0].id]
      );
    }
  }
}

function authenticateToken(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Access token required' });
  jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, async (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired session token' });
    try {
      const account = await pool.query(
        'SELECT id, role, status FROM users WHERE id = $1',
        [user.id]
      );
      if (!account.rows.length || account.rows[0].status !== 'active') {
        return res.status(403).json({ error: 'Account is inactive or suspended' });
      }
      req.user = {
        id: account.rows[0].id,
        role: account.rows[0].role,
        name: user.name
      };
      next();
    } catch (_) {
      res.status(503).json({ error: 'Authentication service unavailable' });
    }
  });
}

function requireRole(...roles) {
  return (req, res, next) => roles.includes(req.user.role)
    ? next()
    : res.status(403).json({ error: 'Access denied' });
}

async function writeAudit(actorId, action, entityType, entityId, details = {}) {
  await pool.query(
    'INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details) VALUES ($1,$2,$3,$4,$5)',
    [actorId, action, entityType, String(entityId), details]
  );
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, database: 'postgresql' });
  } catch (err) {
    console.error('Database health check failed:', err && err.message ? err.message : err);
    res.status(503).json({ ok: false, database: 'unavailable' });
  }
});

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const email = cleanText(req.body.email, 254).toLowerCase();
    const password = String(req.body.password || '');
    if (!isValidEmail(email) || !password) {
      return res.status(400).json({ error: 'Valid email and password are required' });
    }
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Invalid email or password' });
    const user = result.rows[0];
    if (user.status && user.status !== 'active') {
      return res.status(403).json({ error: 'This account is suspended or inactive' });
    }
    if (!(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '30m', algorithm: 'HS256' });
    res.json({ token, role: user.role, name: user.name, account_number: user.account_number });
  } catch (err) {
    console.error('Login failed:', err && err.message ? err.message : err);
    res.status(500).json({ error: 'Login service unavailable' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  const client = await pool.connect();
  try {
    const name = cleanText(req.body.name, 100);
    const email = cleanText(req.body.email, 254).toLowerCase();
    const password = String(req.body.password || '');
    const phone = cleanText(req.body.phone, 30);
    const address = cleanText(req.body.address, 300);
    if (!name || !isValidEmail(email)) {
      return res.status(400).json({ error: 'A valid name and email are required' });
    }
    if (!isValidPassword(password)) {
      return res.status(400).json({ error: 'Password must be 12-128 characters and include uppercase, lowercase, number, and symbol' });
    }
    const existing = await client.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existing.rows.length) return res.status(409).json({ error: 'This email is already registered' });

    const accountNumber = `HF-${crypto.randomInt(100000, 1000000)}`;
    const passwordHash = await bcrypt.hash(password, 12);
    await client.query('BEGIN');
    const result = await client.query(
      `INSERT INTO users (account_number, name, email, password_hash, role, phone, address)
       VALUES ($1, $2, $3, $4, 'client', $5, $6) RETURNING id, account_number, name, role`,
      [accountNumber, name, email, passwordHash, phone, address]
    );
    const user = result.rows[0];
    await client.query(
      'INSERT INTO meters (user_id, previous_reading, current_reading) VALUES ($1, 0, 0)',
      [user.id]
    );
    await client.query('COMMIT');
    const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '30m', algorithm: 'HS256' });
    res.status(201).json({ token, role: user.role, name: user.name, account_number: user.account_number });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err && err.code === '23505') {
      return res.status(409).json({ error: 'An account with these details already exists. Please try again.' });
    }
    res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
});

app.get('/api/profile', authenticateToken, async (req, res) => {
  const result = await pool.query(
    'SELECT id, account_number, name, email, phone, address, role, status, created_at FROM users WHERE id = $1',
    [req.user.id]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Profile not found' });
  res.json({ user: result.rows[0] });
});

app.put('/api/profile', authenticateToken, async (req, res) => {
  const name = cleanText(req.body.name, 100);
  const email = cleanText(req.body.email, 254).toLowerCase();
  const password = String(req.body.password || '');
  const phone = cleanText(req.body.phone, 30);
  const address = cleanText(req.body.address, 300);
  if (!name || !isValidEmail(email)) return res.status(400).json({ error: 'A valid name and email are required' });
  if (password && !isValidPassword(password)) {
    return res.status(400).json({ error: 'Password must be 12-128 characters and include uppercase, lowercase, number, and symbol' });
  }
  const duplicate = await pool.query(
    'SELECT id FROM users WHERE email=$1 AND id<>$2 LIMIT 1',
    [email, req.user.id]
  );
  if (duplicate.rows.length) return res.status(409).json({ error: 'This email is already in use' });

  let result;
  if (password) {
    const hash = await bcrypt.hash(password, 12);
    result = await pool.query(
      'UPDATE users SET name = $1, email = $2, password_hash = $3, phone = $4, address = $5 WHERE id = $6 RETURNING id, account_number, name, email, phone, address, role, status',
      [name, email, hash, phone, address, req.user.id]
    );
  } else {
    result = await pool.query(
      'UPDATE users SET name = $1, email = $2, phone = $3, address = $4 WHERE id = $5 RETURNING id, account_number, name, email, phone, address, role, status',
      [name, email, phone, address, req.user.id]
    );
  }
  if (!result.rows.length) return res.status(404).json({ error: 'Profile not found' });
  res.json({ user: result.rows[0] });
});

app.get('/api/privacy-terms', async (_req, res) => {
  try {
    const result = await pool.query(
      'SELECT section_key, title, content, updated_at FROM privacy_terms WHERE is_active = TRUE ORDER BY id'
    );
    res.set('Cache-Control', 'no-store');
    res.json({ terms: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Privacy terms are unavailable' });
  }
});

app.get('/api/client/dashboard', authenticateToken, requireRole('client'), async (req, res) => {
  const meter = await pool.query('SELECT * FROM meters WHERE user_id = $1', [req.user.id]);
  const bills = await pool.query(
    'SELECT * FROM bills WHERE user_id = $1 ORDER BY created_at DESC',
    [req.user.id]
  );
  res.json({ meter: meter.rows[0] || { previous_reading: 0, current_reading: 0 }, bills: bills.rows });
});

app.post('/api/client/pay/:billId', authenticateToken, requireRole('client'), upload.single('proof'), async (req, res) => {
  const billId = Number(req.params.billId);
  if (!Number.isInteger(billId) || billId <= 0) {
    return res.status(400).json({ error: 'Invalid bill identifier' });
  }
  if (!req.file) return res.status(400).json({ error: 'Payment proof image is required' });
  const jpeg = req.file.buffer.length >= 3
    && req.file.buffer[0] === 0xff && req.file.buffer[1] === 0xd8 && req.file.buffer[2] === 0xff;
  const png = req.file.buffer.length >= 8
    && req.file.buffer.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  if (!jpeg && !png) return res.status(400).json({ error: 'Uploaded file is not a valid JPEG or PNG image' });
  const proofData = `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const bill = await client.query(
      'SELECT id, total_amount FROM bills WHERE id = $1 AND user_id = $2 AND status IN ($3, $4, $5) FOR UPDATE',
      [billId, req.user.id, 'unpaid', 'pending_payment', 'rejected']
    );
    if (!bill.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Payable bill not found' });
    }
    const depositorName = cleanText(req.body.depositorName || req.user.name, 100);
    const paymentMethod = cleanText(req.body.paymentMethod, 50);
    const accountDetails = cleanText(req.body.accountDetails, 300);
    if (!depositorName || !['Digital Wallet (GCash)', 'Online Banking Secure Gateway'].includes(paymentMethod)
      || !accountDetails) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Depositor name, payment method, and transaction details are required' });
    }
    await client.query(
      `UPDATE bills SET status = 'pending_verification', proof_data = $1,
       depositor_name = $2, payment_method = $3, account_details = $4, rejection_reason = NULL
       WHERE id = $5`,
      [proofData, depositorName, paymentMethod, accountDetails, billId]
    );
    await client.query(
      `INSERT INTO payment_transactions
       (bill_id, user_id, amount, payment_method, depositor_name, account_details, proof_data, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'pending')`,
      [billId, req.user.id, bill.rows[0].total_amount, paymentMethod, depositorName, accountDetails, proofData]
    );
    await client.query('COMMIT');
    res.json({ success: true });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Payment submission failed' });
  } finally {
    client.release();
  }
});

app.get('/api/client/receipt/:billId', authenticateToken, requireRole('client'), async (req, res) => {
  const billId = Number(req.params.billId);
  if (!Number.isInteger(billId) || billId <= 0) {
    return res.status(400).json({ error: 'Invalid bill identifier' });
  }
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number,
           pt.id AS transaction_id, pt.created_at AS payment_submitted_at
    FROM bills b
    JOIN users u ON u.id = b.user_id
    LEFT JOIN payment_transactions pt ON pt.bill_id = b.id
    WHERE b.id = $1 AND b.user_id = $2 AND b.status = 'approved'
    ORDER BY pt.id DESC
    LIMIT 1
  `, [billId, req.user.id]);
  if (!result.rows.length) return res.status(404).json({ error: 'Approved receipt not found' });
  res.json({ receipt: result.rows[0] });
});

app.get('/api/admin/metrics', authenticateToken, requireRole('admin'), async (_req, res) => {
  const revenue = await pool.query("SELECT COALESCE(SUM(total_amount),0) AS total FROM bills WHERE status = 'approved'");
  const unpaid = await pool.query("SELECT COUNT(*) AS count FROM bills WHERE status IN ('unpaid','pending_payment','pending_verification','pending_admin_approval')");
  const users = await pool.query("SELECT COUNT(*) AS count FROM users WHERE role = 'client' AND status = 'active'");
  const overdue = await pool.query("SELECT COUNT(*) AS count FROM bills WHERE due_date < CURRENT_DATE AND status IN ('unpaid','pending_payment','pending_verification','pending_admin_approval')");
  const pendingTransactions = await pool.query("SELECT COUNT(*) AS count FROM payment_transactions WHERE status = 'pending'");
  res.json({
    totalRevenue: Number(revenue.rows[0].total),
    unpaidBillsCount: Number(unpaid.rows[0].count),
    totalActiveClients: Number(users.rows[0].count),
    overdueBillsCount: Number(overdue.rows[0].count),
    pendingTransactionsCount: Number(pendingTransactions.rows[0].count),
    rateStructure: RATE_PER_M3
  });
});

app.get('/api/admin/clients', authenticateToken, requireRole('admin', 'checker'), async (_req, res) => {
  const result = await pool.query(`
    SELECT u.id, u.account_number, u.name, u.email, u.phone, u.address, u.role, u.status,
           m.previous_reading, m.current_reading
    FROM users u LEFT JOIN meters m ON u.id = m.user_id
    WHERE u.role = 'client' ORDER BY u.name
  `);
  res.json(result.rows);
});

app.get('/api/admin/accounts', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT u.id, u.account_number, u.name, u.email, u.phone, u.address, u.role, u.status,
           m.previous_reading, m.current_reading
    FROM users u LEFT JOIN meters m ON u.id = m.user_id
    WHERE u.role IN ('client', 'checker') ORDER BY u.role, u.name
  `);
  res.json(result.rows);
});

app.post('/api/admin/accounts', authenticateToken, requireRole('admin'), async (req, res) => {
  const client = await pool.connect();
  try {
    const name = cleanText(req.body.name, 100);
    const email = cleanText(req.body.email, 254).toLowerCase();
    const role = ['client', 'checker'].includes(req.body.role) ? req.body.role : 'client';
    const password = String(req.body.password || '');
    const phone = cleanText(req.body.phone, 30);
    const address = cleanText(req.body.address, 300);
    if (!name || !isValidEmail(email)) return res.status(400).json({ error: 'A valid name and email are required' });
    if (!isValidPassword(password)) {
      return res.status(400).json({ error: 'Temporary password must meet password complexity requirements' });
    }
    await client.query('BEGIN');
    const existing = await client.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existing.rows.length) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email is already registered' });
    }
    const accountNumber = role === 'checker'
      ? `CHECK-${crypto.randomInt(100000, 1000000)}`
      : `HF-${crypto.randomInt(100000, 1000000)}`;
    const hash = await bcrypt.hash(password, 12);
    const result = await client.query(
      `INSERT INTO users (account_number,name,email,password_hash,role,phone,address,status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'active') RETURNING id,account_number,name,email,role,phone,address,status`,
      [accountNumber, name, email, hash, role, phone, address]
    );
    if (role === 'client') {
      await client.query(
        'INSERT INTO meters (user_id,previous_reading,current_reading) VALUES ($1,0,0)',
        [result.rows[0].id]
      );
    }
    await client.query(
      'INSERT INTO audit_logs (actor_id,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5)',
      [req.user.id, 'account_created', 'user', String(result.rows[0].id), { email, role }]
    );
    await client.query('COMMIT');
    res.status(201).json({ success: true, account: result.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    res.status(500).json({ error: 'Account creation failed' });
  } finally {
    client.release();
  }
});

app.patch('/api/admin/accounts/:userId/status', authenticateToken, requireRole('admin'), async (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isInteger(userId) || userId <= 0) {
    return res.status(400).json({ error: 'Invalid account identifier' });
  }
  const status = ['active', 'suspended', 'inactive'].includes(req.body.status) ? req.body.status : null;
  if (!status) return res.status(400).json({ error: 'Invalid account status' });
  const result = await pool.query(
    "UPDATE users SET status = $1 WHERE id = $2 AND role IN ('client', 'checker') RETURNING id,account_number,name,email,status,role",
    [status, userId]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Account not found' });
  await writeAudit(req.user.id, 'account_status_changed', 'user', userId, { status });
  res.json({ success: true, account: result.rows[0] });
});

app.delete('/api/admin/accounts/:userId', authenticateToken, requireRole('admin'), async (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isInteger(userId) || userId <= 0) {
    return res.status(400).json({ error: 'Invalid account identifier' });
  }
  if (userId === req.user.id) {
    return res.status(400).json({ error: 'The active administrator account cannot be deleted' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const target = await client.query(
      'SELECT id,name,account_number,role FROM users WHERE id=$1 FOR UPDATE',
      [userId]
    );
    if (!target.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Account not found' });
    }
    if (!['client', 'checker'].includes(target.rows[0].role)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'This account role cannot be deleted from Account Management' });
    }

    await client.query(
      'INSERT INTO audit_logs (actor_id,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5)',
      [req.user.id, 'account_deleted', 'user', String(userId), {
        accountNumber: target.rows[0].account_number,
        name: target.rows[0].name,
        role: target.rows[0].role
      }]
    );
    await client.query('UPDATE audit_logs SET actor_id = NULL WHERE actor_id = $1', [userId]);
    await client.query('UPDATE bills SET checker_id = NULL WHERE checker_id = $1', [userId]);
    await client.query('UPDATE meter_readings SET checker_id = NULL WHERE checker_id = $1', [userId]);
    await client.query('UPDATE payment_transactions SET reviewed_by = NULL WHERE reviewed_by = $1', [userId]);
    await client.query('UPDATE service_notices SET created_by = NULL WHERE created_by = $1', [userId]);
    await client.query('UPDATE notifications SET created_by = NULL WHERE created_by = $1', [userId]);
    await client.query('DELETE FROM users WHERE id=$1', [userId]);
    await client.query('COMMIT');
    res.json({ success: true });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    res.status(500).json({ error: 'Account deletion failed' });
  } finally {
    client.release();
  }
});

app.get('/api/admin/transactions', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT pt.*, b.bill_number, b.billing_month, u.name, u.account_number,
           reviewer.name AS reviewed_by_name
    FROM payment_transactions pt
    JOIN bills b ON b.id = pt.bill_id
    JOIN users u ON u.id = pt.user_id
    LEFT JOIN users reviewer ON reviewer.id = pt.reviewed_by
    ORDER BY pt.created_at DESC
  `);
  res.json(result.rows);
});

app.patch('/api/admin/bills/:billId', authenticateToken, requireRole('admin'), async (req, res) => {
  const billId = Number(req.params.billId);
  if (!Number.isInteger(billId) || billId <= 0) {
    return res.status(400).json({ error: 'Invalid bill identifier' });
  }
  const adjustment = Number(req.body.amountAdjustment || 0);
  const reason = cleanText(req.body.reason, 500);
  if (!Number.isFinite(adjustment) || adjustment < -1000000 || adjustment > 1000000) {
    return res.status(400).json({ error: 'Invalid bill adjustment amount' });
  }
  if (!reason) return res.status(400).json({ error: 'Adjustment reason is required' });
  const result = await pool.query(
    `UPDATE bills
     SET amount_adjustment = $1,
         adjustment_reason = $2,
         total_amount = GREATEST(0, total_amount - amount_adjustment + $1)
     WHERE id = $3 AND status IN ('unpaid','pending_payment','pending_admin_approval')
     RETURNING *`,
    [adjustment, reason, billId]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Adjustable bill not found' });
  await writeAudit(req.user.id, 'bill_adjusted', 'bill', billId, { adjustment, reason });
  res.json({ success: true, bill: result.rows[0] });
});

app.post('/api/admin/bills/:billId/cancel', authenticateToken, requireRole('admin'), async (req, res) => {
  const billId = Number(req.params.billId);
  if (!Number.isInteger(billId) || billId <= 0) {
    return res.status(400).json({ error: 'Invalid bill identifier' });
  }
  const reason = cleanText(req.body.reason, 500);
  if (!reason) return res.status(400).json({ error: 'Cancellation reason is required' });
  const result = await pool.query(
    `UPDATE bills SET status = 'cancelled', cancelled_at = NOW(), notes = $1
     WHERE id = $2 AND status IN ('unpaid','pending_payment','pending_admin_approval','rejected') RETURNING *`,
    [reason, billId]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Bill cannot be cancelled' });
  await writeAudit(req.user.id, 'bill_cancelled', 'bill', billId, { reason });
  res.json({ success: true, bill: result.rows[0] });
});

app.post('/api/admin/bill', authenticateToken, requireRole('admin', 'checker'), async (req, res) => {
  const { userId, currentReading, meterProofData } = req.body;
  const billingMonth = cleanText(req.body.billingMonth, 50);
  const dueDate = cleanText(req.body.dueDate, 10);
  if (meterProofData && !isValidImageDataUrl(meterProofData)) {
    return res.status(400).json({ error: 'Meter proof must be a valid JPEG or PNG image' });
  }
  const current = Number(currentReading);
  if (!Number.isFinite(current) || current < 0 || current > 99999999.99
    || Math.abs(current * 100 - Math.round(current * 100)) > 1e-8) {
    return res.status(400).json({ error: 'Invalid meter reading' });
  }
  if (!billingMonth || !dueDate) {
    return res.status(400).json({ error: 'Billing month and due date are required' });
  }
  if (!isValidDateOnly(dueDate)) {
    return res.status(400).json({ error: 'Invalid due date' });
  }
  if (!Number.isInteger(Number(userId)) || Number(userId) <= 0) {
    return res.status(400).json({ error: 'Invalid client account' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const meterResult = await client.query(
      `SELECT m.id,m.current_reading,u.role,u.status
       FROM meters m JOIN users u ON u.id=m.user_id
       WHERE m.user_id=$1 FOR UPDATE`,
      [userId]
    );
    if (!meterResult.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Client meter not found' });
    }
    const meter = meterResult.rows[0];
    if (meter.role !== 'client' || meter.status !== 'active') {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Target account is not active or is not a client' });
    }
    const previous = Number(meter.current_reading);
    if (current < previous) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Reading cannot be lower than the current meter index' });
    }
    const pendingReading = await client.query(
      "SELECT id FROM bills WHERE user_id=$1 AND status='pending_admin_approval' LIMIT 1",
      [userId]
    );
    if (pendingReading.rows.length) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Submit the next reading after the current reading is reviewed' });
    }
    const duplicate = await client.query(
      'SELECT id,status FROM meter_readings WHERE user_id=$1 AND billing_month=$2 FOR UPDATE',
      [userId, billingMonth]
    );
    const existingBill = await client.query(
      'SELECT id,status FROM bills WHERE user_id=$1 AND billing_month=$2 FOR UPDATE',
      [userId, billingMonth]
    );
    const retryRejectedReading = duplicate.rows.length === 1
      && duplicate.rows[0].status === 'rejected'
      && existingBill.rows.length === 1
      && existingBill.rows[0].status === 'rejected';
    if ((duplicate.rows.length || existingBill.rows.length) && !retryRejectedReading) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'A reading already exists for this billing cycle' });
    }
    const consumption = current - previous;
    const tariff = await client.query(
      'SELECT rate_per_m3, minimum_charge FROM tariffs WHERE is_active=TRUE ORDER BY effective_from DESC LIMIT 1'
    );
    const rate = Number(tariff.rows[0]?.rate_per_m3 ?? RATE_PER_M3);
    const minimum = Number(tariff.rows[0]?.minimum_charge ?? 0);
    const amount = Math.max(minimum, consumption * rate);
    if (!Number.isFinite(amount) || amount > 99999999.99) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Calculated bill amount exceeds the supported limit' });
    }
    await client.query(
      'UPDATE meters SET previous_reading=$1,current_reading=$2 WHERE user_id=$3',
      [previous, current, userId]
    );
    if (retryRejectedReading) {
      await client.query(
        `UPDATE meter_readings
         SET previous_reading=$1,current_reading=$2,consumption=$3,proof_data=$4,
             checker_id=$5,due_date=$6,status='pending'
         WHERE id=$7`,
        [previous, current, consumption, meterProofData || null, req.user.id, dueDate, duplicate.rows[0].id]
      );
    } else {
      await client.query(
        `INSERT INTO meter_readings
         (meter_id,user_id,previous_reading,current_reading,consumption,proof_data,checker_id,billing_month,due_date,status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending')`,
        [meter.id, userId, previous, current, consumption, meterProofData || null, req.user.id, billingMonth, dueDate]
      );
    }
    let result;
    if (retryRejectedReading) {
      result = await client.query(
        `UPDATE bills
         SET previous_reading=$1,current_reading=$2,consumption=$3,total_amount=$4,
             status='pending_admin_approval',due_date=$5,checker_id=$6,meter_proof_data=$7,
             rejection_reason=NULL,cancelled_at=NULL,notes=NULL
         WHERE id=$8 RETURNING *`,
        [previous, current, consumption, amount, dueDate, req.user.id, meterProofData || null, existingBill.rows[0].id]
      );
    } else {
      const billNumber = `BILL-${crypto.randomUUID()}`;
      result = await client.query(
        `INSERT INTO bills
         (bill_number,user_id,billing_month,previous_reading,current_reading,consumption,total_amount,status,due_date,checker_id,meter_proof_data)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'pending_admin_approval',$8,$9,$10) RETURNING *`,
        [billNumber, userId, billingMonth, previous, current, consumption, amount, dueDate, req.user.id, meterProofData || null]
      );
    }
    await client.query(
      'INSERT INTO audit_logs (actor_id,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5)',
      [req.user.id, 'meter_reading_posted', 'bill', String(result.rows[0].id), {
        userId, previous, current, consumption, amount
      }]
    );
    await client.query('COMMIT');
    res.status(201).json({ success: true, bill: result.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Meter reading submission failed' });
  } finally {
    client.release();
  }
});

app.get('/api/checker/history', authenticateToken, requireRole('checker'), async (req, res) => {
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number
    FROM bills b JOIN users u ON u.id = b.user_id
    WHERE b.checker_id = $1
    ORDER BY b.created_at DESC
  `, [req.user.id]);
  res.json(result.rows);
});

app.get('/api/admin/pending-payments', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number
    FROM bills b JOIN users u ON u.id = b.user_id
    WHERE b.status IN ('pending_admin_approval','pending_payment','pending_verification')
    ORDER BY b.created_at ASC
  `);
  res.json(result.rows);
});

app.post('/api/admin/verify-payment/:billId', authenticateToken, requireRole('admin'), async (req, res) => {
  const status = req.body.status;
  const billId = Number(req.params.billId);
  if (!Number.isInteger(billId) || billId <= 0) {
    return res.status(400).json({ error: 'Invalid bill identifier' });
  }
  const reason = cleanText(req.body.reason || 'Unspecified system validation failure', 500);
  if (status !== 'approved' && status !== 'rejected') {
    return res.status(400).json({ error: 'Status must be approved or rejected' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const bill = await client.query(
      'SELECT status,user_id,billing_month,previous_reading FROM bills WHERE id = $1 FOR UPDATE',
      [billId]
    );
    if (!bill.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Bill not found' });
    }

    const current = bill.rows[0].status;
    if (!['pending_admin_approval', 'pending_verification'].includes(current)) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Bill is no longer awaiting verification' });
    }
    let nextStatus;
    if (status === 'approved') {
      nextStatus = current === 'pending_admin_approval' ? 'pending_payment'
        : current === 'pending_verification' ? 'approved' : current;
      await client.query(
        'UPDATE bills SET status = $1, rejection_reason = NULL WHERE id = $2',
        [nextStatus, billId]
      );
      if (current === 'pending_admin_approval') {
        await client.query(
          "UPDATE meter_readings SET status='approved' WHERE user_id=$1 AND billing_month=$2",
          [bill.rows[0].user_id, bill.rows[0].billing_month]
        );
      }
      if (current === 'pending_verification') {
        await client.query(
          'UPDATE bills SET paid_at = NOW() WHERE id = $1',
          [billId]
        );
        await client.query(
          `UPDATE payment_transactions SET status = 'approved', reviewed_by = $1, reviewed_at = NOW()
           WHERE bill_id = $2 AND status = 'pending'`,
          [req.user.id, billId]
        );
      }
    } else {
      nextStatus = current === 'pending_verification' ? 'pending_payment'
        : current === 'pending_admin_approval' ? 'rejected'
        : 'rejected';
      await client.query(
        'UPDATE bills SET status = $1, rejection_reason = $2 WHERE id = $3',
        [nextStatus, reason, billId]
      );
      if (current === 'pending_admin_approval') {
        await client.query(
          "UPDATE meter_readings SET status='rejected' WHERE user_id=$1 AND billing_month=$2",
          [bill.rows[0].user_id, bill.rows[0].billing_month]
        );
        await client.query(
          `UPDATE meters SET previous_reading=$1,current_reading=$1 WHERE user_id=$2`,
          [bill.rows[0].previous_reading, bill.rows[0].user_id]
        );
      }
      await client.query(
        `UPDATE payment_transactions SET status = 'rejected', reviewed_by = $1, reviewed_at = NOW()
         WHERE bill_id = $2 AND status = 'pending'`,
        [req.user.id, billId]
      );
    }
    await client.query(
      'INSERT INTO audit_logs (actor_id,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5)',
      [req.user.id, 'bill_verification', 'bill', String(billId), {
        decision: status,
        previousStatus: current,
        nextStatus,
        reason: status === 'rejected' ? reason : null
      }]
    );
    await client.query('COMMIT');
    res.json({ success: true, status: nextStatus });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Verification failed' });
  } finally {
    client.release();
  }
});

app.get('/api/admin/history', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number
    FROM bills b JOIN users u ON u.id = b.user_id
    WHERE b.status IN ('approved','rejected','cancelled') ORDER BY b.created_at DESC
  `);
  res.json(result.rows);
});

app.get('/api/admin/report', authenticateToken, requireRole('admin'), async (req, res) => {
  const from = String(req.query.from || '').trim();
  const to = String(req.query.to || '').trim();
  if ((from && !isValidDateOnly(from)) || (to && !isValidDateOnly(to))) {
    return res.status(400).json({ error: 'Report dates must be valid calendar dates' });
  }
  if (from && to && from > to) {
    return res.status(400).json({ error: 'Report start date must not be after the end date' });
  }
  const conditions = [];
  const params = [];
  if (from) { params.push(from); conditions.push(`b.created_at >= $${params.length}::date`); }
  if (to) { params.push(to); conditions.push(`b.created_at < ($${params.length}::date + INTERVAL '1 day')`); }
  const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number
    FROM bills b JOIN users u ON u.id = b.user_id
    ${where}
    ORDER BY b.created_at DESC
  `, params);
  res.json({ bills: result.rows });
});

app.get('/api/admin/tariffs', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query('SELECT * FROM tariffs ORDER BY is_active DESC,name');
  res.json(result.rows);
});

app.put('/api/admin/tariffs/:tariffId', authenticateToken, requireRole('admin'), async (req, res) => {
  const tariffId = Number(req.params.tariffId);
  if (!Number.isInteger(tariffId) || tariffId <= 0) {
    return res.status(400).json({ error: 'Invalid tariff identifier' });
  }
  if (req.body.ratePerM3 == null || String(req.body.ratePerM3).trim() === '') {
    return res.status(400).json({ error: 'Tariff rate is required' });
  }
  const rate = Number(req.body.ratePerM3);
  const minimum = Number(req.body.minimumCharge ?? 0);
  if (!Number.isFinite(rate) || rate < 0 || rate > 99999999.99
    || !Number.isFinite(minimum) || minimum < 0 || minimum > 99999999.99) {
    return res.status(400).json({ error: 'Invalid tariff values' });
  }
  const result = await pool.query(
    `UPDATE tariffs SET rate_per_m3=$1,minimum_charge=$2,updated_at=NOW()
     WHERE id=$3 RETURNING *`,
    [rate, minimum, tariffId]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Tariff not found' });
  await writeAudit(req.user.id, 'tariff_updated', 'tariff', tariffId, { rate, minimum });
  res.json({ success: true, tariff: result.rows[0] });
});

app.get('/api/notifications', authenticateToken, async (req, res) => {
  const result = await pool.query(`
    SELECT n.*,
           CASE WHEN nr.notification_id IS NULL THEN FALSE ELSE TRUE END AS is_read
    FROM notifications n
    LEFT JOIN notification_reads nr
      ON nr.notification_id = n.id AND nr.user_id = $1
    WHERE (n.target_role = 'all' OR n.target_role = $2)
      AND (n.target_user_id IS NULL OR n.target_user_id = $1)
      AND (n.expires_at IS NULL OR n.expires_at >= NOW())
    ORDER BY n.created_at DESC
    LIMIT 100
  `, [req.user.id, req.user.role]);
  const unreadCount = result.rows.filter(row => !row.is_read).length;
  res.json({ notifications: result.rows, unreadCount });
});

app.patch('/api/notifications/:notificationId/read', authenticateToken, async (req, res) => {
  const notificationId = Number(req.params.notificationId);
  if (!Number.isInteger(notificationId) || notificationId <= 0) {
    return res.status(400).json({ error: 'Invalid notification identifier' });
  }
  await pool.query(`
    INSERT INTO notification_reads (notification_id, user_id)
    SELECT n.id, $1
    FROM notifications n
    WHERE n.id = $2
      AND (n.target_role = 'all' OR n.target_role = $3)
      AND (n.target_user_id IS NULL OR n.target_user_id = $1)
    ON CONFLICT (notification_id, user_id) DO UPDATE SET read_at = NOW()
  `, [req.user.id, notificationId, req.user.role]);
  res.json({ success: true });
});

app.patch('/api/notifications/read-all', authenticateToken, async (req, res) => {
  await pool.query(`
    INSERT INTO notification_reads (notification_id, user_id)
    SELECT n.id, $1
    FROM notifications n
    WHERE (n.target_role = 'all' OR n.target_role = $2)
      AND (n.target_user_id IS NULL OR n.target_user_id = $1)
    ON CONFLICT (notification_id, user_id) DO UPDATE SET read_at = NOW()
  `, [req.user.id, req.user.role]);
  res.json({ success: true });
});

app.get('/api/notices', authenticateToken, async (_req, res) => {
  const result = await pool.query(`
    SELECT * FROM service_notices
    WHERE is_active=TRUE
      AND starts_at <= NOW()
      AND (ends_at IS NULL OR ends_at >= NOW())
    ORDER BY created_at DESC
  `);
  res.json(result.rows);
});

app.post('/api/admin/notices', authenticateToken, requireRole('admin'), async (req, res) => {
  const title = cleanText(req.body.title, 150);
  const message = cleanText(req.body.message, 2000);
  const noticeType = ['announcement', 'maintenance', 'advisory'].includes(req.body.noticeType)
    ? req.body.noticeType : 'announcement';
  const targetRole = ['all', 'client', 'checker'].includes(req.body.targetRole)
    ? req.body.targetRole : 'all';
  const endsAt = req.body.endsAt ? String(req.body.endsAt) : null;
  if (!title || !message) return res.status(400).json({ error: 'Title and message are required' });
  if (endsAt && !Number.isFinite(Date.parse(endsAt))) {
    return res.status(400).json({ error: 'Invalid notice expiry date' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query(
      `INSERT INTO service_notices (title,message,notice_type,ends_at,created_by)
       VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [title, message, noticeType, endsAt, req.user.id]
    );
    await client.query(
      `INSERT INTO notifications
       (title,message,notification_type,target_role,expires_at,created_by)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [title, message, noticeType, targetRole, endsAt, req.user.id]
    );
    await client.query(
      'INSERT INTO audit_logs (actor_id,action,entity_type,entity_id,details) VALUES ($1,$2,$3,$4,$5)',
      [req.user.id, 'notice_created', 'notice', String(result.rows[0].id), { title, noticeType }]
    );
    await client.query('COMMIT');
    res.status(201).json({ success: true, notice: result.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    res.status(500).json({ error: 'Notice publication failed' });
  } finally {
    client.release();
  }
});

app.get('/api/admin/audit-log', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT al.*, u.name AS actor_name
    FROM audit_logs al LEFT JOIN users u ON u.id=al.actor_id
    ORDER BY al.created_at DESC LIMIT 500
  `);
  res.json(result.rows);
});

app.use((err, _req, res, _next) => {
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Uploaded file exceeds the 5 MB limit' });
  }
  if (err && err.message === 'Origin is not allowed') {
    return res.status(403).json({ error: 'Request origin is not allowed' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload is too large' });
  }
  if (err) {
    console.error('Unhandled request error:', err.message);
  }
  res.status(500).json({ error: 'Request could not be processed' });
});

initializeDatabase()
  .then(() => app.listen(PORT, () => console.log(`HydroFlow server listening on port ${PORT}`)))
  .catch(err => {
    console.error('Database initialization failed:', err.message);
    process.exit(1);
  });
