require('dotenv').config();

const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(__dirname, { index: 'index.html' }));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

const JWT_SECRET = process.env.JWT_SECRET || 'change-this-development-secret';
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
    cb(null, /^image\/(jpeg|png|jpg)$/.test(file.mimetype));
  }
});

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
    INSERT INTO privacy_terms (section_key, title, content) VALUES
      ('privacy_policy', 'Privacy Policy', 'HydroFlow collects account, meter-reading, billing, and payment-verification information for utility account administration and service processing.'),
      ('data_protection', 'Data Protection', 'Keep login credentials confidential. Uploaded payment proofs and meter images should contain only information required for verification.'),
      ('terms_of_use', 'Terms of Use', 'Users must provide accurate reading and payment information. Billing records remain subject to administrator verification.')
    ON CONFLICT (section_key) DO NOTHING
  `);

  const adminEmail = process.env.ADMIN_EMAIL || 'admin@water.com';
  const adminPassword = process.env.ADMIN_PASSWORD || 'admin';
  const existing = await pool.query('SELECT id FROM users WHERE email = $1', [adminEmail]);
  if (existing.rows.length === 0) {
    const hash = await bcrypt.hash(adminPassword, 12);
    await pool.query(
      `INSERT INTO users (account_number, name, email, password_hash, role)
       VALUES ($1, $2, $3, $4, 'admin')`,
      ['ADMIN001', 'Default Administrator', adminEmail, hash]
    );
  }
}

function authenticateToken(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Access token required' });
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired session token' });
    req.user = user;
    next();
  });
}

function requireRole(...roles) {
  return (req, res, next) => roles.includes(req.user.role)
    ? next()
    : res.status(403).json({ error: 'Access denied' });
}

app.get('/api/health', (_req, res) => res.json({ ok: true, database: 'postgresql' }));

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Invalid email or password' });
    const user = result.rows[0];
    if (!(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '2h' });
    res.json({ token, role: user.role, name: user.name, account_number: user.account_number });
  } catch (err) {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!name || !email || password.length < 8) {
      return res.status(400).json({ error: 'Name, valid email, and a password of at least 8 characters are required' });
    }
    const existing = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existing.rows.length) return res.status(409).json({ error: 'This email is already registered' });

    const accountNumber = `HF-${Math.floor(100000 + Math.random() * 900000)}`;
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (account_number, name, email, password_hash, role)
       VALUES ($1, $2, $3, $4, 'client') RETURNING id, account_number, name, role`,
      [accountNumber, name, email, passwordHash]
    );
    const user = result.rows[0];
    await pool.query(
      'INSERT INTO meters (user_id, previous_reading, current_reading) VALUES ($1, 0, 0)',
      [user.id]
    );
    const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '2h' });
    res.status(201).json({ token, role: user.role, name: user.name, account_number: user.account_number });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.get('/api/profile', authenticateToken, async (req, res) => {
  const result = await pool.query(
    'SELECT id, account_number, name, email, role, created_at FROM users WHERE id = $1',
    [req.user.id]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Profile not found' });
  res.json({ user: result.rows[0] });
});

app.put('/api/profile', authenticateToken, async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!name || !email) return res.status(400).json({ error: 'Name and email are required' });
  if (password && password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });

  let result;
  if (password) {
    const hash = await bcrypt.hash(password, 12);
    result = await pool.query(
      'UPDATE users SET name = $1, email = $2, password_hash = $3 WHERE id = $4 RETURNING id, account_number, name, email, role',
      [name, email, hash, req.user.id]
    );
  } else {
    result = await pool.query(
      'UPDATE users SET name = $1, email = $2 WHERE id = $3 RETURNING id, account_number, name, email, role',
      [name, email, req.user.id]
    );
  }
  if (!result.rows.length) return res.status(404).json({ error: 'Profile not found' });
  res.json({ user: result.rows[0] });
});

app.get('/api/privacy-terms', async (_req, res) => {
  const result = await pool.query(
    'SELECT section_key, title, content, updated_at FROM privacy_terms WHERE is_active = TRUE ORDER BY id'
  );
  res.json({ terms: result.rows });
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
  if (!req.file) return res.status(400).json({ error: 'Payment proof image is required' });
  const proofData = `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
  const result = await pool.query(
    `UPDATE bills SET status = 'pending_verification', proof_data = $1,
     depositor_name = $2, payment_method = $3, account_details = $4, rejection_reason = NULL
     WHERE id = $5 AND user_id = $6 AND status = 'unpaid'
     RETURNING id`,
    [proofData, req.body.depositorName || req.user.name, req.body.paymentMethod || '', req.body.accountDetails || '', req.params.billId, req.user.id]
  );
  if (!result.rows.length) return res.status(404).json({ error: 'Unpaid bill not found' });
  res.json({ success: true });
});

app.get('/api/admin/metrics', authenticateToken, requireRole('admin'), async (_req, res) => {
  const revenue = await pool.query("SELECT COALESCE(SUM(total_amount),0) AS total FROM bills WHERE status = 'approved'");
  const unpaid = await pool.query("SELECT COUNT(*) AS count FROM bills WHERE status IN ('unpaid','pending_payment','pending_verification','pending_admin_approval')");
  const users = await pool.query("SELECT COUNT(*) AS count FROM users WHERE role = 'client'");
  res.json({
    totalRevenue: Number(revenue.rows[0].total),
    unpaidBillsCount: Number(unpaid.rows[0].count),
    totalActiveClients: Number(users.rows[0].count),
    rateStructure: RATE_PER_M3
  });
});

app.get('/api/admin/clients', authenticateToken, requireRole('admin', 'checker'), async (_req, res) => {
  const result = await pool.query(`
    SELECT u.id, u.account_number, u.name, u.email, u.role,
           m.previous_reading, m.current_reading
    FROM users u LEFT JOIN meters m ON u.id = m.user_id
    WHERE u.role = 'client' ORDER BY u.name
  `);
  res.json(result.rows);
});

app.post('/api/admin/bill', authenticateToken, requireRole('admin', 'checker'), async (req, res) => {
  const { userId, currentReading, billingMonth, dueDate } = req.body;
  const meterResult = await pool.query('SELECT current_reading FROM meters WHERE user_id = $1', [userId]);
  if (!meterResult.rows.length) return res.status(404).json({ error: 'Client meter not found' });
  const previous = Number(meterResult.rows[0].current_reading);
  const current = Number(currentReading);
  if (!Number.isFinite(current) || current < previous) return res.status(400).json({ error: 'Reading cannot be lower than the current meter index' });
  const consumption = current - previous;
  const amount = consumption * RATE_PER_M3;
  await pool.query(
    'UPDATE meters SET previous_reading = $1, current_reading = $2 WHERE user_id = $3',
    [previous, current, userId]
  );
  const billNumber = `BILL-${Date.now()}`;
  const result = await pool.query(
    `INSERT INTO bills
      (bill_number,user_id,billing_month,previous_reading,current_reading,consumption,total_amount,status,due_date,checker_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,'pending_admin_approval',$8,$9) RETURNING *`,
    [billNumber, userId, billingMonth, previous, current, consumption, amount, dueDate, req.user.id]
  );
  res.status(201).json({ success: true, bill: result.rows[0] });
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
  const bill = await pool.query('SELECT status FROM bills WHERE id = $1', [req.params.billId]);
  if (!bill.rows.length) return res.status(404).json({ error: 'Bill not found' });
  const status = req.body.status;
  const reason = String(req.body.reason || 'Unspecified system validation failure');
  let result;
  if (status === 'approved') {
    const current = bill.rows[0].status;
    const nextStatus = current === 'pending_admin_approval' ? 'pending_payment'
      : current === 'pending_verification' ? 'approved' : current;
    result = await pool.query(
      'UPDATE bills SET status = $1, rejection_reason = NULL WHERE id = $2 RETURNING id',
      [nextStatus, req.params.billId]
    );
  } else if (status === 'rejected') {
    result = await pool.query(
      'UPDATE bills SET status = $1, rejection_reason = $2 WHERE id = $3 RETURNING id',
      ['rejected', reason, req.params.billId]
    );
  } else {
    return res.status(400).json({ error: 'Status must be approved or rejected' });
  }
  if (!result.rows.length) return res.status(404).json({ error: 'Bill not found' });
  res.json({ success: true });
});

app.get('/api/admin/history', authenticateToken, requireRole('admin'), async (_req, res) => {
  const result = await pool.query(`
    SELECT b.*, u.name, u.account_number
    FROM bills b JOIN users u ON u.id = b.user_id
    WHERE b.status IN ('approved','rejected') ORDER BY b.created_at DESC
  `);
  res.json(result.rows);
});

initializeDatabase()
  .then(() => app.listen(PORT, () => console.log(`HydroFlow server listening on port ${PORT}`)))
  .catch(err => {
    console.error('Database initialization failed:', err.message);
    process.exit(1);
  });
