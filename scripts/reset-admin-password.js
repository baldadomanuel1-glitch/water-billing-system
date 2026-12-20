require('dotenv').config();

const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { Pool } = require('pg');

async function resetAdminPassword() {
  if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required');
  }

  const accounts = [
    {
      email: process.env.ADMIN_EMAIL || 'admin@water.com',
      password: process.env.ADMIN_PASSWORD || crypto.randomBytes(24).toString('base64url'),
      role: 'admin'
    },
    {
      email: process.env.CHECKER_EMAIL || 'checker@water.com',
      password: process.env.CHECKER_PASSWORD || crypto.randomBytes(24).toString('base64url'),
      role: 'checker'
    }
  ];
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });

  try {
    for (const account of accounts) {
      const passwordHash = await bcrypt.hash(account.password, 12);
      const result = await pool.query(
        'UPDATE users SET password_hash = $1, role = $2 WHERE email = $3',
        [passwordHash, account.role, account.email]
      );

      if (result.rowCount === 0) {
        throw new Error(`Account not found: ${account.email}`);
      }

      console.log(`Password reset for ${account.email}`);
    }
  } finally {
    await pool.end();
  }
}

resetAdminPassword().catch(error => {
  console.error(error.message);
  process.exit(1);
});
