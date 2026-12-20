require('dotenv').config();

const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

async function resetAdminPassword() {
  if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URL is required');
  }

  const resetAll = process.argv.includes('--all');
  const accounts = [{
    email: process.env.ADMIN_EMAIL || 'admin@water.com',
    password: process.env.ADMIN_PASSWORD,
    role: 'admin'
  }];
  if (resetAll) {
    accounts.push({
      email: process.env.CHECKER_EMAIL || 'checker@water.com',
      password: process.env.CHECKER_PASSWORD,
      role: 'checker'
    });
  }
  if (accounts.some(account => !account.password)) {
    throw new Error('Set the password for each selected account in the environment before resetting it');
  }
  if (accounts.some(({ password }) => password.length < 12 || password.length > 128
    || !/[a-z]/.test(password) || !/[A-Z]/.test(password)
    || !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password))) {
    throw new Error('Each password must be 12-128 characters and include uppercase, lowercase, number, and symbol');
  }

  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    for (const account of accounts) {
      const passwordHash = await bcrypt.hash(account.password, 12);
      const result = await client.query(
        "UPDATE users SET password_hash = $1, role = $2, status = 'active' WHERE email = $3",
        [passwordHash, account.role, account.email]
      );

      if (result.rowCount === 0) {
        throw new Error(`Account not found: ${account.email}`);
      }

      console.log(`Password reset for ${account.email}`);
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
    await pool.end();
  }
}

resetAdminPassword().catch(error => {
  console.error(error.message);
  process.exit(1);
});
