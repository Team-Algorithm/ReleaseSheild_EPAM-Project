import { Pool } from 'pg';
import { env } from '../config/env.js';

const requiresSsl =
  env.DATABASE_URL.includes('supabase.co') ||
  env.DATABASE_URL.includes('sslmode=require') ||
  env.NODE_ENV === 'production';

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  ssl: requiresSsl ? { rejectUnauthorized: false } : undefined,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000,
});

export async function checkDbConnection(): Promise<boolean> {
  try {
    await pool.query('SELECT 1');
    return true;
  } catch {
    return false;
  }
}
