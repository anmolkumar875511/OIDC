import { eq } from 'drizzle-orm';
import { db, pool } from '../db/index.js';
import { users } from '../db/schema.js';

const email = process.argv[2]?.toLowerCase();
if (!email) throw new Error('Pass the account email');
const rows = await db
    .update(users)
    .set({ role: 'admin' })
    .where(eq(users.email, email))
    .returning();
console.log(rows.length ? `${email} is now an admin` : 'No such account');
await pool.end();
