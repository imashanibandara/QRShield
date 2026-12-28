# Database Setup (Supabase PostgreSQL)

QRShield uses **Supabase PostgreSQL** as its database layer, connected exclusively from the Flask backend via `DATABASE_URL`.  
Authentication uses **Flask-Login** (not Supabase Auth), and the frontend **never** connects to Supabase directly.

## 1. Create a Supabase Project
1. Sign in at [supabase.com](https://supabase.com) and create a new project.
2. Save the database password somewhere safe (you will need it for `DATABASE_URL`).

## 2. Create the Tables & Enable RLS
1. Open your project in the Supabase Dashboard.
2. Go to **SQL Editor** → **New query**.
3. Copy and paste the full contents of [`schema.sql`](./schema.sql).
4. Click **Run**.
5. Go to **Table Editor** to confirm these 4 tables exist with the **RLS enabled** shield icon:
   - `users`
   - `scans`
   - `reports`
   - `verified_threats`

## 3. Get the Session Pooler `DATABASE_URL`
1. In the Supabase Dashboard, click **Connect** (or **Project Settings → Database**).
2. Select **Session pooler** (IPv4-compatible, port `5432`).
   - Do **not** use Transaction pooler (port `6543`) with Flask-SQLAlchemy unless prepared statements are disabled.
   - Do **not** use the anon/service API keys — Flask connects directly via PostgreSQL.
3. Copy the URI and replace `[YOUR-PASSWORD]` with your database password.
   - If your password has special characters (`@`, `#`, `:`, `/`, etc.), URL-encode them first.
4. Ensure `?sslmode=require` is at the end of the URL.
5. Paste it into `qrshield/.env` (copy from `.env.example`):
   ```env
   DATABASE_URL=postgresql://postgres.<project-ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require
   ```

## 4. Why RLS Has No Public Policies
Enabling Row Level Security on every table **without** adding any `CREATE POLICY` rules follows a **default-deny** model:
- Anyone with the Supabase project URL and public `anon` key gets zero rows from PostgREST.
- Your Flask backend connects through the PostgreSQL Session pooler using the database owner role, which is allowed to read/write tables after Flask checks login, ownership, and role.
