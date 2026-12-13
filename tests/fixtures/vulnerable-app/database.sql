-- Deliberately vulnerable Supabase / Postgres SQL fixture
ALTER TABLE customer_secrets DISABLE ROW LEVEL SECURITY;

CREATE POLICY allow_all_writes ON public.invoices FOR ALL USING (true);
