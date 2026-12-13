ALTER TABLE customer_secrets ENABLE ROW LEVEL SECURITY;

CREATE POLICY owner_select ON public.customer_secrets
  FOR SELECT
  USING (auth.uid() = user_id);
