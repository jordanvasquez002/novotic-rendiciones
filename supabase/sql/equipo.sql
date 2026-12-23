BEGIN;

ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS manages_team boolean NOT NULL DEFAULT false;

UPDATE public.profiles SET manages_team = true WHERE role = 'admin';

-- Una persona desactivada pierde el acceso de inmediato
CREATE OR REPLACE FUNCTION public.usuario_activo() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS
$$ SELECT coalesce((SELECT p.active FROM public.profiles p WHERE p.id = auth.uid()), false) $$;

CREATE POLICY solo_activos ON public.renditions AS RESTRICTIVE FOR ALL TO authenticated
USING (public.usuario_activo()) WITH CHECK (public.usuario_activo());
CREATE POLICY solo_activos ON public.documents AS RESTRICTIVE FOR ALL TO authenticated
USING (public.usuario_activo()) WITH CHECK (public.usuario_activo());
CREATE POLICY solo_activos ON public.approvals AS RESTRICTIVE FOR ALL TO authenticated
USING (public.usuario_activo()) WITH CHECK (public.usuario_activo());

-- Nadie aprueba ni rechaza lo propio, ni cambia el dueño de una rendición
CREATE OR REPLACE FUNCTION public.proteger_rendicion() RETURNS trigger
LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
  IF auth.uid() IS NULL THEN RETURN NEW; END IF;
  IF NEW.user_id <> OLD.user_id OR NEW.company_id <> OLD.company_id THEN
    RAISE EXCEPTION 'No se puede cambiar el dueño de una rendición.';
  END IF;
  IF NEW.status IN ('approved', 'rejected') AND NEW.status <> OLD.status AND OLD.user_id = auth.uid() THEN
    RAISE EXCEPTION 'No puedes aprobar ni rechazar tu propia rendición.';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER proteger_rendicion BEFORE UPDATE ON public.renditions
FOR EACH ROW EXECUTE FUNCTION public.proteger_rendicion();

ALTER POLICY approvals_admin_create ON public.approvals
WITH CHECK (
  reviewer_id = auth.uid() AND EXISTS (
    SELECT 1 FROM public.renditions r
    WHERE r.id = approvals.rendition_id
      AND is_company_admin(r.company_id)
      AND r.status = 'submitted'
      AND r.user_id <> auth.uid()
  )
);

COMMIT;
