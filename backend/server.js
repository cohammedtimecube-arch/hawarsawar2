
-- HAWARSAWAR v2.5.0
-- Secure administrator bootstrap and role management.
-- Public Cell Broadcast remains disabled.

CREATE TABLE IF NOT EXISTS public.hawarsawar_admin_bootstrap_state (
    singleton boolean PRIMARY KEY DEFAULT true
        CHECK (singleton = true),
    completed_at timestamptz,
    completed_by uuid REFERENCES auth.users(id)
);

INSERT INTO public.hawarsawar_admin_bootstrap_state
    (singleton)
VALUES (true)
ON CONFLICT (singleton) DO NOTHING;

ALTER TABLE public.hawarsawar_admin_bootstrap_state
    ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.hawarsawar_admin_bootstrap_state
    FROM PUBLIC, anon, authenticated;

GRANT ALL ON public.hawarsawar_admin_bootstrap_state
    TO service_role;


-- One-time initial administrator setup.
-- Backend must independently verify the adult's login
-- and private allowlist before calling this function.

CREATE OR REPLACE FUNCTION public.hawarsawar_admin_bootstrap(
    p_actor uuid,
    p_target uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_completed timestamptz;
BEGIN
    IF p_actor IS NULL OR p_target IS NULL
       OR p_actor <> p_target THEN
        RAISE EXCEPTION 'Invalid bootstrap identity';
    END IF;

    SELECT completed_at
    INTO v_completed
    FROM public.hawarsawar_admin_bootstrap_state
    WHERE singleton = true
    FOR UPDATE;

    IF v_completed IS NOT NULL THEN
        RAISE EXCEPTION 'Administrator bootstrap already completed';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM public.hawarsawar_roles
        WHERE role = 'admin'
    ) THEN
        RAISE EXCEPTION 'An administrator already exists';
    END IF;

    INSERT INTO public.hawarsawar_roles
        (user_id, role, assigned_by)
    VALUES
        (p_target, 'admin', p_actor);

    INSERT INTO public.hawarsawar_role_audit
        (actor_user_id, target_user_id, role, action)
    VALUES
        (p_actor, p_target, 'admin', 'approved');

    UPDATE public.hawarsawar_admin_bootstrap_state
    SET completed_at = pg_catalog.now(),
        completed_by = p_actor
    WHERE singleton = true;
END;
$$;


-- Ordinary administrator-controlled role changes.

CREATE OR REPLACE FUNCTION public.hawarsawar_admin_change_role(
    p_actor uuid,
    p_target uuid,
    p_role text,
    p_action text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_admin_count integer;
BEGIN
    IF p_actor IS NULL OR p_target IS NULL
       OR p_actor = p_target THEN
        RAISE EXCEPTION 'Invalid or self-directed role change';
    END IF;

    IF p_role NOT IN (
        'admin',
        'operations',
        'government_review',
        'carrier_review'
    ) THEN
        RAISE EXCEPTION 'Role not permitted';
    END IF;

    IF p_action NOT IN ('approved', 'revoked') THEN
        RAISE EXCEPTION 'Action not permitted';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.hawarsawar_roles
        WHERE user_id = p_actor
          AND role = 'admin'
          AND assigned_by IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Administrator permission required';
    END IF;

    -- Prevent concurrent changes from bypassing last-admin checks.
    PERFORM pg_catalog.pg_advisory_xact_lock(725019);

    IF p_action = 'approved' THEN
        INSERT INTO public.hawarsawar_roles
            (user_id, role, assigned_by)
        VALUES
            (p_target, p_role, p_actor);

    ELSE
        IF p_role = 'admin' THEN
            SELECT pg_catalog.count(*)
            INTO v_admin_count
            FROM public.hawarsawar_roles
            WHERE role = 'admin'
              AND assigned_by IS NOT NULL;

            IF v_admin_count <= 1 THEN
                RAISE EXCEPTION 'Cannot revoke the last administrator';
            END IF;
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM public.hawarsawar_roles
            WHERE user_id = p_target
              AND role = p_role
        ) THEN
            RAISE EXCEPTION 'Role assignment not found';
        END IF;
    END IF;

    INSERT INTO public.hawarsawar_role_audit
        (actor_user_id, target_user_id, role, action)
    VALUES
        (p_actor, p_target, p_role, p_action);

    IF p_action = 'revoked' THEN
        DELETE FROM public.hawarsawar_roles
        WHERE user_id = p_target
          AND role = p_role;
    END IF;
END;
$$;


-- Only the backend service role may execute these functions.

REVOKE ALL ON FUNCTION
    public.hawarsawar_admin_bootstrap(uuid, uuid)
    FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION
    public.hawarsawar_admin_change_role(uuid, uuid, text, text)
    FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION
    public.hawarsawar_admin_bootstrap(uuid, uuid)
    TO service_role;

GRANT EXECUTE ON FUNCTION
    public.hawarsawar_admin_change_role(uuid, uuid, text, text)
    TO service_role;
