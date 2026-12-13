-- Ejecutar en Supabase > SQL Editor.
-- La API del servidor usa la service role key únicamente en Render.
create table if not exists public.app_state (
  id integer primary key check (id = 1),
  state jsonb not null,
  updated_at timestamptz not null default now()
);

alter table public.app_state enable row level security;

-- No se crean políticas públicas: el servidor accede usando SUPABASE_SERVICE_ROLE_KEY.
