-- Dependency forecast: cloud save with private forecasts and sharing by email.
-- Run once in the Supabase dashboard: SQL Editor -> New query -> paste -> Run.
-- Safe to run again: it only creates what is missing and replaces functions and policies.

create extension if not exists pgcrypto;

-- ---------- tables ----------

create table if not exists public.forecasts (
  id          uuid primary key default gen_random_uuid(),
  owner       uuid not null default auth.uid() references auth.users(id) on delete cascade,
  owner_email text,
  name        text not null check (char_length(name) between 1 and 200),
  data        jsonb not null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists forecasts_owner_idx on public.forecasts(owner);

create table if not exists public.forecast_shares (
  forecast_id uuid not null references public.forecasts(id) on delete cascade,
  email       text not null check (email = lower(email) and position('@' in email) > 1),
  can_edit    boolean not null default true,
  created_at  timestamptz not null default now(),
  primary key (forecast_id, email)
);
create index if not exists forecast_shares_email_idx on public.forecast_shares(email);

-- ---------- helpers ----------

create or replace function public.my_email() returns text
language sql stable set search_path = public as $$
  select lower(coalesce(auth.jwt() ->> 'email', ''))
$$;

-- security definer so the policies below can look at the other table without recursing
create or replace function public.owns_forecast(fid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.forecasts f where f.id = fid and f.owner = auth.uid())
$$;

create or replace function public.can_read_forecast(fid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.owns_forecast(fid)
      or exists (select 1 from public.forecast_shares s
                 where s.forecast_id = fid and s.email = public.my_email() and public.my_email() <> '')
$$;

create or replace function public.can_edit_forecast(fid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.owns_forecast(fid)
      or exists (select 1 from public.forecast_shares s
                 where s.forecast_id = fid and s.can_edit
                   and s.email = public.my_email() and public.my_email() <> '')
$$;

-- owner, owner_email and created_at are set by the server and cannot be changed by clients;
-- updated_at moves on every write, which the app uses to detect concurrent edits
create or replace function public.forecast_stamp() returns trigger
language plpgsql set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    new.owner := auth.uid();
    new.owner_email := public.my_email();
    new.created_at := now();
  else
    new.owner := old.owner;
    new.owner_email := old.owner_email;
    new.created_at := old.created_at;
  end if;
  new.updated_at := clock_timestamp();
  return new;
end $$;

drop trigger if exists forecasts_stamp on public.forecasts;
create trigger forecasts_stamp before insert or update on public.forecasts
  for each row execute function public.forecast_stamp();

create or replace function public.share_normalise() returns trigger
language plpgsql set search_path = public as $$
begin
  new.email := lower(trim(new.email));
  return new;
end $$;

drop trigger if exists forecast_shares_normalise on public.forecast_shares;
create trigger forecast_shares_normalise before insert or update on public.forecast_shares
  for each row execute function public.share_normalise();

-- ---------- row-level security ----------

alter table public.forecasts enable row level security;
alter table public.forecast_shares enable row level security;

revoke all on public.forecasts, public.forecast_shares from anon;
grant select, insert, update, delete on public.forecasts, public.forecast_shares to authenticated;

drop policy if exists "read own or shared" on public.forecasts;
create policy "read own or shared" on public.forecasts for select to authenticated
  using (owner = auth.uid() or public.can_read_forecast(id));

drop policy if exists "create own" on public.forecasts;
create policy "create own" on public.forecasts for insert to authenticated
  with check (owner = auth.uid());

drop policy if exists "edit own or shared for editing" on public.forecasts;
create policy "edit own or shared for editing" on public.forecasts for update to authenticated
  using (public.can_edit_forecast(id)) with check (public.can_edit_forecast(id));

drop policy if exists "delete own" on public.forecasts;
create policy "delete own" on public.forecasts for delete to authenticated
  using (owner = auth.uid());

drop policy if exists "owner or recipient reads" on public.forecast_shares;
create policy "owner or recipient reads" on public.forecast_shares for select to authenticated
  using (public.owns_forecast(forecast_id) or email = public.my_email());

drop policy if exists "owner shares" on public.forecast_shares;
create policy "owner shares" on public.forecast_shares for insert to authenticated
  with check (public.owns_forecast(forecast_id));

drop policy if exists "owner changes shares" on public.forecast_shares;
create policy "owner changes shares" on public.forecast_shares for update to authenticated
  using (public.owns_forecast(forecast_id)) with check (public.owns_forecast(forecast_id));

drop policy if exists "owner or recipient removes" on public.forecast_shares;
create policy "owner or recipient removes" on public.forecast_shares for delete to authenticated
  using (public.owns_forecast(forecast_id) or email = public.my_email());
