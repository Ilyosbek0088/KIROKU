-- =====================================================================
-- KIROKU — ALL-IN-ONE database setup (v4.1)
-- Supabase → SQL Editor → paste everything → Run.
--
-- * Safe to run on a fresh project AND on your existing one (idempotent).
-- * Never drops or empties your tables / data.
-- * Replaces the older KIROKU-LAB-MIGRATION / KIROKU-PROFILE-MIGRATION /
--   KIROKU-AUTH-RLS / KIROKU-V4-MIGRATION files — you only need this one.
-- * Only policies whose names start with "kiroku_" are (re)created here.
--   Your older policies are left alone; see the AUDIT query at the very end.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1) TABLES  (created only if missing; missing columns are added)
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  id             uuid primary key references auth.users(id) on delete cascade,
  username       text not null,
  display_name   text,
  role           text not null default 'member',
  avatar_url     text not null default '',
  bio            text not null default '',
  share_anime    boolean not null default true,
  share_tiers    boolean not null default true,
  share_trophies boolean not null default true,
  created_at     timestamptz not null default now()
);
alter table public.profiles add column if not exists display_name   text;
alter table public.profiles add column if not exists role           text    not null default 'member';
alter table public.profiles add column if not exists avatar_url     text    not null default '';
alter table public.profiles add column if not exists bio            text    not null default '';
alter table public.profiles add column if not exists share_anime    boolean not null default true;
alter table public.profiles add column if not exists share_tiers    boolean not null default true;
alter table public.profiles add column if not exists share_trophies boolean not null default true;
alter table public.profiles add column if not exists created_at     timestamptz not null default now();
create unique index if not exists kiroku_profiles_username_key on public.profiles (lower(username));

create table if not exists public.user_anime (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users(id) on delete cascade,
  catalog_id   text,
  title        text not null,
  search_title text,
  note         text not null default '',
  tag          text not null default '',
  image_url    text not null default '',
  favorite     boolean not null default false,
  status       text not null default 'plan_to_watch',
  rank         integer not null default 0,
  created_at   timestamptz not null default now()
);
alter table public.user_anime add column if not exists search_title text;
alter table public.user_anime add column if not exists note         text    not null default '';
alter table public.user_anime add column if not exists tag          text    not null default '';
alter table public.user_anime add column if not exists image_url    text    not null default '';
alter table public.user_anime add column if not exists favorite     boolean not null default false;
alter table public.user_anime add column if not exists status       text    not null default 'plan_to_watch';
alter table public.user_anime add column if not exists rank         integer not null default 0;
alter table public.user_anime add column if not exists eps          integer;
alter table public.user_anime add column if not exists created_at   timestamptz not null default now();

create table if not exists public.user_kiroku_data (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  tiers      jsonb not null default '{}'::jsonb,
  stats      jsonb not null default '{}'::jsonb,
  trophies   jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.user_kiroku_data add column if not exists tiers      jsonb not null default '{}'::jsonb;
alter table public.user_kiroku_data add column if not exists stats      jsonb not null default '{}'::jsonb;
alter table public.user_kiroku_data add column if not exists trophies   jsonb not null default '{}'::jsonb;
alter table public.user_kiroku_data add column if not exists updated_at timestamptz not null default now();

-- Size guards for NEW writes only (NOT VALID leaves existing rows untouched).
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'kiroku_profiles_avatar_size') then
    alter table public.profiles add constraint kiroku_profiles_avatar_size check (length(avatar_url) <= 120000) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'kiroku_profiles_bio_len') then
    alter table public.profiles add constraint kiroku_profiles_bio_len check (length(bio) <= 400) not valid;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 2) INDEXES  (own list, member list, "currently watching", lookups)
-- ---------------------------------------------------------------------
create index if not exists kiroku_user_anime_user_rank on public.user_anime (user_id, rank);
create index if not exists kiroku_user_anime_watching  on public.user_anime (status, created_at desc) where status = 'watching';

-- ---------------------------------------------------------------------
-- 3) HELPER: does this member share their anime list?  (SECURITY DEFINER avoids
--    RLS recursion between profiles <-> user_anime)
-- ---------------------------------------------------------------------
create or replace function public.kiroku_shares_anime(uid uuid)
returns boolean
language sql stable security definer
set search_path = public
as $$
  select coalesce((select p.share_anime from public.profiles p where p.id = uid), false)
$$;
revoke all on function public.kiroku_shares_anime(uuid) from public, anon;
grant execute on function public.kiroku_shares_anime(uuid) to authenticated;

-- ---------------------------------------------------------------------
-- 4) ROW LEVEL SECURITY
-- ---------------------------------------------------------------------
alter table public.profiles         enable row level security;
alter table public.user_anime       enable row level security;
alter table public.user_kiroku_data enable row level security;

-- profiles: every signed-in member can see profile rows (name, photo, bio, sharing switches) -> member pages.
drop policy if exists kiroku_profiles_read_members on public.profiles;
create policy kiroku_profiles_read_members on public.profiles
  for select to authenticated using (true);

drop policy if exists kiroku_profiles_insert_own on public.profiles;
create policy kiroku_profiles_insert_own on public.profiles
  for insert to authenticated with check (id = auth.uid());

drop policy if exists kiroku_profiles_update_own on public.profiles;
create policy kiroku_profiles_update_own on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- user_anime: your own rows, plus other members' rows ONLY while their "Anime ranking" switch is on.
drop policy if exists kiroku_anime_read on public.user_anime;
create policy kiroku_anime_read on public.user_anime
  for select to authenticated using (user_id = auth.uid() or public.kiroku_shares_anime(user_id));

drop policy if exists kiroku_anime_insert_own on public.user_anime;
create policy kiroku_anime_insert_own on public.user_anime
  for insert to authenticated with check (user_id = auth.uid());

drop policy if exists kiroku_anime_update_own on public.user_anime;
create policy kiroku_anime_update_own on public.user_anime
  for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists kiroku_anime_delete_own on public.user_anime;
create policy kiroku_anime_delete_own on public.user_anime
  for delete to authenticated using (user_id = auth.uid());

-- user_kiroku_data: strictly private. Others only see it through the masked view below.
drop policy if exists kiroku_data_own on public.user_kiroku_data;
create policy kiroku_data_own on public.user_kiroku_data
  for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- ---------------------------------------------------------------------
-- 5) PROFILE SAFETY: a member can never change their own role or username
--    through the API (the SQL editor / service role still can).
-- ---------------------------------------------------------------------
create or replace function public.kiroku_guard_profile()
returns trigger
language plpgsql security definer
set search_path = public
as $$
begin
  if auth.uid() is not null then          -- called by a signed-in app user, not by you in the SQL editor
    if tg_op = 'INSERT' then
      new.role := 'member';
    else
      new.role := old.role;
      new.username := old.username;
    end if;
  end if;
  return new;
end $$;

drop trigger if exists kiroku_guard_profile on public.profiles;
create trigger kiroku_guard_profile
  before insert or update on public.profiles
  for each row execute function public.kiroku_guard_profile();

-- Create the profile row automatically on sign-up — only if you don't already have a trigger doing that.
create or replace function public.kiroku_new_user()
returns trigger
language plpgsql security definer
set search_path = public
as $$
declare base text;
begin
  base := lower(regexp_replace(coalesce(new.raw_user_meta_data->>'username', split_part(coalesce(new.email,'member'), '@', 1)), '[^a-z0-9_]', '_', 'gi'));
  base := left(coalesce(nullif(base,''), 'member'), 28);
  insert into public.profiles (id, username, display_name)
  values (new.id, base, coalesce(new.raw_user_meta_data->>'display_name', base))
  on conflict do nothing;
  if not exists (select 1 from public.profiles where id = new.id) then      -- username was taken
    insert into public.profiles (id, username, display_name)
    values (new.id, left(base, 21) || '_' || left(replace(new.id::text, '-', ''), 6), coalesce(new.raw_user_meta_data->>'display_name', base))
    on conflict do nothing;
  end if;
  return new;
end $$;

do $$
begin
  if not exists (select 1 from pg_trigger where tgrelid = 'auth.users'::regclass and not tgisinternal) then
    create trigger kiroku_on_auth_user_created
      after insert on auth.users
      for each row execute function public.kiroku_new_user();
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 6) SHARING SWITCHES  (Profile → Visibility)
-- ---------------------------------------------------------------------
drop function if exists public.kiroku_set_sharing(boolean, boolean, boolean);
create function public.kiroku_set_sharing(share_anime boolean, share_tiers boolean, share_trophies boolean)
returns void
language plpgsql security definer
set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  update public.profiles p
     set share_anime    = coalesce(kiroku_set_sharing.share_anime, true),
         share_tiers    = coalesce(kiroku_set_sharing.share_tiers, true),
         share_trophies = coalesce(kiroku_set_sharing.share_trophies, true)
   where p.id = auth.uid();
end $$;
revoke all on function public.kiroku_set_sharing(boolean, boolean, boolean) from public, anon;
grant execute on function public.kiroku_set_sharing(boolean, boolean, boolean) to authenticated;

-- ---------------------------------------------------------------------
-- 7) PUBLIC LAB VIEW — character boards + achievements, masked by each member's switches
-- ---------------------------------------------------------------------
create or replace view public.kiroku_public_lab as
select p.id as user_id,
       case when p.share_tiers    then d.tiers    else null       end as tiers,
       case when p.share_trophies then d.trophies else '{}'::jsonb end as trophies,
       d.updated_at
from public.profiles p
left join public.user_kiroku_data d on d.user_id = p.id;

revoke all on public.kiroku_public_lab from public, anon;
grant select on public.kiroku_public_lab to authenticated;

-- ---------------------------------------------------------------------
-- 8) TABLE PRIVILEGES for the signed-in role (RLS above still applies)
-- ---------------------------------------------------------------------
grant select, insert, update          on public.profiles         to authenticated;
grant select, insert, update, delete  on public.user_anime       to authenticated;
grant select, insert, update, delete  on public.user_kiroku_data to authenticated;
revoke all on public.profiles, public.user_anime, public.user_kiroku_data from anon;

-- ---------------------------------------------------------------------
-- 9) REALTIME (live avatars, lists, achievements)
-- ---------------------------------------------------------------------
do $$
declare t text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach t in array array['profiles', 'user_anime', 'user_kiroku_data'] loop
      if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
        execute format('alter publication supabase_realtime add table public.%I', t);
      end if;
    end loop;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 10) CLOSE A LEAK found by the audit: an old policy let every member read EVERY list
--     (qual = true), which made the "Anime ranking" privacy switch useless.
--     Sharing is now enforced by kiroku_anime_read / "Members can read shared anime lists".
-- ---------------------------------------------------------------------
drop policy if exists "Friends can view all personal lists" on public.user_anime;

-- ---------------------------------------------------------------------
-- AUDIT — look at the result grid after running.
-- Every row for user_anime / user_kiroku_data must either start with "kiroku_" or be
-- limited to the owner. A policy with qual = true on those two tables would expose private data.
-- ---------------------------------------------------------------------
select tablename, policyname, cmd, roles, qual
from pg_policies
where schemaname = 'public' and tablename in ('profiles', 'user_anime', 'user_kiroku_data')
order by tablename, policyname;
