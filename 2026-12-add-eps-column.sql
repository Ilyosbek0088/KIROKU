-- KIROKU: store episode count per list entry, so Season Recap can show real
-- "hours watched" instead of always estimating ~12 episodes per title.
-- Safe to run any time: additive only, no data loss, no RLS/grant changes needed
-- (grants on user_anime are table-level already).

alter table public.user_anime add column if not exists eps integer;

comment on column public.user_anime.eps is
  'Episode count, carried over from Explore when a title is added. Null for manually added titles.';
