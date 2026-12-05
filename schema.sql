-- PSG WORLD database schema for Supabase
-- Run this in Supabase SQL Editor before deploying the frontend.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default 'PSG Fan',
  role text not null default 'member' check (role in ('member','moderator','owner')),
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(title) between 3 and 180),
  body text not null check (char_length(body) between 1 and 10000),
  category text not null default 'نقاش جماهيري',
  created_at timestamptz not null default now()
);

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  post_id uuid not null references public.posts(id) on delete cascade,
  author_id uuid not null references public.profiles(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 3000),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.posts enable row level security;
alter table public.comments enable row level security;

create or replace function public.current_role()
returns text language sql stable security definer
set search_path = public
as $$ select role from public.profiles where id = auth.uid() $$;

create policy "profiles readable" on public.profiles for select using (true);
create policy "profile insert self member only" on public.profiles for insert
with check (id = auth.uid() and role = 'member');
create policy "profile update self display name only" on public.profiles for update
using (id = auth.uid() and role = 'member')
with check (id = auth.uid() and role = 'member');

create policy "posts readable" on public.posts for select using (true);
create policy "signed-in users create posts" on public.posts for insert
with check (auth.uid() = author_id and public.current_role() in ('member','moderator','owner'));
create policy "authors or moderators edit posts" on public.posts for update
using (auth.uid() = author_id or public.current_role() in ('moderator','owner'))
with check (auth.uid() = author_id or public.current_role() in ('moderator','owner'));
create policy "authors or moderators delete posts" on public.posts for delete
using (auth.uid() = author_id or public.current_role() in ('moderator','owner'));

create policy "comments readable" on public.comments for select using (true);
create policy "signed-in users comment" on public.comments for insert
with check (auth.uid() = author_id and public.current_role() in ('member','moderator','owner'));
create policy "authors or moderators delete comments" on public.comments for delete
using (auth.uid() = author_id or public.current_role() in ('moderator','owner'));

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id, display_name, role)
  values (new.id, coalesce(new.raw_user_meta_data->>'display_name','PSG Fan'), 'member');
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Owner bootstrap: after you create your account and confirm its email,
-- copy your own UUID from Authentication > Users, then run this command
-- with YOUR UUID substituted. Do not share your UUID publicly.
-- update public.profiles set role='owner' where id='YOUR-AUTH-USER-UUID';

-- Owner-only role management. The owner cannot be demoted by a moderator.
create or replace function public.set_member_role(target_user uuid, new_role text)
returns void language plpgsql security definer set search_path = public
as $$
begin
  if public.current_role() <> 'owner' then
    raise exception 'Only the owner can change roles';
  end if;
  if new_role not in ('member','moderator') then
    raise exception 'Invalid assignable role';
  end if;
  if target_user = auth.uid() then
    raise exception 'Owner cannot change own role';
  end if;
  update public.profiles set role = new_role where id = target_user;
end;
$$;
revoke all on function public.set_member_role(uuid,text) from public;
grant execute on function public.set_member_role(uuid,text) to authenticated;

-- Enable Realtime for new posts/comments if desired in Supabase dashboard.
