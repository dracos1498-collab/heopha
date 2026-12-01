-- ===== 3D 선로관리 : 서버(Supabase) 한 번에 만들기 =====
-- Supabase › SQL Editor › New query 에 이 파일 전체를 붙여넣고 Run 한 번.
-- 경고 창이 뜨면 "Run this query" 를 누르세요. 여러 번 실행해도 괜찮아요.
-- 만들어지는 것: 선로 표 · 기별사진 표 · 사진 보관함 · 회원(관리자 승인) · 이도측정 결과 표
-- 권한: 보기는 누구나(주소를 아는 사람) · 고치기는 승인된 회원 · 선로 삭제는 관리자
-- ※ 맨 처음 가입한 사람이 자동으로 관리자가 돼요.

-- 1) 선로 표 (3D)
create table if not exists public.tower3d_lines (
  id text primary key,
  data jsonb not null,
  updated_by text,
  updated_at timestamptz not null default now()
);

-- 2) 기별사진 표
create table if not exists public.tower3d_photos (
  id text primary key,
  data jsonb not null,
  updated_at timestamptz not null default now()
);

-- 3) 고칠 때마다 수정 시각 갱신 (다른 사람 폰에 바로 반영되게)
create or replace function public.tower3d_touch() returns trigger
language plpgsql as $$ begin new.updated_at = now(); return new; end $$;
drop trigger if exists tower3d_lines_touch on public.tower3d_lines;
create trigger tower3d_lines_touch before update on public.tower3d_lines
  for each row execute function public.tower3d_touch();
drop trigger if exists tower3d_photos_touch on public.tower3d_photos;
create trigger tower3d_photos_touch before update on public.tower3d_photos
  for each row execute function public.tower3d_touch();
alter table public.tower3d_lines  enable row level security;
alter table public.tower3d_photos enable row level security;

-- 4) 사진 보관함
insert into storage.buckets (id, name, public) values ('tower-photos', 'tower-photos', false)
  on conflict (id) do nothing;

-- ===== 회원 · 관리자 승인 =====

-- 1) 회원 표
create table if not exists public.tower3d_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  login text unique not null,
  name text not null default '',
  approved boolean not null default false,
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.tower3d_members enable row level security;
grant select on public.tower3d_members to authenticated;

create or replace function public.tower3d_is_member() returns boolean
language sql stable security definer set search_path = public as
$$ select exists(select 1 from public.tower3d_members where user_id = auth.uid() and approved) $$;

create or replace function public.tower3d_is_admin() returns boolean
language sql stable security definer set search_path = public as
$$ select exists(select 1 from public.tower3d_members where user_id = auth.uid() and approved and is_admin) $$;

drop policy if exists "tower3d members read" on public.tower3d_members;
create policy "tower3d members read" on public.tower3d_members for select to authenticated
  using (user_id = auth.uid() or public.tower3d_is_admin());

-- 2) 가입 신청 (맨 처음 가입한 사람은 자동으로 관리자·승인)
create or replace function public.tower3d_register(p_login text, p_name text) returns public.tower3d_members
language plpgsql security definer set search_path = public as $$
declare r public.tower3d_members; first boolean;
begin
  if auth.uid() is null then raise exception '로그인이 필요해요'; end if;
  select not exists(select 1 from public.tower3d_members where is_admin) into first;
  insert into public.tower3d_members(user_id, login, name, approved, is_admin)
    values (auth.uid(), lower(p_login), coalesce(p_name, ''), first, first)
    on conflict (user_id) do update set name = case when excluded.name <> '' then excluded.name else tower3d_members.name end
    returning * into r;
  return r;
end $$;
grant execute on function public.tower3d_register(text, text) to authenticated;

-- 3) 관리자: 승인·승인 취소·관리자 지정
create or replace function public.tower3d_set_member(p_uid uuid, p_approved boolean, p_admin boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.tower3d_is_admin() then raise exception '관리자만 할 수 있어요'; end if;
  if p_uid = auth.uid() and (not p_admin or not p_approved) then raise exception '내 관리자 권한은 스스로 뺄 수 없어요'; end if;
  update public.tower3d_members set approved = p_approved, is_admin = (p_admin and p_approved) where user_id = p_uid;
end $$;
grant execute on function public.tower3d_set_member(uuid, boolean, boolean) to authenticated;

-- 4) 선로·사진 표: 보기는 누구나, 고치기는 승인된 회원만
drop policy if exists "tower3d open lines"  on public.tower3d_lines;
drop policy if exists "tower3d open photos" on public.tower3d_photos;
revoke insert, update, delete on public.tower3d_lines  from anon;
revoke insert, update, delete on public.tower3d_photos from anon;
grant select on public.tower3d_lines  to anon, authenticated;
grant select on public.tower3d_photos to anon, authenticated;
grant insert, update, delete on public.tower3d_lines  to authenticated;
grant insert, update, delete on public.tower3d_photos to authenticated;

drop policy if exists "tower3d read lines"   on public.tower3d_lines;
drop policy if exists "tower3d write lines"  on public.tower3d_lines;
drop policy if exists "tower3d read photos"  on public.tower3d_photos;
drop policy if exists "tower3d write photos" on public.tower3d_photos;
create policy "tower3d read lines"   on public.tower3d_lines  for select to anon, authenticated using (true);
create policy "tower3d write lines"  on public.tower3d_lines  for all to authenticated
  using (public.tower3d_is_member()) with check (public.tower3d_is_member());
create policy "tower3d read photos"  on public.tower3d_photos for select to anon, authenticated using (true);
create policy "tower3d write photos" on public.tower3d_photos for all to authenticated
  using (public.tower3d_is_member()) with check (public.tower3d_is_member());

-- 5) 사진 보관함: 보기는 누구나, 올리기·지우기는 승인된 회원만
drop policy if exists "tower3d open storage"   on storage.objects;
drop policy if exists "tower3d read storage"   on storage.objects;
drop policy if exists "tower3d insert storage" on storage.objects;
drop policy if exists "tower3d update storage" on storage.objects;
drop policy if exists "tower3d delete storage" on storage.objects;
create policy "tower3d read storage"   on storage.objects for select to anon, authenticated using (bucket_id = 'tower-photos');
create policy "tower3d insert storage" on storage.objects for insert to authenticated
  with check (bucket_id = 'tower-photos' and public.tower3d_is_member());
create policy "tower3d update storage" on storage.objects for update to authenticated
  using (bucket_id = 'tower-photos' and public.tower3d_is_member()) with check (bucket_id = 'tower-photos' and public.tower3d_is_member());
create policy "tower3d delete storage" on storage.objects for delete to authenticated
  using (bucket_id = 'tower-photos' and public.tower3d_is_member());

-- ===== 선로 삭제는 관리자만 =====
drop policy if exists "tower3d write lines"  on public.tower3d_lines;
drop policy if exists "tower3d insert lines" on public.tower3d_lines;
drop policy if exists "tower3d update lines" on public.tower3d_lines;
drop policy if exists "tower3d delete lines" on public.tower3d_lines;
create policy "tower3d insert lines" on public.tower3d_lines for insert to authenticated
  with check (public.tower3d_is_member());
create policy "tower3d update lines" on public.tower3d_lines for update to authenticated
  using (public.tower3d_is_member()) with check (public.tower3d_is_member());
create policy "tower3d delete lines" on public.tower3d_lines for delete to authenticated
  using (public.tower3d_is_admin());

-- ===== 이도측정 결과 표 (이도측정 앱 연동용 · 안 써도 그대로 두면 돼요) =====

create table if not exists public.tower3d_sag (
  id          bigserial primary key,
  client_key  text unique not null,              -- 앱이 만든 고유번호 (같은 측정이 두 번 올라가지 않게)
  line_id     text,                              -- 3D 기별관리 선로 id (목록에서 골랐을 때)
  line_name   text not null default '',
  kv          int,
  span_from   text,                              -- 경간 시작 철탑 번호 (예: 12)
  span_to     text,                              -- 경간 끝 철탑 번호 (예: 13)
  span_label  text not null default '',          -- 앱에 적힌 선로명/경간 그대로
  phase       text not null default '',
  sag         numeric not null,                  -- 경간 중앙 이도 (m)
  sag_err     numeric,
  span_len    numeric,
  dh          numeric,
  ratio       numeric,                           -- 이도/경간 (%)
  air_t       numeric,
  weather     text,
  conductor   text,
  spacer      int,
  survey      numeric,                           -- 측량기 이도 (비교용)
  worker      text,
  memo        text,
  mode        text,
  app_ver     text,
  measured_at timestamptz not null,
  data        jsonb,                             -- ①②③ 측정점 원본
  created_by  uuid default auth.uid() references auth.users(id) on delete set null,
  created_at  timestamptz not null default now()
);
create index if not exists tower3d_sag_line on public.tower3d_sag(line_id, measured_at desc);

alter table public.tower3d_sag enable row level security;
grant select on public.tower3d_sag to anon, authenticated;
grant insert, update, delete on public.tower3d_sag to authenticated;
grant usage, select on sequence public.tower3d_sag_id_seq to authenticated;

drop policy if exists "tower3d sag read"   on public.tower3d_sag;
drop policy if exists "tower3d sag insert" on public.tower3d_sag;
drop policy if exists "tower3d sag update" on public.tower3d_sag;
drop policy if exists "tower3d sag delete" on public.tower3d_sag;
create policy "tower3d sag read"   on public.tower3d_sag for select to anon, authenticated using (true);
create policy "tower3d sag insert" on public.tower3d_sag for insert to authenticated
  with check (public.tower3d_is_member() and created_by = auth.uid());
create policy "tower3d sag update" on public.tower3d_sag for update to authenticated
  using (public.tower3d_is_member() and (created_by = auth.uid() or public.tower3d_is_admin()))
  with check (public.tower3d_is_member());
create policy "tower3d sag delete" on public.tower3d_sag for delete to authenticated
  using (created_by = auth.uid() or public.tower3d_is_admin());
