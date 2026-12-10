-- استماراتي | مخطط لوحة المدير والروابط العامة
-- نفّذ الملف كاملاً في Supabase > SQL Editor.
-- المشاركون لا يحتاجون إلى حسابات. لوحة الإدارة تستخدم Vercel API بمفتاح خادمي سري.

create extension if not exists pgcrypto;

create table if not exists public.forms (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users(id) on delete set null,
  title text not null check (char_length(title) between 1 and 120),
  description text not null default '',
  category text not null default 'عام',
  status text not null default 'مسودة' check (status in ('مسودة', 'نشطة', 'مغلقة')),
  fields jsonb not null default '[]'::jsonb,
  settings jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- توافق مع جدول الاستمارات القديم الذي كان يفرض مالكاً مسجلاً.
alter table public.forms alter column owner_id drop not null;

create table if not exists public.responses (
  id uuid primary key default gen_random_uuid(),
  form_id uuid not null references public.forms(id) on delete cascade,
  answers jsonb not null default '{}'::jsonb,
  submitted_at timestamptz not null default now()
);

-- بيانات دخول المدير: كلمة المرور لا تُحفظ كنص، بل كهاش مملّح من خادم Vercel.
create table if not exists public.admin_credentials (
  id integer primary key check (id = 1),
  username text not null unique,
  password_hash text not null,
  salt text not null,
  updated_at timestamptz not null default now()
);

create index if not exists forms_updated_idx on public.forms(updated_at desc);
create index if not exists forms_public_status_idx on public.forms(status) where status = 'نشطة';
create index if not exists responses_form_date_idx on public.responses(form_id, submitted_at desc);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists set_forms_updated_at on public.forms;
create trigger set_forms_updated_at
before update on public.forms
for each row execute function public.set_updated_at();

alter table public.forms enable row level security;
alter table public.responses enable row level security;
alter table public.admin_credentials enable row level security;

-- احذف كل السياسات القديمة لهذه الجداول حتى لا تبقى صلاحيات مالك/حساب سابقة.
do $$
declare p record;
begin
  for p in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('forms', 'responses', 'admin_credentials')
  loop
    execute format('drop policy if exists %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;
end;
$$;

-- الزائر يستطيع قراءة الاستمارات النشطة فقط.
create policy public_read_active_forms
on public.forms for select to anon
using (status = 'نشطة');

-- الزائر يستطيع إضافة رد إلى استمارة نشطة فقط، ولا يستطيع قراءة الردود أو تعديلها أو حذفها.
create policy public_insert_response_to_active_form
on public.responses for insert to anon
with check (
  exists (
    select 1 from public.forms f
    where f.id = form_id and f.status = 'نشطة'
  )
);

-- واجهة المشاركين العامة: SELECT على النشطة وINSERT للردود فقط.
grant usage on schema public to anon, service_role;
revoke all on public.forms from public, anon, authenticated;
revoke all on public.responses from public, anon, authenticated;
grant select on public.forms to anon;
grant insert on public.responses to anon;

-- جدول المدير غير متاح لأي دور يستخدمه المتصفح.
revoke all on public.admin_credentials from public, anon, authenticated;

-- وصول الإدارة يتم حصراً عبر مفتاح Supabase السري في خادم Vercel.
grant all on public.forms to service_role;
grant all on public.responses to service_role;
grant all on public.admin_credentials to service_role;
