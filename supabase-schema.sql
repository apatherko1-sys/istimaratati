-- استماراتي | مخطط قاعدة البيانات لـ Supabase
-- نفّذ الملف كاملاً من Supabase Dashboard > SQL Editor > New query.

create extension if not exists pgcrypto;

create table if not exists public.forms (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  title text not null check (char_length(title) between 1 and 120),
  description text not null default '',
  category text not null default 'عام',
  status text not null default 'مسودة' check (status in ('مسودة', 'نشطة', 'مغلقة')),
  fields jsonb not null default '[]'::jsonb,
  settings jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.responses (
  id uuid primary key default gen_random_uuid(),
  form_id uuid not null references public.forms(id) on delete cascade,
  answers jsonb not null default '{}'::jsonb,
  submitted_at timestamptz not null default now()
);

create index if not exists forms_owner_updated_idx
  on public.forms(owner_id, updated_at desc);
create index if not exists forms_public_status_idx
  on public.forms(status) where status = 'نشطة';
create index if not exists responses_form_date_idx
  on public.responses(form_id, submitted_at desc);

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

-- الاستمارات: المالك يستطيع إدارة استمارته، والجمهور يستطيع قراءة المنشور فقط.
drop policy if exists "forms_select_owner_or_published" on public.forms;
create policy "forms_select_owner_or_published"
on public.forms for select
to anon, authenticated
using (status = 'نشطة' or owner_id = auth.uid());

drop policy if exists "forms_insert_owner" on public.forms;
create policy "forms_insert_owner"
on public.forms for insert
to authenticated
with check (owner_id = auth.uid());

drop policy if exists "forms_update_owner" on public.forms;
create policy "forms_update_owner"
on public.forms for update
to authenticated
using (owner_id = auth.uid())
with check (owner_id = auth.uid());

drop policy if exists "forms_delete_owner" on public.forms;
create policy "forms_delete_owner"
on public.forms for delete
to authenticated
using (owner_id = auth.uid());

-- الردود: يمكن إرسال رد إلى استمارة منشورة فقط. لا يستطيع المشارك قراءة ردود الآخرين.
drop policy if exists "responses_public_insert_to_published_form" on public.responses;
create policy "responses_public_insert_to_published_form"
on public.responses for insert
to anon, authenticated
with check (
  exists (
    select 1 from public.forms f
    where f.id = form_id and f.status = 'نشطة'
  )
);

drop policy if exists "responses_owner_select" on public.responses;
create policy "responses_owner_select"
on public.responses for select
to authenticated
using (
  exists (
    select 1 from public.forms f
    where f.id = form_id and f.owner_id = auth.uid()
  )
);

drop policy if exists "responses_owner_delete" on public.responses;
create policy "responses_owner_delete"
on public.responses for delete
to authenticated
using (
  exists (
    select 1 from public.forms f
    where f.id = form_id and f.owner_id = auth.uid()
  )
);

-- صلاحيات الجدولين، مع بقاء التحكم الفعلي بسياسات RLS أعلاه.
grant select on public.forms to anon, authenticated;
grant insert, update, delete on public.forms to authenticated;
grant insert on public.responses to anon, authenticated;
grant select, delete on public.responses to authenticated;
