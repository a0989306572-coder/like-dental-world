
create table forum_private.privacy_requests(
 id uuid primary key default gen_random_uuid(),user_id uuid not null references auth.users(id) on delete cascade,
 body text not null check(char_length(body) between 5 and 2000),created_at timestamptz not null default now(),
 resolved boolean not null default false,review_note text not null default '',reviewed_by uuid references auth.users(id)
);
alter table forum_private.privacy_requests enable row level security;revoke all on forum_private.privacy_requests from public,anon,authenticated;

create table forum_private.identity_config (
 id boolean primary key default true check(id), operator_name text not null default '', contact_email text not null default '',
 storage_region text not null default '', uploads_enabled boolean not null default false,
 policy_version text not null default '2026-12-01.1'
);
insert into forum_private.identity_config(id) values(true);
alter table forum_private.identity_config enable row level security;
revoke all on forum_private.identity_config from public,anon,authenticated;
create table forum_private.legal_acceptances(
 user_id uuid not null references auth.users(id) on delete cascade, kind text not null check(kind in ('account','credential')),
 version text not null, accepted_at timestamptz not null default now(), primary key(user_id,kind,version)
);
alter table forum_private.legal_acceptances enable row level security;
revoke all on forum_private.legal_acceptances from public,anon,authenticated;
create table forum_private.identity_applications(
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 real_name text not null check(char_length(real_name) between 1 and 80), workplace text not null check(char_length(workplace) between 1 and 160),
 occupation text not null check(char_length(occupation) between 1 and 60), document_paths text[] not null default '{}',
 status text not null default 'pending' check(status in ('pending','approved','rejected','withdrawn')),
 submitted_at timestamptz not null default now(), reviewed_at timestamptz, reviewed_by uuid references auth.users(id),
 review_note text not null default '', consent_version text not null
);
create unique index one_pending_identity_application on forum_private.identity_applications(user_id) where status='pending';
alter table forum_private.identity_applications enable row level security;
revoke all on forum_private.identity_applications from public,anon,authenticated;
create table forum_private.comment_reports(
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 comment_id uuid not null references public.comments(id) on delete cascade, reason text not null check(char_length(reason) between 5 and 1000),
 resolved boolean not null default false, created_at timestamptz not null default now(), reviewed_by uuid references auth.users(id),
 unique(user_id,comment_id)
);
alter table forum_private.comment_reports enable row level security;
revoke all on forum_private.comment_reports from public,anon,authenticated;
alter table public.comments add column if not exists hidden_at timestamptz;
-- Restricted mutations use this existing central access predicate.
create or replace function forum_private.access_level() returns integer language sql stable security definer set search_path='' as $$
 select coalesce((select case when m.staff_role='admin' then 4 when m.staff_role='moderator' then 3
 when p.verification_status='approved' then case when m.advanced then 2 else 1 end else 0 end
 from auth.users u join public.profiles p on p.id=u.id left join public.forum_memberships m on m.user_id=u.id
 where u.id=auth.uid() and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false)
 and (u.banned_until is null or u.banned_until<=now())),0)
$$;
create or replace function forum_private.registered_reader() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from auth.users u where u.id=auth.uid() and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=now()))
$$;
revoke all on function forum_private.registered_reader() from public,anon;
grant execute on function forum_private.registered_reader() to authenticated;
-- Freeze identity verdicts, EXP and levels against direct member updates.
revoke update on public.profiles from public,anon,authenticated;
grant update(display_name,avatar_url,occupation,city,district,bio) on public.profiles to authenticated;
-- Resolve the requested administrators once, then authorize by their immutable account IDs.
do $$begin
 if (select count(*) from public.profiles where display_name in ('阿冬(測試1.0)','Greyson'))<>2 then raise exception '管理員帳號不唯一';end if;
 insert into public.forum_memberships(user_id,staff_role)
 select id,'admin' from public.profiles where display_name in ('阿冬(測試1.0)','Greyson')
 on conflict(user_id) do update set staff_role='admin';
end $$;
-- Visitors receive excerpts through a dedicated endpoint, never full table bodies.
drop policy if exists "公開閱讀文章" on public.posts;
create policy "會員閱讀文章" on public.posts for select to authenticated using(hidden_at is null and (select forum_private.registered_reader()));
drop policy if exists "公開閱讀留言" on public.comments;
create policy "會員閱讀留言" on public.comments for select to authenticated using(hidden_at is null and (select forum_private.registered_reader())
 and exists(select 1 from public.posts p where p.id=comments.post_id and p.hidden_at is null));
create policy "管理員閱讀下架留言" on public.comments for select to authenticated using((select forum_private.access_level())>=3);
-- Also restrict editor policies from returning hidden content to its author.
alter policy "會員修改自己的留言" on public.comments using(user_id=auth.uid() and hidden_at is null and (select forum_private.access_level())>=1)
 with check(user_id=auth.uid() and hidden_at is null and (select forum_private.access_level())>=1);
create or replace function forum_private.guest_feed() returns jsonb language sql stable security definer set search_path='' as $$
 select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'user_id',p.user_id,'title',p.title,'body',left(p.body,100),
 'board',p.board,'created_at',p.created_at,'image_paths',p.image_paths[1:1]) order by p.created_at desc,p.id desc),'[]'::jsonb)
 from(select * from public.posts where hidden_at is null order by created_at desc,id desc limit 100)p
$$;
revoke all on function forum_private.guest_feed() from public;
grant execute on function forum_private.guest_feed() to anon,authenticated;
create or replace function public.forum_guest_feed() returns jsonb language sql security invoker set search_path='' as $$select forum_private.guest_feed()$$;
revoke all on function public.forum_guest_feed() from public;grant execute on function public.forum_guest_feed() to anon,authenticated;

create or replace function forum_private.identity(action_name text,payload jsonb default '{}'::jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); cfg forum_private.identity_config%rowtype; app forum_private.identity_applications%rowtype; path text; paths text[]; target uuid; result jsonb; status_value text;
begin
 select * into cfg from forum_private.identity_config where id=true;
 if action_name='config' then return to_jsonb(cfg);end if;
 if me is null or not forum_private.registered_reader() then raise exception '請先登入會員帳號' using errcode='42501';end if;
 if action_name='accept' then
  if payload->>'version' is distinct from cfg.policy_version or payload->>'kind' not in ('account','credential') or payload->>'kind' is null then raise exception '請重新閱讀目前版本條款並確認' using errcode='22023';end if;
  insert into forum_private.legal_acceptances(user_id,kind,version) values(me,payload->>'kind',cfg.policy_version) on conflict do nothing;

 elsif action_name='privacy_request' then
  if char_length(coalesce(btrim(payload->>'body'),'')) not between 5 and 2000 then raise exception '請填寫 5～2000 字的申請內容' using errcode='22023';end if;
  insert into forum_private.privacy_requests(user_id,body) values(me,btrim(payload->>'body'));
  return jsonb_build_object('submitted',true);
 elsif action_name='my_requests' then
  return coalesce((select jsonb_agg(to_jsonb(r)-'reviewed_by' order by r.created_at desc) from forum_private.privacy_requests r where r.user_id=me),'[]'::jsonb);
 elsif action_name='privacy_list' then
  if forum_private.access_level()<>4 then raise exception '僅管理員可以操作' using errcode='42501';end if;
  return coalesce((select jsonb_agg(to_jsonb(r)||jsonb_build_object('display_name',p.display_name) order by r.created_at desc)
    from (select * from forum_private.privacy_requests order by created_at desc limit 100)r join public.profiles p on p.id=r.user_id),'[]'::jsonb);
 elsif action_name='privacy_resolve' then
  if forum_private.access_level()<>4 then raise exception '僅管理員可以操作' using errcode='42501';end if;
  if char_length(coalesce(btrim(payload->>'note'),'')) not between 2 and 500 then raise exception '請填寫處理說明' using errcode='22023';end if;
  update forum_private.privacy_requests set resolved=true,review_note=btrim(payload->>'note'),reviewed_by=me where id=(payload->>'id')::uuid;
  return jsonb_build_object('saved',true);
 elsif action_name='status' then null;
 elsif action_name='submit' then
  perform pg_advisory_xact_lock(hashtextextended(me::text,500));
  if not cfg.uploads_enabled or btrim(cfg.operator_name)='' or btrim(cfg.contact_email)='' or btrim(cfg.storage_region)='' then raise exception '證件上傳尚未開放，請等待站方完成個資告知設定' using errcode='22023';end if;
  if not exists(select 1 from forum_private.legal_acceptances where user_id=me and kind='credential' and version=cfg.policy_version) or not exists(select 1 from forum_private.legal_acceptances where user_id=me and kind='account' and version=cfg.policy_version) then raise exception '請先確認證件蒐集告知與同意' using errcode='22023';end if;
  if exists(select 1 from forum_private.identity_applications where user_id=me and status='pending') then raise exception '已有待審核申請，請勿重複送出' using errcode='22023';end if;
  select array_agg(value) into paths from jsonb_array_elements_text(payload->'paths');
  if coalesce(cardinality(paths),0) not between 1 and 3 then raise exception '請上傳 1～3 張證明圖片' using errcode='22023';end if;
  foreach path in array paths loop
   if path !~ ('^'||me::text||'/[a-f0-9-]{36}[.](jpg|jpeg|png|webp)$')
    or not exists(select 1 from storage.objects o where o.bucket_id='identity-documents' and o.name=path) then raise exception '證件圖片未完整上傳或不屬於此帳號' using errcode='22023';end if;
  end loop;
  insert into forum_private.identity_applications(user_id,real_name,workplace,occupation,document_paths,consent_version)
  values(me,btrim(payload->>'real_name'),btrim(payload->>'workplace'),btrim(payload->>'occupation'),paths,cfg.policy_version);
  update public.profiles set verification_status='pending',verification_submitted_at=now(),verification_note=null where id=me;
 elsif action_name='withdraw' then
  perform pg_advisory_xact_lock(hashtextextended(me::text,500));
  update forum_private.identity_applications set status='withdrawn',reviewed_at=now() where user_id=me and status in ('pending','approved');
  update public.profiles set verification_status='unverified',verification_note=null where id=me;
 elsif action_name in ('admin_list','review','save_config') then
  if forum_private.access_level()<>4 then raise exception '僅管理員可以操作' using errcode='42501';end if;
  if action_name='save_config' then
   if nullif(btrim(payload->>'operator_name'),'') is null or payload->>'contact_email' !~ '^[^ @]+@[^ @]+[.][^ @]+$' or nullif(btrim(payload->>'storage_region'),'') is null then raise exception '請填妥實際營運者、聯絡信箱及資料儲存地區' using errcode='22023';end if;
   update forum_private.identity_config set operator_name=btrim(payload->>'operator_name'),contact_email=btrim(payload->>'contact_email'),
    storage_region=btrim(payload->>'storage_region'),uploads_enabled=coalesce((payload->>'uploads_enabled')::boolean,false) where id=true;
   return jsonb_build_object('saved',true);
  elsif action_name='review' then
   select * into app from forum_private.identity_applications where id=(payload->>'id')::uuid for update;
   if not found or app.status<>'pending' then raise exception '申請已處理或不存在' using errcode='22023';end if;
   if app.user_id=me then raise exception '不可審核自己的申請' using errcode='42501';end if;
   status_value:=payload->>'decision';
   if status_value is null or status_value not in ('approved','rejected') then raise exception '審核結果無效' using errcode='22023';end if;
   if char_length(coalesce(btrim(payload->>'note'),'')) not between 2 and 500 then raise exception '請填寫 2～500 字的審核說明' using errcode='22023';end if;
   update forum_private.identity_applications set status=status_value,reviewed_at=now(),reviewed_by=me,review_note=btrim(payload->>'note') where id=app.id;
   update public.profiles set verification_status=status_value,verification_reviewed_at=now(),verification_note=null where id=app.user_id;
  end if;
  return jsonb_build_object('applications',coalesce((select jsonb_agg(to_jsonb(a)||jsonb_build_object('display_name',p.display_name) order by a.submitted_at desc)
   from(select * from forum_private.identity_applications order by submitted_at desc limit 100)a join public.profiles p on p.id=a.user_id),'[]'::jsonb));
 else raise exception '無效的操作' using errcode='22023';end if;
 return jsonb_build_object('status',(select verification_status from public.profiles where id=me),
 'applications',coalesce((select jsonb_agg(to_jsonb(a)-'reviewed_by' order by a.submitted_at desc) from forum_private.identity_applications a where a.user_id=me),'[]'::jsonb),
 'account_consent',exists(select 1 from forum_private.legal_acceptances where user_id=me and kind='account' and version=cfg.policy_version),
 'config',to_jsonb(cfg));
end $$;
revoke all on function forum_private.identity(text,jsonb) from public;grant execute on function forum_private.identity(text,jsonb) to anon,authenticated;
create or replace function public.forum_identity(action_name text default 'status',payload jsonb default '{}'::jsonb) returns jsonb
language sql security invoker set search_path='' as $$select forum_private.identity(action_name,payload)$$;
revoke all on function public.forum_identity(text,jsonb) from public;grant execute on function public.forum_identity(text,jsonb) to anon,authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('identity-documents','identity-documents',false,5242880,array['image/jpeg','image/png','image/webp']);
create or replace function forum_private.identity_object_access(path text,uploading boolean) returns boolean language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and forum_private.registered_reader() and case when uploading then
 path ~ ('^'||auth.uid()::text||'/[a-f0-9-]{36}[.](jpg|jpeg|png|webp)$')
 and exists(select 1 from forum_private.identity_config where uploads_enabled and operator_name<>'' and contact_email<>'' and storage_region<>''
 and exists(select 1 from forum_private.legal_acceptances where user_id=auth.uid() and kind='credential' and version=policy_version))
 else (split_part(path,'/',1)=auth.uid()::text or (forum_private.access_level()=4 and exists(select 1 from forum_private.identity_applications a where path=any(a.document_paths)))) end
$$;
revoke all on function forum_private.identity_object_access(text,boolean) from public,anon;grant execute on function forum_private.identity_object_access(text,boolean) to authenticated;
create policy identity_upload on storage.objects for insert to authenticated with check(bucket_id='identity-documents' and forum_private.identity_object_access(name,true));
create policy identity_read on storage.objects for select to authenticated using(bucket_id='identity-documents' and forum_private.identity_object_access(name,false));
-- Owners can remove evidence after withdrawal/review; pending evidence is immutable.
create policy identity_remove on storage.objects for delete to authenticated using(bucket_id='identity-documents' and split_part(name,'/',1)=auth.uid()::text
 and not exists(select 1 from forum_private.identity_applications a where a.status='pending' and name=any(a.document_paths)));

CREATE OR REPLACE FUNCTION forum_private.card_eligible(member_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 select exists(select 1 from forum_private.card_settings s join public.profiles p on p.id=s.user_id join auth.users u on u.id=s.user_id
 where s.user_id=member_id and s.enabled and s.suspended_at is null and s.gender in ('male','female')
 and s.relationship_status in ('single','complicated')
 and (p.verification_status='approved' or exists(select 1 from public.forum_memberships m where m.user_id=p.id and m.staff_role in ('admin','moderator'))) and p.profile_completed_at is not null and nullif(btrim(p.avatar_url),'') is not null and nullif(btrim(p.bio),'') is not null
 and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=statement_timestamp()))
$function$
;

create or replace function forum_private.comment_moderation(action_name text,target_id uuid default null,reason text default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); report_row forum_private.comment_reports%rowtype;
begin
 if me is null or not forum_private.registered_reader() then raise exception '請先登入' using errcode='42501';end if;
 if action_name='report' then
  if char_length(coalesce(btrim(reason),'')) not between 5 and 1000 then raise exception '請填寫 5～1000 字的原因' using errcode='22023';end if;
  if not exists(select 1 from public.comments c join public.posts p on p.id=c.post_id where c.id=target_id and c.hidden_at is null and p.hidden_at is null) then raise exception '找不到留言' using errcode='22023';end if;
  insert into forum_private.comment_reports(user_id,comment_id,reason) values(me,target_id,btrim(reason)) on conflict(user_id,comment_id) do nothing;
  return jsonb_build_object('submitted',true);
 end if;
 if forum_private.access_level()<3 then raise exception '僅管理員或版主可以操作' using errcode='42501';end if;
 if action_name in ('hide','dismiss') then
  select * into report_row from forum_private.comment_reports where id=target_id for update;
  if not found then raise exception '檢舉不存在' using errcode='22023';end if;
  update forum_private.comment_reports set resolved=true,reviewed_by=me where id=report_row.id;
  if action_name='hide' then update public.comments set hidden_at=now() where id=report_row.comment_id;
   update forum_private.comment_reports set resolved=true,reviewed_by=me where comment_id=report_row.comment_id;end if;
 elsif action_name<>'list' then raise exception '無效操作' using errcode='22023';end if;
 return coalesce((select jsonb_agg(jsonb_build_object('id',r.id,'reason',r.reason,'created_at',r.created_at,'body',c.body,'comment_id',c.id,'post_id',c.post_id,'resolved',r.resolved) order by r.created_at desc)
 from forum_private.comment_reports r join public.comments c on c.id=r.comment_id where not r.resolved),'[]'::jsonb);
end $$;
revoke all on function forum_private.comment_moderation(text,uuid,text) from public,anon;grant execute on function forum_private.comment_moderation(text,uuid,text) to authenticated;
create or replace function public.forum_comment_moderation(action_name text,target_id uuid default null,reason text default null) returns jsonb
language sql security invoker set search_path='' as $$select forum_private.comment_moderation(action_name,target_id,reason)$$;
revoke all on function public.forum_comment_moderation(text,uuid,text) from public,anon;grant execute on function public.forum_comment_moderation(text,uuid,text) to authenticated;
create or replace function forum_private.identity_remove_access(path text) returns boolean language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and forum_private.registered_reader()
 and (split_part(path,'/',1)=auth.uid()::text or forum_private.access_level()=4)
 and not exists(select 1 from forum_private.identity_applications a where a.status='pending' and path=any(a.document_paths))
$$;
revoke all on function forum_private.identity_remove_access(text) from public,anon;grant execute on function forum_private.identity_remove_access(text) to authenticated;
drop policy identity_remove on storage.objects;
create policy identity_remove on storage.objects for delete to authenticated using(bucket_id='identity-documents' and forum_private.identity_remove_access(name));

CREATE OR REPLACE FUNCTION forum_counts.article_stats(post_ids uuid[])
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
select coalesce(jsonb_agg(jsonb_build_object(
 'post_id',p.id,
 'reactions',coalesce((select jsonb_object_agg(r.reaction,r.n) from
   (select a.reaction,count(*) as n from public.forum_post_actions a
    where a.post_id=p.id and a.kind='like' group by a.reaction)r),'{}'::jsonb),
 'mine',(select a.reaction from public.forum_post_actions a
    where a.post_id=p.id and a.kind='like' and a.user_id=auth.uid()),
 'comments',(select count(*) from public.comments c where c.post_id=p.id and c.hidden_at is null)
)),'[]'::jsonb)
from public.posts p where p.hidden_at is null
and p.id=any(coalesce(post_ids[1:500],'{}'::uuid[]));
$function$
;

CREATE OR REPLACE FUNCTION forum_counts.comment_stats(comment_ids uuid[])
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
select coalesce(jsonb_agg(jsonb_build_object('comment_id',c.id,
 'likes',(select count(*) from public.forum_comment_actions a where a.comment_id=c.id and a.kind='like'),
 'mine',exists(select 1 from public.forum_comment_actions a where a.comment_id=c.id and a.user_id=auth.uid() and a.kind='like')
)),'[]'::jsonb)
from public.comments c join public.posts p on p.id=c.post_id
where p.hidden_at is null and c.hidden_at is null and c.id=any(coalesce(comment_ids[1:500],'{}'::uuid[]));
$function$
;

CREATE OR REPLACE FUNCTION forum_counts.feed_comment_previews(post_ids uuid[])
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
with visible as (
 select p.id from public.posts p
 where p.hidden_at is null and p.id=any(coalesce(post_ids[1:100],'{}'::uuid[]))
), candidates as (
 select c.id,c.post_id,c.user_id,left(c.body,240) body,c.created_at,c.parent_id,
 cardinality(c.image_paths) image_count,
 (select count(*) from public.forum_comment_actions a where a.comment_id=c.id and a.kind='like') likes,
 count(*) over(partition by c.post_id) total
 from public.comments c join visible v on v.id=c.post_id where c.hidden_at is null
), ranked as (
 select c.*,row_number() over(partition by c.post_id order by
 case when c.total>5 then c.likes else 0 end desc,c.created_at asc,c.id asc) position
 from candidates c
), grouped as (
 select r.post_id,max(r.total) total,
 jsonb_agg(jsonb_build_object(
 'id',r.id,'author_id',r.user_id,'body',r.body,'created_at',r.created_at,'likes',r.likes,
 'is_reply',r.parent_id is not null,'image_count',r.image_count,
 'name',coalesce(p.display_name,'匿名會員'),'avatar_url',p.avatar_url
 ) order by r.position) comments
 from ranked r left join public.profiles p on p.id=r.user_id
 where r.position<=5 group by r.post_id
)
select coalesce(jsonb_agg(jsonb_build_object('post_id',g.post_id,'total',g.total,'comments',g.comments)),'[]'::jsonb)
from grouped g;
$function$
;

create or replace function forum_private.capture_signup_consent() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.raw_user_meta_data->>'terms_accepted'='true' and new.raw_user_meta_data->>'terms_version'=(select policy_version from forum_private.identity_config where id=true) then
 insert into forum_private.legal_acceptances(user_id,kind,version) values(new.id,'account',new.raw_user_meta_data->>'terms_version') on conflict do nothing;
 end if;return new;
end $$;
revoke all on function forum_private.capture_signup_consent() from public,anon,authenticated;
create trigger capture_signup_consent after insert on auth.users for each row execute function forum_private.capture_signup_consent();

grant usage on schema forum_private to anon;

update forum_private.identity_config set storage_region='日本・東京（Supabase 專案區域 ap-northeast-1）' where id=true and storage_region='';
