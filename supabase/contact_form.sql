
alter table forum_private.privacy_requests add column if not exists email text;
alter table forum_private.privacy_requests add column if not exists subject text;
alter table forum_private.privacy_requests add column if not exists attachment_paths text[] not null default '{}';
alter table forum_private.privacy_requests add column if not exists consent_version text;
alter table forum_private.privacy_requests add column if not exists consent_at timestamptz;

create or replace function forum_private.contact(action_name text,payload jsonb default '{}'::jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); req_id uuid; request forum_private.privacy_requests%rowtype;
 paths text[]; path text; cfg_version text; supplied_email text:=btrim(payload->>'email'); supplied_subject text:=btrim(payload->>'subject'); supplied_body text:=btrim(payload->>'body');
begin
 if me is null or not forum_private.registered_reader() then raise exception '請先登入後提交聯繫表單' using errcode='42501';end if;
 if action_name is distinct from 'submit' then raise exception '無效操作' using errcode='22023';end if;
 select policy_version into cfg_version from forum_private.identity_config where id=true;
 if (payload->>'consent') is distinct from 'true' or payload->>'version' is distinct from cfg_version then raise exception '請閱讀並同意本次聯繫資料蒐集告知' using errcode='22023';end if;
 if supplied_email is null or char_length(supplied_email)>254 or supplied_email !~ '^[^[:space:]@<>]+@[^[:space:]@<>]+[.][^[:space:]@<>]+$'
 or char_length(coalesce(supplied_subject,'')) not between 1 and 160
 or char_length(coalesce(supplied_body,'')) not between 5 and 2000 then
 raise exception '請填寫有效電子信箱、主旨（最多 160 字）及訊息內容（5～2000 字）' using errcode='22023';end if;
 req_id:=(payload->>'request_id')::uuid;
 if req_id is null then raise exception '缺少表單識別碼，請重新開啟表單' using errcode='22023';end if;
 select coalesce(array_agg(value),'{}'::text[]) into paths from jsonb_array_elements_text(coalesce(payload->'paths','[]'::jsonb));
 if cardinality(paths)>3 or array_position(paths,null) is not null or cardinality(paths)<>(select count(distinct x) from unnest(paths)x) then raise exception '附件最多 3 個且不得重複' using errcode='22023';end if;
 perform pg_advisory_xact_lock(hashtextextended(me::text,501));
 select * into request from forum_private.privacy_requests where id=req_id;
 if found then
  if request.user_id<>me or request.email is distinct from supplied_email or request.subject is distinct from supplied_subject or request.body<>supplied_body or request.attachment_paths is distinct from paths then
   raise exception '這個識別碼已有不同內容，請先確認提交紀錄' using errcode='22023';end if;
  return jsonb_build_object('submitted',true,'id',req_id);
 end if;
 if (select count(*) from forum_private.privacy_requests where user_id=me and created_at>now()-interval '10 minutes')>=3 then raise exception '提交過於頻繁，請稍後再試' using errcode='22023';end if;
 foreach path in array paths loop
  if path !~ ('^'||me::text||'/'||req_id::text||'/[a-f0-9-]{36}[.](jpg|jpeg|png|webp|pdf)$')
   or not exists(select 1 from storage.objects o where o.bucket_id='contact-attachments' and o.name=path) then
   raise exception '附件未完整上傳或不屬於這份表單' using errcode='22023';end if;
 end loop;
 insert into forum_private.privacy_requests(id,user_id,email,subject,body,attachment_paths,consent_version,consent_at)
 values(req_id,me,supplied_email,supplied_subject,supplied_body,paths,cfg_version,statement_timestamp());
 return jsonb_build_object('submitted',true,'id',req_id);
end $$;
revoke all on function forum_private.contact(text,jsonb) from public,anon;grant execute on function forum_private.contact(text,jsonb) to authenticated;
create or replace function public.forum_contact(action_name text default 'submit',payload jsonb default '{}'::jsonb) returns jsonb
language sql security invoker set search_path='' as $$select forum_private.contact(action_name,payload)$$;
revoke all on function public.forum_contact(text,jsonb) from public,anon;grant execute on function public.forum_contact(text,jsonb) to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
 values('contact-attachments','contact-attachments',false,5242880,array['image/jpeg','image/png','image/webp','application/pdf']);
create or replace function forum_private.contact_attachment_access(path text,operation text) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare owned boolean;
begin
 if auth.uid() is null or not forum_private.registered_reader() then return false;end if;
 owned:=split_part(path,'/',1)=auth.uid()::text;
 if operation='upload' then
  return owned and path ~ '^[a-f0-9-]{36}/[a-f0-9-]{36}/[a-f0-9-]{36}[.](jpg|jpeg|png|webp|pdf)$'
   and not exists(select 1 from forum_private.privacy_requests r where r.id::text=split_part(path,'/',2))
   and (select count(*) from storage.objects o where o.bucket_id='contact-attachments' and split_part(o.name,'/',1)=auth.uid()::text and split_part(o.name,'/',2)=split_part(path,'/',2))<3;
 elsif operation='read' then
  return owned or (forum_private.access_level()=4 and exists(select 1 from forum_private.privacy_requests r where path=any(r.attachment_paths)));
 elsif operation='delete' then
  return (owned and not exists(select 1 from forum_private.privacy_requests r where path=any(r.attachment_paths)))
   or (forum_private.access_level()=4 and exists(select 1 from forum_private.privacy_requests r where r.resolved and path=any(r.attachment_paths)));
 end if;
 return false;
end $$;
revoke all on function forum_private.contact_attachment_access(text,text) from public,anon;
grant execute on function forum_private.contact_attachment_access(text,text) to authenticated;
create policy contact_attachment_upload on storage.objects for insert to authenticated with check(bucket_id='contact-attachments' and forum_private.contact_attachment_access(name,'upload'));
create policy contact_attachment_read on storage.objects for select to authenticated using(bucket_id='contact-attachments' and forum_private.contact_attachment_access(name,'read'));
create policy contact_attachment_delete on storage.objects for delete to authenticated using(bucket_id='contact-attachments' and forum_private.contact_attachment_access(name,'delete'));

CREATE OR REPLACE FUNCTION forum_private.identity(action_name text, payload jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare me uuid:=auth.uid(); cfg forum_private.identity_config%rowtype; app forum_private.identity_applications%rowtype; path text; paths text[]; target uuid; result jsonb; status_value text;
begin
 select * into cfg from forum_private.identity_config where id=true;
 if action_name='config' then return to_jsonb(cfg);end if;
 if me is null or not forum_private.registered_reader() then raise exception '請先登入會員帳號' using errcode='42501';end if;
 if action_name='accept' then
  if payload->>'version' is distinct from cfg.policy_version or payload->>'kind' not in ('account','credential') or payload->>'kind' is null then raise exception '請重新閱讀目前版本條款並確認' using errcode='22023';end if;
  insert into forum_private.legal_acceptances(user_id,kind,version) values(me,payload->>'kind',cfg.policy_version) on conflict do nothing;

 elsif action_name='privacy_request' then
  raise exception '請使用聯繫我們表單，填寫電子信箱、主旨並確認個資蒐集同意' using errcode='22023';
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
end $function$
