
alter table forum_private.direct_messages add column if not exists image_paths text[] not null default '{}'::text[];
alter table forum_private.direct_messages drop constraint direct_messages_body_check;
alter table forum_private.direct_messages add constraint direct_messages_content_check
 check (char_length(btrim(body))<=2000 and (char_length(btrim(body))>0 or cardinality(image_paths)>0)
   and cardinality(image_paths)<=4 and array_position(image_paths,null) is null);

CREATE OR REPLACE FUNCTION forum_private.direct_chat_media(action_name text, pair_id uuid DEFAULT NULL::uuid, body text DEFAULT NULL::text, request_id uuid DEFAULT NULL::uuid, before_seq bigint DEFAULT NULL::bigint, through_seq bigint DEFAULT NULL::bigint, image_paths text[] DEFAULT '{}'::text[])
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
 me uuid := auth.uid();
 pair forum_private.card_pairs%rowtype;
 target uuid;
 can_send boolean;
 message forum_private.direct_messages%rowtype;
 latest bigint;
 result jsonb;
 paths text[] := coalesce(image_paths,'{}'::text[]);
 image_path text;
begin
 if me is null or forum_private.access_level()<1 then
  raise exception '請先登入並驗證 Email' using errcode='42501';
 end if;
 if action_name is null or action_name not in ('inbox','history','send','read') then
  raise exception '無效操作' using errcode='22023';
 end if;
 if action_name='inbox' then
  select jsonb_build_object('conversations',coalesce(jsonb_agg(row_data order by sort_at desc),'[]'::jsonb)) into result
  from (
   select jsonb_build_object('pair_id',p.id,'user_id',pr.id,'name',pr.display_name,'avatar_url',pr.avatar_url,
    'active',p.ended_at is null and not exists(select 1 from forum_private.card_blocks b
     where (b.user_id=me and b.blocked_id=pr.id) or (b.user_id=pr.id and b.blocked_id=me)),
    'last_body',case when char_length(m.body)>0 then left(m.body,100) when cardinality(m.image_paths)>0 then '📷 照片' else null end,'last_at',m.created_at,'matched_at',p.matched_at,
    'unread',(select count(*) from forum_private.direct_messages x
      where x.pair_id=p.id and x.sender_id<>me and x.seq>coalesce(r.through_seq,0))) as row_data,
    coalesce(m.created_at,p.matched_at) as sort_at
   from forum_private.card_pairs p
   join public.profiles pr on pr.id=case when p.user_a=me then p.user_b else p.user_a end
   left join lateral(select x.body,x.created_at,x.image_paths from forum_private.direct_messages x where x.pair_id=p.id order by seq desc limit 1)m on true
   left join forum_private.direct_message_reads r on r.pair_id=p.id and r.user_id=me
   where me in(p.user_a,p.user_b) and p.matched_at is not null
  ) rows;
  return result;
 end if;
 if action_name='send' then
  -- Use the same lock as card blocking and relationship changes.
  perform pg_advisory_xact_lock(42872,914);
 end if;
 select * into pair from forum_private.card_pairs p
  where p.id=pair_id and me in(p.user_a,p.user_b) and p.matched_at is not null;
 if not found then raise exception '無法存取這段對話' using errcode='42501'; end if;
 target:=case when pair.user_a=me then pair.user_b else pair.user_a end;
 can_send:=pair.ended_at is null
  and not exists(select 1 from forum_private.card_blocks b where (b.user_id=me and b.blocked_id=target) or (b.user_id=target and b.blocked_id=me))
  and exists(select 1 from auth.users u where u.id=target and u.email_confirmed_at is not null
    and (u.banned_until is null or u.banned_until<=statement_timestamp()));

 if action_name='history' then
  select jsonb_build_object('pair_id',pair.id,'user_id',pr.id,'name',pr.display_name,'avatar_url',pr.avatar_url,'active',can_send,
   'messages',coalesce((
    select jsonb_agg(jsonb_build_object('seq',x.seq::text,'id',x.id,'mine',x.sender_id=me,'body',x.body,'image_paths',x.image_paths,'created_at',x.created_at) order by x.seq)
    from(select * from forum_private.direct_messages m where m.pair_id=pair.id and (before_seq is null or m.seq<before_seq)
      order by m.seq desc limit 50)x
   ),'[]'::jsonb)
  ) into result from public.profiles pr where pr.id=target;
  return result;
 elsif action_name='read' then
  if through_seq is null or through_seq<0 then raise exception '無效的已讀位置' using errcode='22023';end if;
  select coalesce(max(seq),0) into latest from forum_private.direct_messages m where m.pair_id=pair.id and m.seq<=through_seq;
  insert into forum_private.direct_message_reads as r(pair_id,user_id,through_seq) values(pair.id,me,latest)
   on conflict on constraint direct_message_reads_pkey do update set through_seq=greatest(r.through_seq,excluded.through_seq);
  return jsonb_build_object('read',true);
 elsif action_name='send' then
  body := coalesce(body,'');
  if request_id is null or char_length(btrim(body))>2000 or cardinality(paths)>4
    or (char_length(btrim(body))=0 and cardinality(paths)=0)
    or array_position(paths,null) is not null
    or cardinality(paths)<>(select count(distinct path) from unnest(paths) path) then
   raise exception '請輸入訊息或加入圖片，文字最多 2000 字、圖片最多 4 張' using errcode='22023';end if;
  select * into message from forum_private.direct_messages m where m.id=request_id;
  if found then
   if message.pair_id<>pair.id or message.sender_id<>me or message.body<>btrim(body) or message.image_paths is distinct from paths then
    raise exception '訊息識別碼已使用' using errcode='22023';end if;
  else
   if not can_send then raise exception '這段卡友關係已結束或遭封鎖，無法傳送新訊息' using errcode='42501';end if;
   foreach image_path in array paths loop
    if image_path !~ '^[a-f0-9-]{36}/[a-f0-9-]{36}/[a-f0-9-]{36}/[a-f0-9-]{36}[.](jpg|jpeg|png|webp)$'
      or split_part(image_path,'/',1)<>me::text or split_part(image_path,'/',2)<>pair.id::text
      or split_part(image_path,'/',3)<>request_id::text
      or not exists(select 1 from storage.objects o where o.bucket_id='dm-images' and o.name=image_path) then
     raise exception '圖片尚未完整上傳或不屬於這則訊息' using errcode='22023';
    end if;
   end loop;
   insert into forum_private.direct_messages(id,pair_id,sender_id,body,image_paths)
    values(request_id,pair.id,me,btrim(body),paths) returning * into message;
  end if;
  return jsonb_build_object('id',message.id,'seq',message.seq::text,'created_at',message.created_at);
 end if;
end $function$
;
revoke all on function forum_private.direct_chat_media(text,uuid,text,uuid,bigint,bigint,text[]) from public,anon;
grant execute on function forum_private.direct_chat_media(text,uuid,text,uuid,bigint,bigint,text[]) to authenticated;

create or replace function public.forum_direct_chat_media(action_name text default 'inbox',pair_id uuid default null,body text default null,request_id uuid default null,before_seq bigint default null,through_seq bigint default null,image_paths text[] default '{}'::text[])
returns jsonb language sql security invoker set search_path=''
as $$ select forum_private.direct_chat_media(action_name,pair_id,body,request_id,before_seq,through_seq,image_paths) $$;
revoke all on function public.forum_direct_chat_media(text,uuid,text,uuid,bigint,bigint,text[]) from public,anon;
grant execute on function public.forum_direct_chat_media(text,uuid,text,uuid,bigint,bigint,text[]) to authenticated;

create or replace function forum_private.dm_image_access(object_name text,for_upload boolean default false)
returns boolean language plpgsql stable security definer set search_path=''
as $$
declare me uuid:=auth.uid(); pair forum_private.card_pairs%rowtype; target uuid;
begin
 if me is null or forum_private.access_level()<1 or object_name !~ '^[a-f0-9-]{36}/[a-f0-9-]{36}/[a-f0-9-]{36}/[a-f0-9-]{36}[.](jpg|jpeg|png|webp)$' then return false; end if;
 select * into pair from forum_private.card_pairs p where p.id::text=split_part(object_name,'/',2)
  and me in(p.user_a,p.user_b) and p.matched_at is not null;
 if not found then return false;end if;
 if for_upload then
  target:=case when pair.user_a=me then pair.user_b else pair.user_a end;
  return split_part(object_name,'/',1)=me::text and pair.ended_at is null
   and not exists(select 1 from forum_private.card_blocks b where (b.user_id=me and b.blocked_id=target) or (b.user_id=target and b.blocked_id=me))
   and exists(select 1 from auth.users u where u.id=target and u.email_confirmed_at is not null and (u.banned_until is null or u.banned_until<=statement_timestamp()));
 end if;
 return split_part(object_name,'/',1)=me::text or exists(
  select 1 from forum_private.direct_messages m where m.pair_id=pair.id and object_name=any(m.image_paths));
end $$;
revoke all on function forum_private.dm_image_access(text,boolean) from public,anon;
grant execute on function forum_private.dm_image_access(text,boolean) to authenticated;

create or replace function forum_private.dm_image_unused_owner(object_name text)
returns boolean language sql stable security definer set search_path=''
as $$ select auth.uid() is not null and forum_private.access_level()>=1
 and split_part(object_name,'/',1)=auth.uid()::text
 and not exists(select 1 from forum_private.direct_messages m where object_name=any(m.image_paths)) $$;
revoke all on function forum_private.dm_image_unused_owner(text) from public,anon;
grant execute on function forum_private.dm_image_unused_owner(text) to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('dm-images','dm-images',false,5242880,array['image/jpeg','image/png','image/webp'])
on conflict(id) do nothing;
create policy dm_images_matched_upload on storage.objects for insert to authenticated
 with check(bucket_id='dm-images' and forum_private.dm_image_access(name,true));
create policy dm_images_participant_read on storage.objects for select to authenticated
 using(bucket_id='dm-images' and forum_private.dm_image_access(name,false));
create policy dm_images_unused_owner_delete on storage.objects for delete to authenticated
 using(bucket_id='dm-images' and forum_private.dm_image_unused_owner(name));
