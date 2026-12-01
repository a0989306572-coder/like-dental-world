
-- Private card preferences: unset accounts remain opted out until explicitly configured.
alter table forum_private.card_settings add column if not exists gender text check(gender in ('male','female'));
alter table forum_private.card_settings add column if not exists relationship_status text check(relationship_status in ('single','complicated','taken'));
alter table forum_private.card_settings add column if not exists suspended_at timestamptz;
alter table forum_private.card_settings add column if not exists suspended_by uuid references auth.users(id);
create table forum_private.card_draws(
 user_id uuid not null references auth.users(id) on delete cascade,
 draw_date date not null,
 slot text not null check(slot in ('morning','noon','bonus')),
 pair_id uuid not null references forum_private.card_pairs(id),
 primary key(user_id,draw_date,slot)
);
-- Preserve previous daily draws as the midnight slot; do not reset anyone's quota.
insert into forum_private.card_draws(user_id,draw_date,slot,pair_id)
select distinct on (u.user_id,(p.slot_at at time zone 'Asia/Taipei')::date)
 u.user_id,(p.slot_at at time zone 'Asia/Taipei')::date,'morning',p.id
from forum_private.card_pairs p cross join lateral(values(p.user_a),(p.user_b)) u(user_id)
where not p.quota_released order by u.user_id,(p.slot_at at time zone 'Asia/Taipei')::date,p.slot_at;
alter table forum_private.card_draws enable row level security;
revoke all on forum_private.card_draws from public,anon,authenticated;
create table forum_private.card_status_reports(
 id uuid primary key default gen_random_uuid(),
 reporter_id uuid not null references auth.users(id) on delete cascade,
 target_id uuid not null references auth.users(id) on delete cascade,
 pair_id uuid not null references forum_private.card_pairs(id),
 reason text not null check(char_length(reason) between 5 and 1000),
 status text not null default 'pending' check(status in ('pending','confirmed','dismissed')),
 created_at timestamptz not null default now(),
 reviewed_at timestamptz,
 reviewed_by uuid references auth.users(id),
 check(reporter_id<>target_id)
);
create unique index card_status_report_pending on forum_private.card_status_reports(reporter_id,target_id) where status='pending';
alter table forum_private.card_status_reports enable row level security;
revoke all on forum_private.card_status_reports from public,anon,authenticated;
create or replace function forum_private.card_eligible(member_id uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from forum_private.card_settings s join public.profiles p on p.id=s.user_id join auth.users u on u.id=s.user_id
 where s.user_id=member_id and s.enabled and s.suspended_at is null and s.gender in ('male','female')
 and s.relationship_status in ('single','complicated')
 and p.profile_completed_at is not null and nullif(btrim(p.avatar_url),'') is not null and nullif(btrim(p.bio),'') is not null
 and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=statement_timestamp()))
$$;
revoke all on function forum_private.card_eligible(uuid) from public,anon,authenticated;

create or replace function forum_private.card_preferences(p_gender text,p_relationship text,p_enabled boolean) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid := forum_private.card_member();
begin
 perform pg_advisory_xact_lock(42872,914);
 if p_gender is null or p_gender not in ('male','female') or p_relationship is null or p_relationship not in ('single','complicated','taken') or p_enabled is null then
 raise exception '請選擇性別、感情狀態與抽卡開關' using errcode='22023'; end if;
 insert into forum_private.card_settings(user_id,gender,relationship_status,enabled)
 values(me,p_gender,p_relationship,p_enabled and p_relationship<>'taken')
 on conflict(user_id) do update set gender=excluded.gender,relationship_status=excluded.relationship_status,
 enabled=excluded.enabled and forum_private.card_settings.suspended_at is null;
 return jsonb_build_object('saved',true);
end $$;
revoke all on function forum_private.card_preferences(text,text,boolean) from public,anon;
grant execute on function forum_private.card_preferences(text,text,boolean) to authenticated;
create or replace function public.forum_card_preferences(p_gender text,p_relationship text,p_enabled boolean) returns jsonb
language sql security invoker set search_path='' as $$ select forum_private.card_preferences(p_gender,p_relationship,p_enabled) $$;
revoke all on function public.forum_card_preferences(text,text,boolean) from public,anon;
grant execute on function public.forum_card_preferences(text,text,boolean) to authenticated;


create or replace function forum_private.card_slot_unlocked(slot_name text,clock timestamptz,member_level integer) returns boolean
language sql immutable set search_path='' as $$
 select case slot_name when 'morning' then true when 'noon' then (clock at time zone 'Asia/Taipei')::time>=time '12:00' when 'bonus' then coalesce(member_level,1)>=10 else false end
$$;
revoke all on function forum_private.card_slot_unlocked(text,timestamptz,integer) from public,anon,authenticated;

create or replace function forum_private.cards(action_name text,pair_id uuid default null,enabled boolean default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare
 me uuid := forum_private.card_member();
 clock timestamptz := statement_timestamp();
 local_time timestamp := clock at time zone 'Asia/Taipei';
 day_start timestamptz := date_trunc('day',clock at time zone 'Asia/Taipei') at time zone 'Asia/Taipei';
 slot_name text;
 target uuid;
 other_user uuid;
 pair forum_private.card_pairs%rowtype;
 my_settings forum_private.card_settings%rowtype;
 eligible boolean;
 my_level integer;
begin
 if action_name is null or action_name not in ('load','join','draw_morning','draw_noon','draw_bonus','respond_yes','respond_skip','block','unblock','end_friend') then
 raise exception '無效的操作' using errcode='22023'; end if;
 perform pg_advisory_xact_lock(42872,914);
 select * into my_settings from forum_private.card_settings where user_id=me;
 select p.level into my_level from public.profiles p where p.id=me;
 if action_name='join' then
  if enabled is null then raise exception '請選擇是否參加' using errcode='22023'; end if;
  if enabled and (my_settings.gender is null or my_settings.relationship_status is null or my_settings.relationship_status='taken' or my_settings.suspended_at is not null) then
   raise exception '請先設定抽卡資料；非單身或遭停用時無法開啟' using errcode='22023'; end if;
  insert into forum_private.card_settings(user_id,enabled) values(me,enabled) on conflict(user_id) do update set enabled=excluded.enabled;
 end if;
 eligible := forum_private.card_eligible(me);
 if action_name in ('draw_morning','draw_noon','draw_bonus') then
  slot_name := substr(action_name,6);
  if not eligible then raise exception '目前無法抽卡，請檢查感情狀態與抽卡設定' using errcode='22023'; end if;
  if slot_name='noon' and not forum_private.card_slot_unlocked(slot_name,clock,my_level) then raise exception '午間卡片於台灣時間中午 12 點開放' using errcode='22023'; end if;
  if slot_name='bonus' and not forum_private.card_slot_unlocked(slot_name,clock,my_level) then raise exception 'Lv.10 才能使用每日加抽' using errcode='22023'; end if;
  -- A durable slot ledger prevents reloads, skips, blocks, opt-outs and concurrent calls from rerolling.
  if not exists(select 1 from forum_private.card_draws d where d.user_id=me and d.draw_date=local_time::date and d.slot=slot_name) then
   select s.user_id into target from forum_private.card_settings s
   where s.user_id<>me and s.gender<>my_settings.gender and forum_private.card_eligible(s.user_id)
    and not exists(select 1 from forum_private.card_blocks b where (b.user_id=me and b.blocked_id=s.user_id) or (b.user_id=s.user_id and b.blocked_id=me))
    -- All historical pairs count forever, including ended, skipped and legacy cards.
    and not exists(select 1 from forum_private.card_pairs x where (x.user_a=me and x.user_b=s.user_id) or (x.user_b=me and x.user_a=s.user_id))
   order by random() limit 1;
   if target is not null then
    insert into forum_private.card_pairs(user_a,user_b,slot_at,expires_at)
    values(least(me,target),greatest(me,target),clock,clock+interval '7 days') returning * into pair;
    insert into forum_private.card_draws(user_id,draw_date,slot,pair_id) values(me,local_time::date,slot_name,pair.id);
   end if;
  end if;
 elsif action_name in ('respond_yes','respond_skip','block','end_friend') then
  select * into pair from forum_private.card_pairs p where p.id=pair_id and me in(p.user_a,p.user_b) for update;
  if not found then raise exception '找不到可操作的卡片' using errcode='42501'; end if;
  other_user := case when me=pair.user_a then pair.user_b else pair.user_a end;
  if action_name='block' then
   insert into forum_private.card_blocks(user_id,blocked_id) values(me,other_user) on conflict do nothing;
   update forum_private.card_pairs set ended_at=coalesce(ended_at,clock) where (user_a=me and user_b=other_user) or (user_b=me and user_a=other_user);
  elsif action_name='end_friend' then
   if pair.matched_at is null then raise exception '尚未成為卡友' using errcode='22023'; end if;
   update forum_private.card_pairs set ended_at=coalesce(ended_at,clock) where id=pair.id;
  else
   if not eligible or not forum_private.card_eligible(other_user) or pair.expires_at<=clock or pair.ended_at is not null
    or pair.matched_at is not null
    or not exists(select 1 from forum_private.card_settings s where s.user_id=other_user and s.gender<>my_settings.gender)
    or exists(select 1 from forum_private.card_blocks b where (b.user_id=me and b.blocked_id=other_user) or (b.user_id=other_user and b.blocked_id=me))
    then raise exception '這張卡片已失效或暫停' using errcode='22023'; end if;
   -- The drawn member cannot act until an invitation actually arrives.
   if not exists(select 1 from forum_private.card_draws d where d.pair_id=pair.id and d.user_id=me)
    and (case when me=pair.user_a then pair.choice_b else pair.choice_a end) is distinct from 'yes'
    and exists(select 1 from forum_private.card_draws d where d.pair_id=pair.id) then
    raise exception '尚未收到卡友邀請' using errcode='42501'; end if;
   if pair.choice_a='skip' or pair.choice_b='skip' then raise exception '這張卡片已略過' using errcode='22023'; end if;
   if (case when me=pair.user_a then pair.choice_a else pair.choice_b end) is not null
    and (case when me=pair.user_a then pair.choice_a else pair.choice_b end)<>(case when action_name='respond_yes' then 'yes' else 'skip' end) then
    raise exception '此邀請已回覆' using errcode='22023'; end if;
   update forum_private.card_pairs set
    choice_a=case when me=user_a then case when action_name='respond_yes' then 'yes' else 'skip' end else choice_a end,
    choice_b=case when me=user_b then case when action_name='respond_yes' then 'yes' else 'skip' end else choice_b end
    where id=pair.id;
   update forum_private.card_pairs set matched_at=coalesce(matched_at,clock) where id=pair.id and choice_a='yes' and choice_b='yes';
  end if;
 elsif action_name='unblock' then
  select case when user_a=me then user_b else user_a end into other_user from forum_private.card_pairs where id=pair_id and me in(user_a,user_b);
  if not found then raise exception '找不到封鎖紀錄' using errcode='42501'; end if;
  delete from forum_private.card_blocks where user_id=me and blocked_id=other_user;
 end if;

 select * into my_settings from forum_private.card_settings where user_id=me;
 return jsonb_build_object(
  'enabled',eligible,'opted_in',coalesce(my_settings.enabled,false),'gender',my_settings.gender,'relationship_status',my_settings.relationship_status,
  'suspended',my_settings.suspended_at is not null,'level',coalesce(my_level,1),'server_time',clock,'slot_at',day_start,
  'next_at',case when local_time::time<time '12:00' then day_start+interval '12 hours' else day_start+interval '1 day' end,
  'slots',(select jsonb_agg(jsonb_build_object('key',v.key,'label',v.label,'unlocked',forum_private.card_slot_unlocked(v.key,clock,my_level),
    'used',d.pair_id is not null,'pair_id',d.pair_id) order by v.ord)
   from(values('morning','午夜卡片',1),('noon','午間卡片',2),('bonus','Lv.10 加抽',3)) v(key,label,ord)
   left join forum_private.card_draws d on d.user_id=me and d.draw_date=local_time::date and d.slot=v.key
   where v.key<>'bonus' or coalesce(my_level,1)>=10),
  'cards',coalesce((select jsonb_agg(jsonb_build_object(
    'id',p.id,'slot_at',p.slot_at,'expires_at',p.expires_at,'matched_at',p.matched_at,
    'current',exists(select 1 from forum_private.card_draws d where d.user_id=me and d.pair_id=p.id and d.draw_date=local_time::date),
    'incoming',(case when p.user_a=me then p.choice_b else p.choice_a end)='yes',
    'choice',case when p.user_a=me then p.choice_a else p.choice_b end,
    'available',p.choice_a is distinct from 'skip' and p.choice_b is distinct from 'skip' and
     (p.matched_at is not null or (p.expires_at>clock and eligible and forum_private.card_eligible(pr.id) and os.gender<>my_settings.gender)),
    'person',case when p.matched_at is not null or (eligible and forum_private.card_eligible(pr.id) and os.gender<>my_settings.gender)
     then jsonb_build_object('id',pr.id,'display_name',pr.display_name,'avatar_url',pr.avatar_url,'occupation',pr.occupation,'city',pr.city,'bio',pr.bio) else null end
    ) order by p.slot_at desc)
   from forum_private.card_pairs p
   join public.profiles pr on pr.id=case when p.user_a=me then p.user_b else p.user_a end
   left join forum_private.card_settings os on os.user_id=pr.id
   join auth.users u on u.id=pr.id
   where me in(p.user_a,p.user_b) and p.ended_at is null
    and u.email_confirmed_at is not null and (u.banned_until is null or u.banned_until<=clock)
    and not exists(select 1 from forum_private.card_blocks b where (b.user_id=me and b.blocked_id=pr.id) or (b.user_id=pr.id and b.blocked_id=me))
    and (p.matched_at is not null or (
      (exists(select 1 from forum_private.card_draws d where d.pair_id=p.id and d.user_id=me)
       or (case when p.user_a=me then p.choice_b else p.choice_a end)='yes'
       or not exists(select 1 from forum_private.card_draws d where d.pair_id=p.id))
      and (p.expires_at>clock or exists(select 1 from forum_private.card_draws d where d.pair_id=p.id and d.user_id=me and d.draw_date=local_time::date))
    ))
  ),'[]'::jsonb),
  'blocks',coalesce((select jsonb_agg(jsonb_build_object('id',p.id,'user_id',pr.id,'display_name',pr.display_name))
    from forum_private.card_blocks b join public.profiles pr on pr.id=b.blocked_id
    join lateral(select id from forum_private.card_pairs p where (p.user_a=me and p.user_b=b.blocked_id) or(p.user_b=me and p.user_a=b.blocked_id) order by p.slot_at desc limit 1)p on true
    where b.user_id=me),'[]'::jsonb)
 );
end $$;

create or replace function forum_private.card_report(action_name text,pair_id uuid default null,report_id uuid default null,reason text default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); target uuid; pair forum_private.card_pairs%rowtype; report forum_private.card_status_reports%rowtype;
begin
 if me is null or forum_private.access_level()<1 then raise exception '請先登入並驗證 Email' using errcode='42501';end if;
 perform pg_advisory_xact_lock(42872,914);
 if action_name='report' then
  select * into pair from forum_private.card_pairs p where p.id=pair_id and me in(p.user_a,p.user_b);
  if not found then raise exception '找不到可檢舉的卡片' using errcode='42501';end if;
  if exists(select 1 from forum_private.card_draws d where d.pair_id=pair.id)
   and not exists(select 1 from forum_private.card_draws d where d.pair_id=pair.id and d.user_id=me)
   and (case when pair.user_a=me then pair.choice_b else pair.choice_a end) is distinct from 'yes' then
   raise exception '無法檢舉未收到的卡片' using errcode='42501';end if;
  if reason is null or char_length(btrim(reason)) not between 5 and 1000 then raise exception '請填寫 5～1000 字的具體說明供管理員查核' using errcode='22023';end if;
  target:=case when pair.user_a=me then pair.user_b else pair.user_a end;
  insert into forum_private.card_status_reports(reporter_id,target_id,pair_id,reason) values(me,target,pair.id,btrim(reason))
   on conflict(reporter_id,target_id) where status='pending' do nothing;
  return jsonb_build_object('submitted',true);
 end if;
 if forum_private.access_level()<4 then raise exception '僅管理員可以審核' using errcode='42501';end if;
 if action_name in ('confirm','dismiss') then
  select * into report from forum_private.card_status_reports r where r.id=report_id for update;
  if not found or report.status<>'pending' then raise exception '此檢舉已處理或不存在' using errcode='22023';end if;
  update forum_private.card_status_reports set status=case when action_name='confirm' then 'confirmed' else 'dismissed' end,reviewed_at=statement_timestamp(),reviewed_by=me where id=report.id;
  if action_name='confirm' then
   insert into forum_private.card_settings(user_id,enabled,suspended_at,suspended_by) values(report.target_id,false,statement_timestamp(),me)
    on conflict(user_id) do update set enabled=false,suspended_at=excluded.suspended_at,suspended_by=me;
  end if;
 elsif action_name<>'list' then raise exception '無效操作' using errcode='22023';end if;
 return jsonb_build_object('reports',coalesce((select jsonb_agg(jsonb_build_object('id',r.id,'reason',r.reason,'status',r.status,'created_at',r.created_at,
 'target_name',p.display_name,'reporter_name',rp.display_name) order by r.created_at desc)
 from (select * from forum_private.card_status_reports order by created_at desc limit 100) r
 join public.profiles p on p.id=r.target_id join public.profiles rp on rp.id=r.reporter_id),'[]'::jsonb));
end $$;
revoke all on function forum_private.card_report(text,uuid,uuid,text) from public,anon;
grant execute on function forum_private.card_report(text,uuid,uuid,text) to authenticated;
create or replace function public.forum_card_report(action_name text,pair_id uuid default null,report_id uuid default null,reason text default null) returns jsonb
language sql security invoker set search_path='' as $$select forum_private.card_report(action_name,pair_id,report_id,reason)$$;
revoke all on function public.forum_card_report(text,uuid,uuid,text) from public,anon;
grant execute on function public.forum_card_report(text,uuid,uuid,text) to authenticated;
