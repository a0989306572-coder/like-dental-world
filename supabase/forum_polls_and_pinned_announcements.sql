alter table public.posts add column poll_options text[] not null default '{}', add column pinned_at timestamptz;
grant select(poll_options,pinned_at), insert(poll_options) on public.posts to authenticated;
create table forum_private.poll_votes (
 post_id uuid references public.posts(id) on delete cascade,
 voter_id uuid references auth.users(id) on delete cascade,
 option_no integer not null,
 primary key(post_id,voter_id)
);
alter table forum_private.poll_votes enable row level security;
revoke all on forum_private.poll_votes from public,anon,authenticated;
create function forum_private.guard_post_extras() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if (tg_op='INSERT' and new.pinned_at is not null) or
    (tg_op='UPDATE' and new.pinned_at is distinct from old.pinned_at) then
  if forum_private.access_level()<>4 then raise exception '僅管理員可置頂' using errcode='42501'; end if;
 end if;
 if tg_op='UPDATE' and new.poll_options is distinct from old.poll_options then
  raise exception '發表後不可修改投票選項' using errcode='23514';
 end if;
 if tg_op='INSERT' and cardinality(new.poll_options)>0 then
  if not exists(select 1 from public.profiles where id=auth.uid() and level>=7) then
   raise exception 'Lv.7 才可新增投票' using errcode='42501';
  end if;
  if array_ndims(new.poll_options)<>1 or array_lower(new.poll_options,1)<>1 or cardinality(new.poll_options) not between 2 and 5
     or exists(select 1 from unnest(new.poll_options) v where v is null or char_length(btrim(v)) not between 1 and 80)
     or (select count(distinct btrim(v)) from unnest(new.poll_options) v)<>cardinality(new.poll_options) then
    raise exception '投票需要 2～5 個不同選項，每項最多 80 字' using errcode='23514';
  end if;
 end if;
 return new;
end $$;
revoke all on function forum_private.guard_post_extras() from public,anon,authenticated;
create trigger posts_guard_extras before insert or update of pinned_at,poll_options on public.posts
for each row execute function forum_private.guard_post_extras();
create function forum_private.post_extra(target uuid, operation text, choice integer) returns jsonb
language plpgsql security definer set search_path='' as $$
declare options text[]; me uuid:=auth.uid(); pin_use boolean;
begin
 if not forum_private.registered_reader() then raise exception '請先登入' using errcode='42501'; end if;
 select p.poll_options,p.pinned_at is not null into options,pin_use from public.posts p where p.id=target and p.hidden_at is null;
 if not found then raise exception '找不到文章' using errcode='P0002'; end if;
 if operation='toggle_pin' then
  if forum_private.access_level()<>4 then raise exception '僅管理員可置頂' using errcode='42501'; end if;
  update public.posts set pinned_at=case when pinned_at is null then now() end where id=target and hidden_at is null;
 elsif operation='vote' then
  if forum_private.access_level()<1 then raise exception '目前無法投票' using errcode='42501'; end if;
  if choice is null or choice not between 1 and cardinality(options) then raise exception '無效選項' using errcode='22023'; end if;
  insert into forum_private.poll_votes values(target,me,choice) on conflict do nothing;
 elsif operation is distinct from 'results' then raise exception '無效操作' using errcode='22023'; end if;
 return jsonb_build_object('mine',(select option_no from forum_private.poll_votes where post_id=target and voter_id=me),
  'counts',(select coalesce(jsonb_object_agg(option_no,n),'{}'::jsonb) from
     (select option_no,count(*) n from forum_private.poll_votes where post_id=target group by option_no) counted));
end $$;
revoke all on function forum_private.post_extra(uuid,text,integer) from public,anon;
grant execute on function forum_private.post_extra(uuid,text,integer) to authenticated;
create function public.forum_post_extra(target uuid, operation text default 'results', choice integer default null) returns jsonb
language sql security invoker set search_path='' as $$ select forum_private.post_extra(target,operation,choice) $$;
revoke all on function public.forum_post_extra(uuid,text,integer) from public,anon;
grant execute on function public.forum_post_extra(uuid,text,integer) to authenticated;