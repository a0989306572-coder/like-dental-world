insert into public.forum_boards(board_key,label,sort_order,archived) values
('公告','公告',1,false),
('理財','理財',2,false),
('二手／買賣','二手／買賣',3,false),
('團購','團購',4,false),
('徵人／徵工作','徵人／徵工作',5,false),
('開業','開業',6,false),
('健保申報／職涯','健保申報／職涯',7,false),
('課程／進修','課程／進修',8,false),
('交友','交友',9,false),
('八卦閒聊','八卦閒聊',10,false),
('生活／吃喝玩樂','生活／吃喝玩樂',11,false),
('學生事務交流','學生事務交流',12,false),
('男醫版','男醫版',13,false),
('女醫版','女醫版',14,false),
('牙助專版','牙助專版',15,false),
('學生專版','學生專版',16,false),
('牙技師專版','牙技師專版',17,false),
('廠商專版','廠商專版',18,false)
on conflict(board_key) do update set label=excluded.label,sort_order=excluded.sort_order,archived=false;
update public.forum_boards set archived=true where board_key not in ('公告','理財','二手／買賣','團購','徵人／徵工作','開業','健保申報／職涯','課程／進修','交友','八卦閒聊','生活／吃喝玩樂','學生事務交流','男醫版','女醫版','牙助專版','學生專版','牙技師專版','廠商專版');
revoke insert(label), update(label,archived) on public.forum_boards from authenticated;
drop policy forum_admin_create_board on public.forum_boards;
drop policy forum_admin_edit_board_labels on public.forum_boards;

create table forum_private.forum_board_settings (
 singleton boolean primary key default true check(singleton),
 doctor_post_vip boolean not null default false
);
insert into forum_private.forum_board_settings default values;
alter table forum_private.forum_board_settings enable row level security;
revoke all on forum_private.forum_board_settings from public,anon,authenticated;

create function forum_private.board_profession() returns text
language sql stable security definer set search_path='' as $$
 select coalesce(
   (select a.occupation from forum_private.identity_applications a where a.user_id=p.id and a.status='approved'
      order by a.reviewed_at desc nulls last,a.submitted_at desc limit 1),
   p.occupation)
 from public.profiles p where p.id=auth.uid() and (p.verification_status='approved' or forum_private.access_level()>=3)
$$;
revoke all on function forum_private.board_profession() from public,anon,authenticated;

create function forum_private.can_see_board(board_key text) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare profession text; member_level integer; gender_value text;
begin
 if board_key in ('公告','理財','二手／買賣','團購','徵人／徵工作','開業','健保申報／職涯','課程／進修','交友','八卦閒聊','生活／吃喝玩樂','未分類') then return true; end if;
 if not forum_private.registered_reader() then return false; end if;
 profession:=forum_private.board_profession();
 if board_key='學生事務交流' then return coalesce(profession in ('牙醫師','牙醫學生'),false); end if;
 select p.level,s.gender into member_level,gender_value from public.profiles p
 left join forum_private.card_settings s on s.user_id=p.id where p.id=auth.uid();
 if coalesce(member_level,0)<10 and forum_private.access_level()<3 then return false; end if;
 return coalesce(case board_key
  when '男醫版' then profession='牙醫師' and gender_value='male'
  when '女醫版' then profession='牙醫師' and gender_value='female'
  when '牙助專版' then profession='牙醫助理'
  when '學生專版' then profession='牙醫學生'
  when '牙技師專版' then profession='牙體技術師'
  when '廠商專版' then profession='牙材廠商'
  else false end,false);
end $$;
revoke all on function forum_private.can_see_board(text) from public;
grant execute on function forum_private.can_see_board(text) to anon,authenticated;

create function forum_private.can_write_forum_board(board_key text, new_post boolean default true) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare member_access integer:=forum_private.access_level();
begin
 if member_access<1 or not forum_private.can_see_board(board_key) or board_key='未分類' then return false; end if;
 if board_key='公告' then return member_access>=3; end if;
 if new_post and member_access<3 and not exists(select 1 from public.profiles where id=auth.uid() and level>=2) then return false; end if;
 if board_key in ('二手／買賣','團購','徵人／徵工作') and member_access<2 then return false; end if;
 if board_key='學生事務交流' and member_access<2 and forum_private.board_profession()='牙醫師'
    and (select doctor_post_vip from forum_private.forum_board_settings where singleton) then return false; end if;
 return true;
end $$;
revoke all on function forum_private.can_write_forum_board(text,boolean) from public;
grant execute on function forum_private.can_write_forum_board(text,boolean) to anon,authenticated;

alter policy forum_read_board_labels on public.forum_boards using(not archived and forum_private.can_see_board(board_key));
create policy forum_post_board_read on public.posts as restrictive for select to authenticated using(forum_private.can_see_board(board));
alter policy posts_minimum_level_insert on public.posts with check(forum_private.can_write_forum_board(board,true));
create policy forum_post_board_edit on public.posts as restrictive for update to authenticated
using(forum_private.can_see_board(board)) with check(forum_private.can_write_forum_board(board,false));
create policy forum_comment_board_read on public.comments as restrictive for select to authenticated
using(exists(select 1 from public.posts p where p.id=post_id));

create or replace function forum_private.guest_feed() returns jsonb language sql stable security definer set search_path='' as $$
 select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'user_id',p.user_id,'title',p.title,'body',left(p.body,100),
 'board',p.board,'created_at',p.created_at,'pinned_at',p.pinned_at) order by p.pinned_at desc nulls last,p.created_at desc,p.id desc),'[]'::jsonb)
 from(select * from public.posts where hidden_at is null and forum_private.can_see_board(board)
 order by pinned_at desc nulls last,created_at desc,id desc limit 100)p
$$;

create function public.forum_board_choices() returns table(board_key text,label text,writable boolean,editable boolean)
language sql stable security invoker set search_path='' as $$
 select b.board_key,b.label,forum_private.can_write_forum_board(b.board_key,true),forum_private.can_write_forum_board(b.board_key,false)
 from public.forum_boards b where not b.archived order by b.sort_order,b.label
$$;
revoke all on function public.forum_board_choices() from public;
grant execute on function public.forum_board_choices() to anon,authenticated;

create function forum_private.board_vip_setting(setting boolean) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if forum_private.access_level()<>4 then raise exception '僅管理員可設定' using errcode='42501'; end if;
 if setting is not null then update forum_private.forum_board_settings set doctor_post_vip=setting where singleton; end if;
 return (select doctor_post_vip from forum_private.forum_board_settings where singleton);
end $$;
revoke all on function forum_private.board_vip_setting(boolean) from public,anon;
grant execute on function forum_private.board_vip_setting(boolean) to authenticated;
create function public.forum_board_vip_setting(setting boolean default null) returns boolean
language sql security invoker set search_path='' as $$ select forum_private.board_vip_setting(setting) $$;
revoke all on function public.forum_board_vip_setting(boolean) from public,anon;
grant execute on function public.forum_board_vip_setting(boolean) to authenticated;

create or replace function forum_private.post_extra(target uuid, operation text, choice integer) returns jsonb
language plpgsql security definer set search_path='' as $$
declare options text[]; me uuid:=auth.uid(); pin_use boolean;
begin
 if not forum_private.registered_reader() then raise exception '請先登入' using errcode='42501'; end if;
 select p.poll_options,p.pinned_at is not null into options,pin_use from public.posts p where p.id=target and p.hidden_at is null and forum_private.can_see_board(p.board);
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
