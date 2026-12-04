create or replace function forum_private.can_write_forum_board(board_key text, new_post boolean default true) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare member_access integer:=forum_private.access_level();
begin
 if member_access<1 or not forum_private.can_see_board(board_key) or board_key='未分類' then return false; end if;
 if board_key='公告' then return member_access>=3; end if;
 if new_post and member_access<3 and not exists(select 1 from public.profiles where id=auth.uid() and level>=2) then return false; end if;
 if board_key in ('二手／買賣','團購','徵人／徵工作') and member_access<2 then return false; end if;
 if new_post and board_key='學生事務交流' and member_access<2 and forum_private.board_profession()='牙醫師'
    and (select doctor_post_vip from forum_private.forum_board_settings where singleton) then return false; end if;
 return true;
end $$;
create function forum_private.check_post_board_move() returns trigger
language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is not null and new.board is distinct from old.board
    and not forum_private.can_write_forum_board(new.board,true) then
   raise exception '目前沒有在目的看板發文的權限' using errcode='42501';
 end if;
 return new;
end $$;
revoke all on function forum_private.check_post_board_move() from public,anon,authenticated;
create trigger forum_check_post_board_move before update of board on public.posts
for each row execute function forum_private.check_post_board_move();