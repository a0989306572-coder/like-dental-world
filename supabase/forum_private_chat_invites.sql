create table forum_private.card_chat_invites (
 pair_id uuid not null references forum_private.card_pairs(id) on delete cascade,
 reporter_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(),
 primary key(pair_id,reporter_id)
);
alter table forum_private.card_chat_invites enable row level security;
revoke all on forum_private.card_chat_invites from public,anon,authenticated;
create function forum_private.invite_card_chat(target_pair uuid) returns boolean
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); target_peer uuid;
begin
 if me is null or forum_private.access_level()<1 then raise exception '請先登入' using errcode='42501'; end if;
 select case when user_a=me then user_b else user_a end into target_peer
 from forum_private.card_pairs where id=target_pair and me in (user_a,user_b)
 and matched_at is not null and ended_at is null for share;
 if not found then raise exception '僅能邀請目前的卡友' using errcode='42501'; end if;
 insert into forum_private.card_chat_invites(pair_id,reporter_id) values(target_pair,me) on conflict do nothing;
 if not found then return false; end if;
 insert into public.forum_notifications(user_id,actor_user_id,notification_type) values(target_peer,me,'chat_invite');
 return true;
end $$;
revoke all on function forum_private.invite_card_chat(uuid) from public,anon;
grant execute on function forum_private.invite_card_chat(uuid) to authenticated;
create function public.forum_invite_card_chat(target_pair uuid) returns boolean
language sql security invoker set search_path='' as $$ select forum_private.invite_card_chat(target_pair) $$;
revoke all on function public.forum_invite_card_chat(uuid) from public,anon;
grant execute on function public.forum_invite_card_chat(uuid) to authenticated;
create policy forum_own_chat_invites on public.forum_notifications for select to authenticated
using (user_id=(select auth.uid()) and (select forum_private.registered_reader()) and notification_type='chat_invite');