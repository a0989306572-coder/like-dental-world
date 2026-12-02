create table forum_private.card_no_show_reports (
 pair_id uuid not null references forum_private.card_pairs(id) on delete cascade,
 reporter_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(),
 primary key(pair_id,reporter_id)
);
alter table forum_private.card_no_show_reports enable row level security;
revoke all on forum_private.card_no_show_reports from public,anon,authenticated;
create function forum_private.report_card_no_show(target_pair uuid) returns boolean
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); target_peer uuid;
begin
 if me is null or forum_private.access_level()<1 then raise exception '請先登入' using errcode='42501'; end if;
 select case when user_a=me then user_b else user_a end into target_peer
 from forum_private.card_pairs where id=target_pair and me in (user_a,user_b)
 and matched_at is not null and ended_at is null for share;
 if not found then raise exception '僅能回報目前的卡友' using errcode='42501'; end if;
 insert into forum_private.card_no_show_reports(pair_id,reporter_id) values(target_pair,me) on conflict do nothing;
 if not found then return false; end if;
 insert into public.forum_notifications(user_id,actor_user_id,notification_type) values(target_peer,me,'card_no_show');
 return true;
end $$;
revoke all on function forum_private.report_card_no_show(uuid) from public,anon;
grant execute on function forum_private.report_card_no_show(uuid) to authenticated;
create function public.forum_report_card_no_show(target_pair uuid) returns boolean
language sql security invoker set search_path='' as $$ select forum_private.report_card_no_show(target_pair) $$;
revoke all on function public.forum_report_card_no_show(uuid) from public,anon;
grant execute on function public.forum_report_card_no_show(uuid) to authenticated;