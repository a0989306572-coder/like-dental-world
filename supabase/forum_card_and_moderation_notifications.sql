alter table public.forum_notifications alter column post_id drop not null;

create function forum_private.notify_forum_event() returns trigger
language plpgsql security definer set search_path='' as $$
declare actor uuid:=auth.uid();
begin
 if tg_table_name='card_pairs' then
  if new.choice_a='yes' and old.choice_a is distinct from 'yes' then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type) values(new.user_b,new.user_a,'card_invite');
  end if;
  if new.choice_b='yes' and old.choice_b is distinct from 'yes' then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type) values(new.user_a,new.user_b,'card_invite');
  end if;
  if new.matched_at is not null and old.matched_at is null then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type)
    values(new.user_a,new.user_b,'chat_open'),(new.user_b,new.user_a,'chat_open');
  end if;
 elsif tg_table_name='card_status_reports' then
  if new.status='confirmed' and old.status is distinct from new.status then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type)
    values(new.target_id,actor,'card_discipline');
  end if;
 elsif tg_table_name='posts' then
  if new.pinned_at is not null and old.pinned_at is null and new.hidden_at is null then
   insert into public.forum_notifications(user_id,post_id,actor_user_id,notification_type)
    select p.id,new.id,actor,'announcement' from public.profiles p join auth.users u on u.id=p.id
    where p.id is distinct from actor and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false)
      and (u.banned_until is null or u.banned_until<=statement_timestamp());
  end if;
  if new.hidden_at is not null and old.hidden_at is null then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type)
    values(new.user_id,actor,'post_removed');
  end if;
 elsif tg_table_name='comments' then
  if new.hidden_at is not null and old.hidden_at is null then
   insert into public.forum_notifications(user_id,actor_user_id,notification_type)
    values(new.user_id,actor,'comment_removed');
  end if;
 end if;
 return new;
end $$;
revoke all on function forum_private.notify_forum_event() from public,anon,authenticated;
create trigger forum_notify_card_invites after update of choice_a,choice_b,matched_at on forum_private.card_pairs
for each row execute function forum_private.notify_forum_event();
create trigger forum_notify_card_discipline after update of status on forum_private.card_status_reports
for each row execute function forum_private.notify_forum_event();
create trigger forum_notify_post_moderation after update of pinned_at,hidden_at on public.posts
for each row execute function forum_private.notify_forum_event();
create trigger forum_notify_comment_moderation after update of hidden_at on public.comments
for each row execute function forum_private.notify_forum_event();