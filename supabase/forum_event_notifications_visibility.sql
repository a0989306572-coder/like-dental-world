create policy forum_own_event_notifications on public.forum_notifications for select to authenticated
using (user_id=(select auth.uid()) and (select forum_private.registered_reader()) and
 ((post_id is null and notification_type in ('card_invite','chat_open','card_no_show','card_discipline','post_removed','comment_removed'))
  or (notification_type='announcement' and exists(select 1 from public.posts p where p.id=post_id and p.hidden_at is null))));
create policy forum_read_event_notifications on public.forum_notifications for update to authenticated
using (user_id=(select auth.uid()) and (select forum_private.registered_reader()) and notification_type='announcement')
with check (user_id=(select auth.uid()) and (select forum_private.registered_reader()) and notification_type='announcement');