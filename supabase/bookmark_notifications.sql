-- Bookmarks save an article without subscribing to its comment notifications.
-- Keep notifying the article author and the person whose comment is replied to.
create or replace function forum_private.notify_forum_comment()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
 insert into public.forum_notifications(user_id,post_id,comment_id,actor_user_id,notification_type)
 select r.user_id,new.post_id,new.id,new.user_id,'new_comment' from (
   select p.user_id from public.posts p where p.id=new.post_id and p.hidden_at is null
   union select c.user_id from public.comments c where c.id=new.parent_id and c.post_id=new.post_id
 ) r where r.user_id<>new.user_id;
 return new;
end;
$$;
