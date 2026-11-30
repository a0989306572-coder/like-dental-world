
-- Extend existing likes without deleting existing reactions, follows or comments.
alter table public.forum_post_actions add column reaction text not null default 'like'
  check (reaction in ('laugh','angry','cry','heart','surprise','like'));
grant insert (user_id,reaction), update (reaction) on public.forum_post_actions to authenticated;
create policy forum_update_own_reaction on public.forum_post_actions for update to authenticated
using (user_id=(select auth.uid()) and kind='like' and (select forum_private.access_level())>=1
  and exists(select 1 from public.posts p where p.id=post_id and p.hidden_at is null))
with check (user_id=(select auth.uid()) and kind='like' and (select forum_private.access_level())>=1
  and exists(select 1 from public.posts p where p.id=post_id and p.hidden_at is null));
create index forum_post_actions_post_kind on public.forum_post_actions(post_id,kind);

alter table public.comments add column parent_id uuid;
alter table public.comments add constraint comments_id_post_unique unique(id,post_id);
alter table public.comments add constraint comments_parent_same_post
  foreign key(parent_id,post_id) references public.comments(id,post_id) on delete cascade;
alter table public.comments add constraint comments_no_self_reply check(parent_id is null or parent_id<>id);
create index comments_parent_post on public.comments(parent_id,post_id);
grant insert(parent_id) on public.comments to authenticated;

create or replace function forum_private.keep_comment_thread() returns trigger
language plpgsql set search_path='' as $$
begin
  if new.parent_id is distinct from old.parent_id or new.post_id<>old.post_id or new.user_id<>old.user_id then
    raise exception 'Comment thread and author cannot be changed' using errcode='23514';
  end if;
  return new;
end; $$;
revoke all on function forum_private.keep_comment_thread() from public,anon,authenticated;
create trigger comments_keep_thread before update on public.comments
for each row execute function forum_private.keep_comment_thread();

-- Existing comment like policies allowed unverified users. Match membership/post visibility.
drop policy "會員新增自己的留言按讚" on public.forum_comment_actions;
create policy "會員新增自己的留言按讚" on public.forum_comment_actions for insert to authenticated
with check(user_id=(select auth.uid()) and (select forum_private.access_level())>=1
 and exists(select 1 from public.comments c join public.posts p on p.id=c.post_id
 where c.id=comment_id and p.hidden_at is null));
create index forum_comment_actions_comment on public.forum_comment_actions(comment_id);

create schema if not exists forum_counts;
revoke all on schema forum_counts from public;
grant usage on schema forum_counts to anon,authenticated;

-- Counts only; never expose other members' individual reactions or hidden content.
create or replace function forum_counts.article_stats(post_ids uuid[]) returns jsonb
language sql stable security definer set search_path='' as $$
select coalesce(jsonb_agg(jsonb_build_object(
 'post_id',p.id,
 'reactions',coalesce((select jsonb_object_agg(r.reaction,r.n) from
   (select a.reaction,count(*) as n from public.forum_post_actions a
    where a.post_id=p.id and a.kind='like' group by a.reaction)r),'{}'::jsonb),
 'mine',(select a.reaction from public.forum_post_actions a
    where a.post_id=p.id and a.kind='like' and a.user_id=auth.uid()),
 'comments',(select count(*) from public.comments c where c.post_id=p.id)
)),'[]'::jsonb)
from public.posts p where p.hidden_at is null
and p.id=any(coalesce(post_ids[1:500],'{}'::uuid[]));
$$;
revoke all on function forum_counts.article_stats(uuid[]) from public;
grant execute on function forum_counts.article_stats(uuid[]) to anon,authenticated;
create or replace function public.forum_article_stats(post_ids uuid[]) returns jsonb
language sql stable security invoker set search_path='' as $$
 select forum_counts.article_stats(post_ids);
$$;
revoke all on function public.forum_article_stats(uuid[]) from public;
grant execute on function public.forum_article_stats(uuid[]) to anon,authenticated;

create or replace function forum_counts.comment_stats(comment_ids uuid[]) returns jsonb
language sql stable security definer set search_path='' as $$
select coalesce(jsonb_agg(jsonb_build_object('comment_id',c.id,
 'likes',(select count(*) from public.forum_comment_actions a where a.comment_id=c.id and a.kind='like'),
 'mine',exists(select 1 from public.forum_comment_actions a where a.comment_id=c.id and a.user_id=auth.uid() and a.kind='like')
)),'[]'::jsonb)
from public.comments c join public.posts p on p.id=c.post_id
where p.hidden_at is null and c.id=any(coalesce(comment_ids[1:500],'{}'::uuid[]));
$$;
revoke all on function forum_counts.comment_stats(uuid[]) from public;
grant execute on function forum_counts.comment_stats(uuid[]) to anon,authenticated;
create or replace function public.forum_comment_stats(comment_ids uuid[]) returns jsonb
language sql stable security invoker set search_path='' as $$
 select forum_counts.comment_stats(comment_ids);
$$;
revoke all on function public.forum_comment_stats(uuid[]) from public;
grant execute on function public.forum_comment_stats(uuid[]) to anon,authenticated;

-- Include the replied-to member in existing new-comment notifications; deduplicate recipients.
create or replace function forum_private.notify_forum_comment() returns trigger
language plpgsql security definer set search_path='' as $$
begin
 insert into public.forum_notifications(user_id,post_id,comment_id,actor_user_id,notification_type)
 select r.user_id,new.post_id,new.id,new.user_id,'new_comment' from (
   select p.user_id from public.posts p where p.id=new.post_id and p.hidden_at is null
   union select a.user_id from public.forum_post_actions a where a.post_id=new.post_id and a.kind='follow'
   union select c.user_id from public.comments c where c.id=new.parent_id and c.post_id=new.post_id
 )r where r.user_id<>new.user_id;
 return new;
end; $$;
