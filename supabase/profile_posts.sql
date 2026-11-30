-- Own profile lists use caller permissions and existing row-level security.
-- Reading these lists never invokes the daily card matching routine.
create or replace function public.forum_profile_posts(list_name text default 'mine', page_offset integer default 0)
returns setof public.posts
language sql stable security invoker
set search_path = ''
as $$
  select p.*
  from public.posts p
  where (select auth.uid()) is not null
    and p.hidden_at is null
    and (
      (list_name = 'mine' and p.user_id = (select auth.uid()))
      or (list_name = 'following' and exists (
        select 1 from public.forum_post_actions a
        where a.post_id = p.id and a.user_id = (select auth.uid()) and a.kind = 'follow'
      ))
    )
  order by p.created_at desc, p.id desc
  offset greatest(0, least(coalesce(page_offset, 0), 100000))
  limit 31;
$$;
revoke all on function public.forum_profile_posts(text, integer) from public, anon;
grant execute on function public.forum_profile_posts(text, integer) to authenticated;
