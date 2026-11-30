
-- Public comment previews only: <=5 chronological; >5 ranked by total likes.
create or replace function forum_counts.feed_comment_previews(post_ids uuid[]) returns jsonb
language sql stable security definer set search_path='' as $$
with visible as (
 select p.id from public.posts p
 where p.hidden_at is null and p.id=any(coalesce(post_ids[1:100],'{}'::uuid[]))
), candidates as (
 select c.id,c.post_id,c.user_id,left(c.body,240) body,c.created_at,c.parent_id,
 cardinality(c.image_paths) image_count,
 (select count(*) from public.forum_comment_actions a where a.comment_id=c.id and a.kind='like') likes,
 count(*) over(partition by c.post_id) total
 from public.comments c join visible v on v.id=c.post_id
), ranked as (
 select c.*,row_number() over(partition by c.post_id order by
 case when c.total>5 then c.likes else 0 end desc,c.created_at asc,c.id asc) position
 from candidates c
), grouped as (
 select r.post_id,max(r.total) total,
 jsonb_agg(jsonb_build_object(
 'id',r.id,'author_id',r.user_id,'body',r.body,'created_at',r.created_at,'likes',r.likes,
 'is_reply',r.parent_id is not null,'image_count',r.image_count,
 'name',coalesce(p.display_name,'匿名會員'),'avatar_url',p.avatar_url
 ) order by r.position) comments
 from ranked r left join public.profiles p on p.id=r.user_id
 where r.position<=5 group by r.post_id
)
select coalesce(jsonb_agg(jsonb_build_object('post_id',g.post_id,'total',g.total,'comments',g.comments)),'[]'::jsonb)
from grouped g;
$$;
revoke all on function forum_counts.feed_comment_previews(uuid[]) from public;
grant execute on function forum_counts.feed_comment_previews(uuid[]) to anon,authenticated;
create or replace function public.forum_feed_comment_previews(post_ids uuid[]) returns jsonb
language sql stable security invoker set search_path='' as $$
 select forum_counts.feed_comment_previews(post_ids);
$$;
revoke all on function public.forum_feed_comment_previews(uuid[]) from public;
grant execute on function public.forum_feed_comment_previews(uuid[]) to anon,authenticated;
