
alter table public.comments add column image_paths text[] not null default '{}';
alter table public.comments add constraint comments_image_count check(cardinality(image_paths)<=4 and array_position(image_paths,null) is null);
alter table public.comments drop constraint comments_body_check;
alter table public.comments add constraint comments_body_check check(char_length(body)<=5000 and (char_length(btrim(body))>=1 or cardinality(image_paths)>0));
grant insert(image_paths) on public.comments to authenticated;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('comment-images','comment-images',false,5242880,array['image/jpeg','image/png','image/webp']);

create or replace function forum_private.validate_comment_images() returns trigger
language plpgsql security definer set search_path='' as $$
declare path text;
begin
 if tg_op='UPDATE' then
  if new.image_paths is not distinct from old.image_paths then return new; end if;
 end if;
 if cardinality(new.image_paths)>4 or array_position(new.image_paths,null) is not null then
  raise exception '每則留言最多 4 張圖片' using errcode='23514';
 end if;
 if (select count(distinct p) from unnest(new.image_paths)p)<>cardinality(new.image_paths) then
  raise exception '留言圖片不可重複' using errcode='23514';
 end if;
 foreach path in array new.image_paths loop
  if path !~ ('^'||new.user_id::text||'/[a-f0-9-]{36}\.(jpg|jpeg|png|webp)$')
   or not exists(select 1 from storage.objects o where o.bucket_id='comment-images' and o.name=path) then
   raise exception '圖片尚未上傳或不屬於留言作者' using errcode='23514';
  end if;
 end loop;
 return new;
end; $$;
revoke all on function forum_private.validate_comment_images() from public,anon,authenticated;
create trigger comments_validate_images before insert or update of image_paths on public.comments
for each row execute function forum_private.validate_comment_images();

create or replace function forum_private.comment_image_in_use(object_path text) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.comments c where object_path=any(c.image_paths));
$$;
revoke all on function forum_private.comment_image_in_use(text) from public,anon;
grant execute on function forum_private.comment_image_in_use(text) to authenticated;

create policy comment_images_member_upload on storage.objects for insert to authenticated
with check(bucket_id='comment-images' and (select forum_private.access_level())>=1
 and (storage.foldername(name))[1]=(select auth.uid())::text
 and name ~ '^[a-f0-9-]{36}/[a-f0-9-]{36}\.(jpg|jpeg|png|webp)$');
create policy comment_images_visible_read on storage.objects for select to anon,authenticated
using(bucket_id='comment-images' and (
 (storage.foldername(name))[1]=(select auth.uid())::text
 or exists(select 1 from public.comments c join public.posts p on p.id=c.post_id
  where p.hidden_at is null and name=any(c.image_paths))
));
create policy comment_images_unused_owner_delete on storage.objects for delete to authenticated
using(bucket_id='comment-images' and (select forum_private.access_level())>=1
 and (storage.foldername(name))[1]=(select auth.uid())::text
 and not forum_private.comment_image_in_use(name));
