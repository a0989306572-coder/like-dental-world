create or replace function forum_private.can_create_level_two_post() returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.profiles where id=auth.uid() and level>=2)
$$;
revoke all on function forum_private.can_create_level_two_post() from public,anon;
grant execute on function forum_private.can_create_level_two_post() to authenticated;
create policy posts_minimum_level_insert on public.posts as restrictive for insert to authenticated
with check ((select forum_private.can_create_level_two_post()));
create policy post_images_require_deidentification on storage.objects as restrictive for insert to authenticated
with check (bucket_id <> 'post-images' or coalesce(user_metadata->>'deidentified','false')='true');

create or replace function forum_private.limit_post_images() returns trigger
language plpgsql set search_path='' as $$
begin
 if cardinality(new.image_paths)>4 then
  raise exception '每篇最多可附 4 張圖片' using errcode='23514';
 end if;
 return new;
end $$;
create trigger posts_limit_four_images before insert or update of image_paths on public.posts
for each row execute function forum_private.limit_post_images();