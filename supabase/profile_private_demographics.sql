
-- Keep sensitive card demographics private; profile and preference writes commit together.
create or replace function forum_private.profile_details(action_name text,profile_data jsonb default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare me uuid:=auth.uid(); keep_enabled boolean;
begin
 if me is null then raise exception '請先登入會員帳號' using errcode='42501';end if;
 if action_name='load' then
  return coalesce((select jsonb_build_object('gender',s.gender,'relationship_status',s.relationship_status) from forum_private.card_settings s where s.user_id=me),jsonb_build_object('gender',null,'relationship_status',null));
 end if;
 if action_name is null or action_name not in ('complete','update') then raise exception '無效的操作' using errcode='22023';end if;
 if profile_data->>'gender' is null or profile_data->>'gender' not in ('male','female')
  or profile_data->>'relationship_status' is null or profile_data->>'relationship_status' not in ('single','complicated','taken') then
  raise exception '請選擇性別與感情狀態' using errcode='22023';end if;
 perform pg_advisory_xact_lock(42872,914);
 select coalesce(s.enabled,false) into keep_enabled from forum_private.card_settings s where s.user_id=me;
 if action_name='complete' then
  perform public.complete_my_profile(profile_data->>'display_name',profile_data->>'avatar_url',profile_data->>'occupation',profile_data->>'city',profile_data->>'district',profile_data->>'bio');
 else
  perform public.update_my_profile(profile_data->>'display_name',profile_data->>'avatar_url',profile_data->>'occupation',profile_data->>'city',profile_data->>'district',profile_data->>'bio');
 end if;
 insert into forum_private.card_settings(user_id,gender,relationship_status,enabled)
 values(me,profile_data->>'gender',profile_data->>'relationship_status',coalesce(keep_enabled,false) and profile_data->>'relationship_status'<>'taken')
 on conflict(user_id) do update set gender=excluded.gender,relationship_status=excluded.relationship_status,
 enabled=excluded.enabled and forum_private.card_settings.suspended_at is null;
 return jsonb_build_object('saved',true);
end $$;
revoke all on function forum_private.profile_details(text,jsonb) from public,anon;
grant execute on function forum_private.profile_details(text,jsonb) to authenticated;
create or replace function public.forum_profile_details(action_name text default 'load',profile_data jsonb default null) returns jsonb
language sql security invoker set search_path='' as $$ select forum_private.profile_details(action_name,profile_data) $$;
revoke all on function public.forum_profile_details(text,jsonb) from public,anon;
grant execute on function public.forum_profile_details(text,jsonb) to authenticated;
