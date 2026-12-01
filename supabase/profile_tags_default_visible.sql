alter table forum_private.profile_preferences
 add column if not exists publish_occupation boolean not null default true,
 add column if not exists publish_region boolean not null default true;
create or replace function forum_private.profile_details(action_name text,profile_data jsonb default null) returns jsonb
language plpgsql security definer set search_path='' as $$
declare
 me uuid:=auth.uid(); keep_enabled boolean; prior public.profiles%rowtype;
 settings forum_private.card_settings%rowtype; prefs forum_private.profile_preferences%rowtype;
 value jsonb; flags jsonb; display_value text; avatar_value text; occupation_value text;
 city_value text; district_value text; bio_value text; gender_value text; relationship_value text; mbti_value text;
 publish_gender_value boolean; publish_relationship_value boolean; publish_mbti_value boolean; completed timestamptz;
begin
 if me is null or not forum_private.registered_reader() then raise exception '請先登入會員帳號' using errcode='42501';end if;
 if action_name='load' then
  return (select jsonb_build_object(
   'display_name',p.display_name,'avatar_url',p.avatar_url,'occupation',p.occupation,
   'city',p.city,'district',p.district,'bio',p.bio,'profile_completed_at',p.profile_completed_at,
   'email',u.email,'gender',s.gender,'relationship_status',s.relationship_status,'mbti',x.mbti,
   'public_fields',jsonb_build_object('gender',case when s.gender is null then true else coalesce(x.publish_gender,false) end,
     'relationship_status',case when s.relationship_status is null then true else coalesce(x.publish_relationship,false) end,
     'mbti',case when x.mbti is null then true else x.publish_mbti end,
     'occupation',coalesce(x.publish_occupation,true),'region',coalesce(x.publish_region,true)))
   from public.profiles p join auth.users u on u.id=p.id
   left join forum_private.card_settings s on s.user_id=p.id
   left join forum_private.profile_preferences x on x.user_id=p.id where p.id=me);
 end if;
 -- Preserve existing clients while the consolidated form is rolled out.
 if action_name in ('complete','update') then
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
 end if;
 if action_name is distinct from 'save' then raise exception '無效的操作' using errcode='22023';end if;
 if profile_data is null or jsonb_typeof(profile_data)<>'object' then raise exception '資料格式不正確' using errcode='22023';end if;
 if exists(select 1 from jsonb_object_keys(profile_data) k where k not in
  ('display_name','avatar_url','occupation','city','district','bio','gender','relationship_status','mbti','public_fields')) then
  raise exception '含有不支援的資料欄位' using errcode='22023';end if;
 if exists(select 1 from jsonb_each(profile_data) e where e.key<>'public_fields' and jsonb_typeof(e.value) not in ('string','null')) then
  raise exception '資料格式不正確' using errcode='22023';end if;
 perform pg_advisory_xact_lock(42872,914);
 select * into prior from public.profiles p where p.id=me for update;
 if not found then raise exception '找不到會員資料' using errcode='22023';end if;
 select * into settings from forum_private.card_settings s where s.user_id=me;
 select * into prefs from forum_private.profile_preferences x where x.user_id=me;
 value:=jsonb_build_object('display_name',prior.display_name,'avatar_url',prior.avatar_url,
  'occupation',prior.occupation,'city',prior.city,'district',prior.district,'bio',prior.bio,
  'gender',settings.gender,'relationship_status',settings.relationship_status,'mbti',prefs.mbti) || profile_data;
 display_value:=nullif(btrim(value->>'display_name'),''); avatar_value:=nullif(btrim(value->>'avatar_url'),'');
 occupation_value:=nullif(btrim(value->>'occupation'),''); city_value:=nullif(btrim(value->>'city'),'');
 district_value:=nullif(btrim(value->>'district'),''); bio_value:=nullif(btrim(value->>'bio'),'');
 gender_value:=nullif(btrim(value->>'gender'),''); relationship_value:=nullif(btrim(value->>'relationship_status'),'');
 mbti_value:=nullif(upper(btrim(value->>'mbti')),'');
 if display_value is null or char_length(display_value)>40 then raise exception '請填寫 1～40 字的暱稱' using errcode='22023';end if;
 if char_length(avatar_value)>2048 or char_length(city_value)>30 or char_length(district_value)>30 or char_length(bio_value)>300 then
  raise exception '基本資料超過長度限制' using errcode='22023';end if;
 if occupation_value is not null and occupation_value not in ('牙醫師','牙醫助理','牙體技術師','牙科衛生師','牙醫學生','牙材廠商','診所行政／管理人員','其他') then
  raise exception '職業身分選項無效' using errcode='22023';end if;
 if district_value is not null and city_value is null then raise exception '請先選擇縣市' using errcode='22023';end if;
 if gender_value is not null and gender_value not in ('male','female') then raise exception '性別選項無效' using errcode='22023';end if;
 if relationship_value is not null and relationship_value not in ('single','complicated','taken') then raise exception '感情狀態選項無效' using errcode='22023';end if;
 if mbti_value is not null and mbti_value not in ('INTJ','INTP','ENTJ','ENTP','INFJ','INFP','ENFJ','ENFP','ISTJ','ISFJ','ESTJ','ESFJ','ISTP','ISFP','ESTP','ESFP') then
  raise exception '請選擇有效的 16 型人格' using errcode='22023';end if;
 flags:=coalesce(profile_data->'public_fields','{}'::jsonb);
 if jsonb_typeof(flags)<>'object' then raise exception '公開設定格式不正確' using errcode='22023';end if;
 if exists(select 1 from jsonb_each(flags) e where e.key not in ('gender','relationship_status','mbti','occupation','region') or jsonb_typeof(e.value)<>'boolean') then
  raise exception '公開設定格式不正確' using errcode='22023';end if;
 publish_gender_value:=coalesce((flags->>'gender')::boolean,case when settings.gender is null then true else coalesce(prefs.publish_gender,false) end) and gender_value is not null;
 publish_relationship_value:=coalesce((flags->>'relationship_status')::boolean,case when settings.relationship_status is null then true else coalesce(prefs.publish_relationship,false) end) and relationship_value is not null;
 publish_mbti_value:=coalesce((flags->>'mbti')::boolean,case when prefs.mbti is null then true else coalesce(prefs.publish_mbti,false) end) and mbti_value is not null;
 completed:=prior.profile_completed_at;
 if completed is null and avatar_value is not null and occupation_value is not null and city_value is not null and district_value is not null
  and bio_value is not null and gender_value is not null and relationship_value is not null then completed:=now();end if;
 update public.profiles set display_name=display_value,avatar_url=avatar_value,occupation=occupation_value,
  city=city_value,district=district_value,bio=bio_value,profile_completed_at=completed,updated_at=now() where id=me;
 insert into forum_private.profile_preferences(user_id,mbti,publish_gender,publish_relationship,publish_mbti,publish_occupation,publish_region)
 values(me,mbti_value,publish_gender_value,publish_relationship_value,publish_mbti_value,
  coalesce((flags->>'occupation')::boolean,prefs.publish_occupation,true),
  coalesce((flags->>'region')::boolean,prefs.publish_region,true))
 on conflict(user_id) do update set mbti=excluded.mbti,publish_gender=excluded.publish_gender,
  publish_relationship=excluded.publish_relationship,publish_mbti=excluded.publish_mbti,publish_occupation=excluded.publish_occupation,
  publish_region=excluded.publish_region,updated_at=now();
 insert into forum_private.card_settings(user_id,gender,relationship_status,enabled)
 values(me,gender_value,relationship_value,
  coalesce(settings.enabled,false) and gender_value is not null and coalesce(relationship_value in ('single','complicated'),false)
  and avatar_value is not null and bio_value is not null and prior.verification_status='approved' and settings.suspended_at is null)
 on conflict(user_id) do update set gender=excluded.gender,relationship_status=excluded.relationship_status,enabled=excluded.enabled;
 return jsonb_build_object('saved',true,'profile_completed',completed is not null);
end $$;
revoke all on function forum_private.profile_details(text,jsonb) from public,anon;
grant execute on function forum_private.profile_details(text,jsonb) to authenticated;

-- This read-only endpoint deliberately exposes ONLY fields explicitly published by their owner.
create or replace function forum_private.profile_tags(member_id uuid) returns jsonb
language sql stable security definer set search_path='' as $$
 select coalesce((select jsonb_strip_nulls(jsonb_build_object(
  'gender',case when x.publish_gender then s.gender end,
  'relationship_status',case when x.publish_relationship then s.relationship_status end,
  'mbti',case when x.publish_mbti then x.mbti end,
  'occupation',coalesce(x.publish_occupation,true),
  'region',coalesce(x.publish_region,true)))
 from public.profiles p join auth.users u on u.id=p.id
 left join forum_private.profile_preferences x on x.user_id=p.id
 left join forum_private.card_settings s on s.user_id=p.id
 where p.id=member_id and not coalesce(u.is_anonymous,false)
 and (u.banned_until is null or u.banned_until<=statement_timestamp())), '{}'::jsonb)
$$;
revoke all on function forum_private.profile_tags(uuid) from public;
grant execute on function forum_private.profile_tags(uuid) to anon,authenticated;
create or replace function public.forum_profile_tags(member_id uuid) returns jsonb
language sql stable security invoker set search_path='' as $$ select forum_private.profile_tags(member_id) $$;
revoke all on function public.forum_profile_tags(uuid) from public;
grant execute on function public.forum_profile_tags(uuid) to anon,authenticated;
