create or replace function forum_private.profile_tags(member_id uuid) returns jsonb
language sql stable security definer set search_path='' as $$
 select coalesce((select jsonb_strip_nulls(jsonb_build_object(
  'gender',case when x.publish_gender then s.gender end,
  'relationship_status',case when x.publish_relationship then s.relationship_status end,
  'mbti',case when x.publish_mbti then x.mbti end,
  'identity_level',case
    when x.user_id is null and p.profile_completed_at is null then 'visitor'
    when p.verification_status='approved' then 'verified'
    else 'unverified'
  end,
  'occupation',coalesce(x.publish_occupation,true),
  'region',coalesce(x.publish_region,true)))
 from public.profiles p join auth.users u on u.id=p.id
 left join forum_private.profile_preferences x on x.user_id=p.id
 left join forum_private.card_settings s on s.user_id=p.id
 where p.id=member_id and not coalesce(u.is_anonymous,false)
 and (u.banned_until is null or u.banned_until<=statement_timestamp())), '{}'::jsonb)
$$;
