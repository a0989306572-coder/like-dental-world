CREATE OR REPLACE FUNCTION forum_private.card_eligible(member_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 select exists(select 1 from forum_private.card_settings s join public.profiles p on p.id=s.user_id join auth.users u on u.id=s.user_id
 where s.user_id=member_id and s.enabled and s.suspended_at is null and s.gender in ('male','female')
 and s.relationship_status in ('single','complicated')
 and p.verification_status='approved' and p.profile_completed_at is not null and nullif(btrim(p.avatar_url),'') is not null and nullif(btrim(p.bio),'') is not null
 and u.email_confirmed_at is not null and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=statement_timestamp()))
$function$
;

create or replace function forum_private.card_member() returns uuid
language plpgsql stable security definer set search_path='' as $$
declare me uuid:=auth.uid();
begin
 if me is null then raise exception '請先登入會員帳號' using errcode='42501';end if;
 if not exists(select 1 from public.profiles p where p.id=me and p.verification_status='approved') then
  raise exception '請先通過工作身分認證，管理員亦須認證後才能抽卡' using errcode='42501';end if;
 if forum_private.access_level()<1 then raise exception '請先完成 Email 驗證' using errcode='42501';end if;
 if not exists(select 1 from public.profiles p where p.id=me and p.profile_completed_at is not null
  and nullif(btrim(p.avatar_url),'') is not null and nullif(btrim(p.bio),'') is not null) then
  raise exception '請先完成個人資料與頭像' using errcode='22023';end if;
 return me;
end $$;

-- Opt unverified accounts out; preserve their historic draws, invitations and friendships.
update forum_private.card_settings s set enabled=false where exists(
 select 1 from public.profiles p where p.id=s.user_id and p.verification_status is distinct from 'approved'
);