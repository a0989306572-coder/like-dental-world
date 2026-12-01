
begin;
do $test$
declare ids uuid[]:=array[gen_random_uuid(),gen_random_uuid(),gen_random_uuid()];i integer;role_name text;state text;action text; result jsonb;
begin
 for i in 1..3 loop
  insert into auth.users(id,email,email_confirmed_at,is_anonymous) values(ids[i],ids[i]::text||'@example.invalid',now(),false);
  update public.profiles set avatar_url='https://example.invalid/a.png',bio='Fixture',profile_completed_at=now() where id=ids[i];
  if i<3 then insert into public.forum_memberships(user_id,staff_role) values(ids[i],case when i=1 then 'admin' else 'moderator' end);end if;
  insert into forum_private.card_settings(user_id,enabled,gender,relationship_status) values(ids[i],true,'male','single');
  perform set_config('request.jwt.claim.sub',ids[i]::text,true);
  for state in select unnest(array['unverified','pending','rejected']) loop
   update public.profiles set verification_status=state where id=ids[i];
   assert not forum_private.card_eligible(ids[i]),'unverified staff must not be drawn';
   foreach action in array array['load','draw_morning','draw_noon','draw_bonus','join'] loop
    begin perform public.forum_cards(action,null,true);raise exception 'expected verification denial';exception when insufficient_privilege then null;end;
   end loop;
  end loop;
  if i=1 then
   assert forum_private.access_level()=4,'admin authority remains';
   result:=public.forum_card_report('list');assert result ? 'reports','admin reports remain accessible';
  end if;
  update public.profiles set verification_status='approved' where id=ids[i];
  assert forum_private.card_eligible(ids[i]),'verified account eligible';
  assert forum_private.card_member()=ids[i],'verified member allowed';
  result:=public.forum_cards('load');assert (result->>'enabled')::boolean;
 end loop;
end $test$;
rollback;
select 'passed: unverified/pending/rejected administrators, moderators and ordinary members cannot draw or be drawn; approved accounts pass; administration remains available; fixtures rolled back' result;
