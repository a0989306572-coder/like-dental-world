-- Transaction-only fixtures. Run as database owner; all records are rolled back.

begin;
do $test$
declare
 ids uuid[]:=array[gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid()];
 i integer; data jsonb; pid uuid; pid2 uuid; rid uuid; n integer;
begin
 assert forum_private.card_slot_unlocked('morning','2026-12-01 00:00+08',1);
 assert not forum_private.card_slot_unlocked('noon','2026-12-01 11:59:59+08',10);
 assert forum_private.card_slot_unlocked('noon','2026-12-01 12:00+08',1);
 assert forum_private.card_slot_unlocked('noon','2026-12-01 23:59:59+08',1);
 assert not forum_private.card_slot_unlocked('noon','2026-12-02 00:00+08',1);
 assert not forum_private.card_slot_unlocked('bonus','2026-12-01 00:00+08',9);
 assert forum_private.card_slot_unlocked('bonus','2026-12-01 00:00+08',10);
 for i in 1..8 loop
  insert into auth.users(id,email,email_confirmed_at,is_anonymous) values(ids[i],ids[i]::text||'@example.invalid',now(),false);
  update public.profiles set avatar_url='https://example.invalid/avatar.png',bio='Transaction-only card test',occupation='其他',city='臺北市',district='中山區',profile_completed_at=now() where id=ids[i];
  insert into forum_private.card_settings(user_id,enabled,gender,relationship_status) values(ids[i],i<>5 and i<>8,case when i in(1,3) then 'male' else 'female' end,case when i=4 then 'taken' else 'single' end);
 end loop;
 update public.profiles set level=10 where id=ids[1];
 -- Restrict this transaction's test actors to test candidates, without changing real users.
 insert into forum_private.card_blocks(user_id,blocked_id) select ids[1],id from auth.users where not(id=any(ids));
 insert into forum_private.card_blocks(user_id,blocked_id) values(ids[1],ids[6]),(ids[7],ids[1]);
 perform set_config('request.jwt.claim.sub',ids[1]::text,true);
 data:=public.forum_cards('load');
 assert (data->>'enabled')::boolean and jsonb_array_length(data->'slots')=3;
 assert not exists(select 1 from forum_private.card_draws where user_id=ids[1]);
 data:=public.forum_cards('draw_morning');
 select d.pair_id into pid from forum_private.card_draws d where user_id=ids[1] and slot='morning';
 assert pid is not null;
 assert exists(select 1 from forum_private.card_pairs where id=pid and ids[2] in(user_a,user_b));
 data:=public.forum_cards('draw_morning');
 assert (select count(*) from forum_private.card_draws where user_id=ids[1])=1;
 assert (select pair_id from forum_private.card_draws where user_id=ids[1] and slot='morning')=pid;
 assert not exists(select 1 from forum_private.card_draws where user_id=ids[2]);
 -- No one-way match or private chat; receiving a draw is not an invitation.
 perform set_config('request.jwt.claim.sub',ids[2]::text,true);
 data:=public.forum_cards('load'); assert jsonb_array_length(data->'cards')=0;
 begin perform public.forum_cards('respond_yes',pid); raise exception 'expected missing invitation denial'; exception when insufficient_privilege then null;end;
 begin perform public.forum_direct_chat_media('history',pid); raise exception 'expected chat denial'; exception when insufficient_privilege then null;end;
 begin perform public.forum_cards('draw_bonus'); raise exception 'expected level denial'; exception when invalid_parameter_value then null;end;
 perform set_config('request.jwt.claim.sub',ids[1]::text,true);
 perform public.forum_cards('respond_yes',pid);
 assert (select matched_at is null from forum_private.card_pairs where id=pid);
 perform set_config('request.jwt.claim.sub',ids[2]::text,true);
 data:=public.forum_cards('load');
 assert jsonb_array_length(data->'cards')=1 and (data->'cards'->0->>'incoming')::boolean;
 perform public.forum_cards('respond_yes',pid);
 assert (select matched_at is not null from forum_private.card_pairs where id=pid);
 data:=public.forum_direct_chat_media('history',pid); assert (data->>'active')::boolean;
 -- Existing friends still chat after disabling draw.
 perform public.forum_card_preferences('female','taken',true);
 assert not forum_private.card_eligible(ids[2]);
 assert not (select enabled from forum_private.card_settings where user_id=ids[2]);
 data:=public.forum_direct_chat_media('history',pid); assert (data->>'active')::boolean;
 perform public.forum_card_preferences('female','single',false);
 assert not forum_private.card_eligible(ids[2]);
 -- A new eligible opposite-sex member can use the independent bonus.
 update forum_private.card_settings set enabled=true,relationship_status='complicated' where user_id=ids[8];
 perform set_config('request.jwt.claim.sub',ids[1]::text,true);
 data:=public.forum_cards('draw_bonus');
 select pair_id into pid2 from forum_private.card_draws where user_id=ids[1] and slot='bonus';
 assert pid2 is not null and pid2<>pid;
 assert exists(select 1 from forum_private.card_pairs where id=pid2 and ids[8] in(user_a,user_b));
 perform public.forum_cards('respond_skip',pid2);
 perform public.forum_cards('draw_bonus');
 assert (select count(*) from forum_private.card_draws where user_id=ids[1])=2;
 -- Reports require a real card; only admin adjudication suspends draw.
 perform public.forum_card_report('report',pid2,null,'測試具體說明，供管理員查核');
 assert (select suspended_at is null from forum_private.card_settings where user_id=ids[8]);
 begin perform public.forum_card_report('list'); raise exception 'expected admin denial';exception when insufficient_privilege then null;end;
 select id into rid from forum_private.card_status_reports where reporter_id=ids[1] and target_id=ids[8];
 insert into public.forum_memberships(user_id,staff_role) values(ids[3],'admin') on conflict(user_id) do update set staff_role='admin';
 perform set_config('request.jwt.claim.sub',ids[3]::text,true);
 perform public.forum_card_report('confirm',null,rid);
 assert not forum_private.card_eligible(ids[8]);
 perform set_config('request.jwt.claim.sub',ids[8]::text,true);
 perform public.forum_card_preferences('female','single',true);
 assert not forum_private.card_eligible(ids[8]);
 -- Ended historical pairs and opt-outs never replenish existing slots.
 perform set_config('request.jwt.claim.sub',ids[1]::text,true);
 perform public.forum_cards('end_friend',pid);
 perform public.forum_cards('join',null,false); perform public.forum_cards('join',null,true);
 perform public.forum_cards('draw_morning');
 assert (select pair_id from forum_private.card_draws where user_id=ids[1] and slot='morning')=pid;
 -- Exhaustion consumes no slot; repeat population remains excluded forever.
 update forum_private.card_settings set enabled=true where user_id=ids[2];
 if (statement_timestamp() at time zone 'Asia/Taipei')::time<time '12:00' then
  begin perform public.forum_cards('draw_noon'); raise exception 'expected noon lock';exception when invalid_parameter_value then null;end;
 else perform public.forum_cards('draw_noon'); end if;
 assert not exists(select 1 from forum_private.card_draws where user_id=ids[1] and slot='noon');
update forum_private.card_draws set draw_date=draw_date-2 where user_id=ids[1];
 perform public.forum_cards('draw_morning');
 assert not exists(select 1 from forum_private.card_draws where user_id=ids[1] and draw_date=(statement_timestamp() at time zone 'Asia/Taipei')::date);
end $test$;
rollback;
select 'passed: slot boundaries, eligibility, stable draws, directed quotas, reciprocal invitations, chat access, moderation and historical exclusions; all fixtures rolled back' result;
