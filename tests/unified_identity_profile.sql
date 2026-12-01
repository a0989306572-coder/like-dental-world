-- Transactional fixtures: no real accounts or user data are changed.
begin;
do $$
declare
 owner_id uuid:=gen_random_uuid(); other_id uuid:=gen_random_uuid();
 result jsonb; tags jsonb; old_name text; failed boolean;
begin
 insert into auth.users(id,aud,role,email,email_confirmed_at,raw_user_meta_data,created_at,updated_at)
 values(owner_id,'authenticated','authenticated',owner_id::text||'@example.invalid',now(),jsonb_build_object('display_name','fixture-'||owner_id),now(),now()),
 (other_id,'authenticated','authenticated',other_id::text||'@example.invalid',now(),jsonb_build_object('display_name','fixture-'||other_id),now(),now());
 insert into public.profiles(id,display_name) values(owner_id,'fixture-'||owner_id),(other_id,'fixture-'||other_id)
 on conflict(id) do update set display_name=excluded.display_name;
 perform set_config('request.jwt.claim.sub',owner_id::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',owner_id,'role','authenticated')::text,true);
 result:=public.forum_profile_details('save',jsonb_build_object('display_name','optional-'||left(owner_id::text,8)));
 if not (result->>'saved')::boolean or (result->>'profile_completed')::boolean then raise exception 'Partial save failed';end if;
 result:=public.forum_profile_details('load');
 if result->>'email'<>owner_id::text||'@example.invalid' or result->>'gender' is not null then raise exception 'Own profile read failed';end if;
 if public.forum_profile_tags(owner_id)<>'{}'::jsonb then raise exception 'Empty profile published tags';end if;
 begin
  perform public.forum_profile_details('save','{"display_name":"should-rollback","mbti":"XXXX"}');
  raise exception 'Invalid MBTI accepted';
 exception when sqlstate '22023' then null;end;
 if (public.forum_profile_details('load')->>'display_name')='should-rollback' then raise exception 'Validation was not atomic';end if;
 perform public.forum_profile_details('save','{"gender":"female","relationship_status":"single","mbti":"infp"}');
 if public.forum_profile_tags(owner_id)<>'{}'::jsonb then raise exception 'Private information leaked';end if;
 if public.forum_profile_details('load')->>'mbti'<>'INFP' then raise exception 'MBTI persistence failed';end if;
 perform public.forum_profile_details('save','{"public_fields":{"gender":true,"mbti":true,"relationship_status":false}}');
 tags:=public.forum_profile_tags(owner_id);
 if tags<>'{"gender":"female","mbti":"INFP"}'::jsonb then raise exception 'Published field whitelist failed: %',tags;end if;
 execute 'set local role anon';
 tags:=public.forum_profile_tags(owner_id);
 if tags ? 'email' or tags ? 'relationship_status' then raise exception 'Anonymous public tags leaked private details';end if;
 failed:=false;
 begin perform public.forum_profile_details('load'); exception when insufficient_privilege then failed:=true;end;
 if not failed then raise exception 'Anonymous reader accessed private profile';end if;
 failed:=false;
 begin perform 1 from forum_private.profile_preferences; exception when insufficient_privilege then failed:=true;end;
 if not failed then raise exception 'Anonymous direct access to preferences';end if;
 execute 'reset role';
 perform set_config('request.jwt.claim.sub',other_id::text,true);
 result:=public.forum_profile_details('load');
 if result->>'email'<>other_id::text||'@example.invalid' or result->>'mbti' is not null then raise exception 'Cross-account data leak';end if;
 execute 'set local role authenticated';
 failed:=false;
 begin perform 1 from forum_private.profile_preferences; exception when insufficient_privilege then failed:=true;end;
 if not failed then raise exception 'Authenticated direct access to preferences';end if;
 perform public.forum_profile_details('save','{"display_name":"reader-partial"}');
 execute 'reset role';
 perform set_config('request.jwt.claim.sub',owner_id::text,true);
 begin
  perform public.forum_profile_details('save','{"public_fields":{"email":true}}');
  raise exception 'Unsupported public field accepted';
 exception when sqlstate '22023' then null;end;
 begin
  perform public.forum_profile_details('save','{"verification_status":"approved"}');
  raise exception 'Verification escalation accepted';
 exception when sqlstate '22023' then null;end;
 begin
  perform forum_private.card_member();raise exception 'Unverified member allowed card access';
 exception when sqlstate '42501' then null;end;
 update public.profiles set verification_status='approved' where id=owner_id;
 perform public.forum_profile_details('save','{"avatar_url":"https://example.invalid/avatar.png","occupation":"牙醫師","city":"臺北市","district":"中山區","bio":"fixture","gender":"female","relationship_status":"single"}');
 if not (public.forum_profile_details('load')->>'profile_completed_at') is not null then raise exception 'Full profile not completed';end if;
 if forum_private.card_member()<>owner_id then raise exception 'Verified full profile was blocked';end if;
 update forum_private.card_settings set enabled=true where user_id=owner_id;
 perform public.forum_profile_details('save','{"relationship_status":"taken"}');
 if (select enabled from forum_private.card_settings where user_id=owner_id) then raise exception 'Non-single card access stayed enabled';end if;
 perform public.forum_profile_details('save','{"relationship_status":"single"}');
 if (select enabled from forum_private.card_settings where user_id=owner_id) then raise exception 'Card access automatically re-enabled';end if;
 perform public.forum_profile_details('save','{"gender":"","mbti":"","public_fields":{"gender":true,"mbti":true}}');
 tags:=public.forum_profile_tags(owner_id);
 if tags ? 'gender' or tags ? 'mbti' then raise exception 'Cleared field remained published';end if;
 if (select enabled from forum_private.card_settings where user_id=owner_id) then raise exception 'Missing gender allowed card participation';end if;
 if has_table_privilege('authenticated','forum_private.profile_preferences','UPDATE') then raise exception 'Preferences directly editable';end if;
end $$;
rollback;
select 'passed: partial profiles, owner isolation, explicit public tags, anonymous access, validation rollback, verification and draw safeguards' result;
