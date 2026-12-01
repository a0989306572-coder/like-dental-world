
begin;
do $test$
declare u uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); staff uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); path text; data jsonb; payload jsonb; n integer;
begin
 insert into auth.users(id,email,email_confirmed_at,is_anonymous) values(u,u::text||'@example.invalid',now(),false),(other,other::text||'@example.invalid',now(),false),(staff,staff::text||'@example.invalid',now(),false);
 insert into public.forum_memberships(user_id,staff_role) values(staff,'admin');
 path:=u::text||'/'||req::text||'/'||gen_random_uuid()::text||'.pdf';
 payload:=jsonb_build_object('request_id',req,'email','test@example.invalid','subject','Fixture subject','body','Fixture contact content','consent',true,'version','2026-12-01.1','paths',jsonb_build_array(path));
 perform set_config('request.jwt.claim.sub',u::text,true);set local role authenticated;
 insert into storage.objects(bucket_id,name) values('contact-attachments',path);
 assert forum_private.contact_attachment_access(path,'read');
 begin perform public.forum_contact('submit',payload||'{"consent":false}');raise exception 'expected consent denial';exception when invalid_parameter_value then null;end;
 begin perform public.forum_contact('submit',payload||'{"email":"invalid"}');raise exception 'expected email denial';exception when invalid_parameter_value then null;end;
 begin perform public.forum_contact('submit',payload||'{"subject":""}');raise exception 'expected subject denial';exception when invalid_parameter_value then null;end;
 begin perform public.forum_identity('privacy_request','{"body":"legacy no consent"}');raise exception 'expected legacy denial';exception when invalid_parameter_value then null;end;
 data:=public.forum_contact('submit',payload);assert (data->>'submitted')::boolean;
 data:=public.forum_contact('submit',payload);assert (data->>'submitted')::boolean;
 assert not forum_private.contact_attachment_access(path,'upload'),'submitted attachment immutable';
 begin perform public.forum_contact('submit',payload||'{"subject":"changed"}');raise exception 'expected idempotency conflict';exception when invalid_parameter_value then null;end;
 reset role;
 assert (select count(*)=1 from forum_private.privacy_requests where id=req);
 assert (select consent_at is not null and email='test@example.invalid' and subject='Fixture subject' from forum_private.privacy_requests where id=req);
 perform set_config('request.jwt.claim.sub',other::text,true);set local role authenticated;
 select count(*) into n from storage.objects where bucket_id='contact-attachments' and name=path;assert n=0,'cross-account file read denied';
 begin insert into storage.objects(bucket_id,name) values('contact-attachments',u::text||'/'||gen_random_uuid()::text||'/'||gen_random_uuid()::text||'.pdf');raise exception 'expected upload denial';exception when insufficient_privilege then null;end;
 begin perform public.forum_contact('submit',payload);raise exception 'expected other-account id conflict';exception when invalid_parameter_value then null;end;
 reset role;
 perform set_config('request.jwt.claim.sub',staff::text,true);set local role authenticated;
 select count(*) into n from storage.objects where bucket_id='contact-attachments' and name=path;assert n=1,'admin can read submitted attachments';
 data:=public.forum_identity('privacy_list');assert exists(select 1 from jsonb_array_elements(data)x where x->>'id'=req::text and x->>'subject'='Fixture subject');
 reset role;
 perform set_config('request.jwt.claim.sub','',true);set local role anon;
 select count(*) into n from storage.objects where bucket_id='contact-attachments' and name=path;assert n=0,'public file read denied';
 reset role;
end $test$;
rollback;
select 'passed: required email/subject/consent, legacy bypass denied, private attachment ownership, administrator read and idempotent retry; fixtures rolled back' result;
