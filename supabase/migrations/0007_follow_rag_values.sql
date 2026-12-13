-- 0007_follow_rag_values.sql : Core follows the RAG back-end (Rag-Backend staging, migrations 0001..0003).
-- Same 16 tables as 0006. This migration changes allowed values to the RAG ones, adds the columns the RAG worker
-- writes, and prepares the move to the RAG embedding model. Run once, after 0001..0006.
-- The API still shows the frontend its old words (role "Technical Lead", decision "confirm"/"allow"); app/ translates.

-- helper: drop every CHECK constraint on a table whose definition mentions a column (the old ones are unnamed)
create or replace function pg_temp.drop_checks(tbl regclass, col text) returns void language plpgsql as $$
declare con record;
begin
  for con in select conname from pg_constraint
              where conrelid = tbl and contype = 'c' and pg_get_constraintdef(oid) ~ ('\m' || col || '\M') loop
    execute format('alter table %s drop constraint %I', tbl, con.conname);
  end loop;
end $$;

-- 1) roles: technical_lead / project_manager ---------------------------------------------------------
select pg_temp.drop_checks('profile', 'role');
update profile set role = case role when 'Technical Lead' then 'technical_lead' when 'Project Manager' then 'project_manager' else role end;
alter table profile add constraint profile_role_check check (role in ('technical_lead', 'project_manager'));
update project_member m set role = p.role from profile p where p.id = m.profile_id;
select pg_temp.drop_checks('project_member', 'role');
alter table project_member alter column role drop default;
alter table project_member add constraint project_member_role_check check (role in ('technical_lead', 'project_manager'));

-- 2) integration, source -------------------------------------------------------------------------------
select pg_temp.drop_checks('integration', 'status');
alter table integration add constraint integration_status_check check (status in ('active', 'disconnected', 'error'));

select pg_temp.drop_checks('source', 'status');
update source set status = 'parsing' where status = 'processing';
alter table source add constraint source_status_check check (status in ('queued', 'parsing', 'extracting', 'done', 'failed'));
alter table source rename column cursor to sync_cursor;
alter table source
  add column if not exists file_sha256    varchar(64),
  add column if not exists file_format    varchar(10) check (file_format in ('pdf', 'docx', 'md')),
  add column if not exists size_bytes     bigint,
  add column if not exists storage_path   text,             -- {project_id}/{source_id}/{sha256}.{ext} in the private bucket
  add column if not exists uploaded_at    timestamptz,
  add column if not exists heading_method varchar(20),
  add column if not exists created_by     uuid references profile (id);
create unique index if not exists ix_source_document_file on source (project_id, file_sha256) where file_sha256 is not null;
create unique index if not exists ix_source_one_project_per_repo on source (external_id) where source_type = 'github_repo';

-- 3) evidence ------------------------------------------------------------------------------------------
update evidence set item_status = case item_status
    when 'pending' then 'received' when 'processed' then 'extracted' when 'skipped' then 'filtered_out' else item_status end;
select pg_temp.drop_checks('evidence', 'item_status');
alter table evidence alter column item_status set default 'received';
alter table evidence add constraint evidence_item_status_check
  check (item_status in ('received', 'filtered_out', 'extracted', 'failed', 'deleted'));
update evidence set author_role = null where author_role is not null and author_role not in ('member', 'outside', 'bot');
alter table evidence add constraint evidence_author_role_check check (author_role in ('member', 'outside', 'bot'));
alter table evidence
  add column if not exists content_hash  varchar(64),
  add column if not exists heading_path  text[] not null default '{}',
  add column if not exists first_page    integer,
  add column if not exists last_page     integer,
  add column if not exists position      integer;
update evidence set content_hash = encode(sha256(convert_to(content, 'UTF8')), 'hex');
alter table evidence alter column content_hash set not null;
create or replace function evidence_set_hash() returns trigger language plpgsql set search_path = pg_catalog as $$
begin
  NEW.content_hash := encode(sha256(convert_to(NEW.content, 'UTF8')), 'hex');   -- a resent item is a duplicate only if its text is unchanged
  return NEW;
end $$;
create trigger evidence_set_hash before insert or update of content on evidence
  for each row execute function evidence_set_hash();

-- 4) knowledge_node: statuses, embedding model ---------------------------------------------------------
select pg_temp.drop_checks('knowledge_node', 'status');
alter table knowledge_node add constraint knowledge_node_status_check
  check (status in ('pending', 'active', 'awaiting_merge', 'superseded', 'retired'));
select pg_temp.drop_checks('knowledge_node', 'progress');
alter table knowledge_node add constraint knowledge_node_progress_check check (progress in ('not_started', 'in_progress', 'done'));
alter table knowledge_node add column if not exists embedding_model varchar(100);
-- Vectors from the old model (bge-small-en-v1.5) cannot be compared with the new one (granite-embedding-small-english-r2).
-- Clear them; scripts/reembed.py embeds every rule again (until then retrieval falls back to the keyword half).
update knowledge_node set embedding = null, embedding_model = null;
create index if not exists ix_knowledge_node_needs_embedding on knowledge_node (project_id) where embedding is null;
create or replace function knowledge_node_embedding_stale() returns trigger
language plpgsql set search_path = pg_catalog as $$
begin
  if (NEW.title, NEW.body, NEW.related_terms) is distinct from (OLD.title, OLD.body, OLD.related_terms)
     and NEW.embedding::text is not distinct from OLD.embedding::text then
    NEW.embedding := null;
    NEW.embedding_model := null;
  end if;
  return NEW;
end $$;
create trigger knowledge_node_embedding_stale before update of title, body, related_terms on knowledge_node
  for each row execute function knowledge_node_embedding_stale();

-- 5) trace_link types ----------------------------------------------------------------------------------
select pg_temp.drop_checks('trace_link', 'link_type');
update trace_link set link_type = case link_type
    when 'derived_from' then 'refines' when 'related_to' then 'refines' when 'conflicts_with' then 'possible_conflict' else link_type end;
alter table trace_link add constraint trace_link_link_type_check
  check (link_type in ('depends_on', 'applies_to', 'precedes', 'supersedes', 'refines', 'possible_conflict'));
alter table trace_link add constraint trace_link_not_self check (source_node_id <> target_node_id);

-- 6) check_log, hitl_decision, pr_check ----------------------------------------------------------------
select pg_temp.drop_checks('check_log', 'event');
select pg_temp.drop_checks('check_log', 'status');
update check_log set event = case event when 'context' then 'query' else 'prompt' end,      -- 'check' and 'decision' are prompts
                     status = case status when 'allow' then 'ok' when 'confirm' then 'conflict' when 'failed' then 'degraded' else status end;
alter table check_log add constraint check_log_event_check check (event in ('prompt', 'query'));
alter table check_log add constraint check_log_status_check check (status in ('ok', 'conflict', 'degraded'));
alter table check_log alter column file_paths set default '[]'::jsonb;
update check_log set file_paths = '[]'::jsonb where file_paths is null;
alter table check_log alter column file_paths set not null;

update hitl_decision set channel = case when channel in ('elicitation', 'chat') then channel when channel = 'mcp' then 'elicitation' else 'chat' end,
                         question_type = case question_type when 'constraint_conflict' then 'conflict' else question_type end;
alter table hitl_decision alter column channel drop default;
alter table hitl_decision alter column question_type drop default;
select pg_temp.drop_checks('hitl_decision', 'channel');
select pg_temp.drop_checks('hitl_decision', 'question_type');
alter table hitl_decision add constraint hitl_decision_channel_check check (channel in ('elicitation', 'chat'));
alter table hitl_decision add constraint hitl_decision_question_type_check check (question_type in ('conflict', 'possible_conflict'));

select pg_temp.drop_checks('pr_check', 'status');
update pr_check set status = 'queued' where status = 'pending';
alter table pr_check alter column status set default 'queued';
alter table pr_check add constraint pr_check_status_check check (status in ('queued', 'running', 'done', 'partial', 'failed'));
