-- 0008_rag_rule_columns.sql : lets the RAG back-end insert rules into the Core-built database.
-- The RAG worker does not know Core's UI columns knowledge_node.ref, source_type, source_label (NOT NULL), so its INSERT
-- failed. This migration fills them in the database, for ANY writer:
--   1) BEFORE INSERT on knowledge_node: when ref is null, ref = D-/C-/R-/N- + next_node_seq (the same numbering Core uses);
--      source_type / source_label get placeholders ('document', '') until the evidence is linked.
--   2) AFTER INSERT on evidence_link: when the rule still has the placeholder, copy the real source from the evidence's
--      source row (slack_channel -> slack, github_repo -> github, document -> document), label = source name,
--      detail = the section heading path (joined with ' > ') when there is one.
-- Rows Core writes itself (ref, source_* given) are not touched. Run once, after 0007; safe to run twice.

create or replace function knowledge_node_fill_ref() returns trigger language plpgsql as $$
begin
  if NEW.ref is null then
    NEW.ref := case NEW.kind when 'requirement' then 'R-' when 'constraint' then 'C-' when 'decision' then 'D-' else 'N-' end
               || next_node_seq(NEW.project_id);
  end if;
  NEW.source_type  := coalesce(NEW.source_type, 'document');
  NEW.source_label := coalesce(NEW.source_label, '');
  NEW.source_detail := coalesce(NEW.source_detail, '');
  return NEW;
end $$;
drop trigger if exists knowledge_node_fill_ref on knowledge_node;
create trigger knowledge_node_fill_ref before insert on knowledge_node
  for each row execute function knowledge_node_fill_ref();

create or replace function evidence_link_fill_source() returns trigger language plpgsql as $$
begin
  update knowledge_node n
     set source_type  = case s.source_type when 'slack_channel' then 'slack' when 'github_repo' then 'github' else 'document' end,
         source_label = left(s.name, 500),
         source_detail = left(array_to_string(e.heading_path, ' > '), 500)
    from evidence e join source s on s.id = e.source_id
   where e.id = NEW.evidence_id and n.id = NEW.node_id and n.source_label = '';
  return NEW;
end $$;
drop trigger if exists evidence_link_fill_source on evidence_link;
create trigger evidence_link_fill_source after insert on evidence_link
  for each row execute function evidence_link_fill_source();
