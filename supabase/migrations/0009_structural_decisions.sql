-- 0009_structural_decisions.sql : a developer's answer to a STRUCTURAL conflict (a file change the architecture canvas does not
-- allow, see app/services/structure.py) has no knowledge rule behind it, so hitl_decision.node_id may be empty.
-- Those answers still link to their check_log row through check_id. Run once, after 0008; safe to run twice.
alter table hitl_decision alter column node_id drop not null;
