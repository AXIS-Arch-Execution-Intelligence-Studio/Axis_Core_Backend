"""Removing a user's data from Core (account deletion). The Supabase login is removed by the caller afterwards."""
from psycopg import Connection, sql

from . import oauth as O


def remove_profile(c: Connection, user: dict) -> dict:
    """Deletes the user's profile.
    - Last member of the organization: the whole organization goes (projects, keys, rules, evidence, integrations) through the cascades.
    - Otherwise the organization keeps its data: the user's Slack/GitHub connections are disconnected (their tokens are theirs), keys they created
      are handed to a colleague (a Technical Lead first) so developers' agents keep working, and every other reference to them is cleared.
    -> {"organizationDeleted": bool}"""
    uid, org = user["id"], user["organization_id"]
    heir = c.execute("select id from profile where organization_id=%s and id<>%s order by (role='technical_lead') desc, created_at limit 1", (org, uid)).fetchone()
    if not heir:
        c.execute("delete from organization where id=%s", (org,))          # cascades to profile and everything under it
        c.execute("delete from profile where id=%s", (uid,))               # no-op when the cascade already removed it
        return {"organizationDeleted": True}
    for i in c.execute("select distinct project_id, platform from integration where connected_by=%s", (uid,)).fetchall():
        O.disconnect(c, i["project_id"], i["platform"])
    for fk in c.execute(                                                    # every foreign key to profile that does not cascade
            """select cl.relname as tbl, a.attname as col, a.attnotnull as required
               from pg_constraint con join pg_class cl on cl.oid = con.conrelid
               join pg_attribute a on a.attrelid = con.conrelid and a.attnum = any(con.conkey)
               where con.contype = 'f' and con.confrelid = 'profile'::regclass and con.confdeltype <> 'c'""").fetchall():
        q = sql.SQL("update {t} set {c} = %s where {c} = %s").format(t=sql.Identifier(fk["tbl"]), c=sql.Identifier(fk["col"]))
        c.execute(q, (heir["id"] if fk["required"] else None, uid))
    c.execute("delete from profile where id=%s", (uid,))                   # project_member and oauth_attempt rows cascade
    return {"organizationDeleted": False}
