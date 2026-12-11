"""Exercise the production prefix query with changing recall rankings."""
from pathlib import Path
import json
import re
import sqlite3

root = Path(__file__).resolve().parents[2]
source = (root / 'app/memory/context_snapshot.ep').read_text()
scope_match = re.search(
    r'To session_scope_sql returning Text\.\s*Give back (".*")\.',
    (root / 'app/archive/session_scope.ep').read_text(),
)
assert scope_match, 'Failed to extract session_scope_sql from session_scope.ep'
scope = json.loads(scope_match.group(1))

prior_match = re.search(
    r'Change prior_query to ("WITH candidates .*?") joined with \(group_memory_session_sql\(database, "\?1", "e\.session"\) joined with (".*?")\)\.',
    source,
)
assert prior_match, 'Failed to extract prior_query from context_snapshot.ep'
group_sql = "(EXISTS(SELECT 1 FROM echo_group_sessions mc JOIN echo_group_sessions ms ON ms.group_id=mc.group_id AND ms.revision=mc.revision WHERE mc.session=?1 AND ms.session=e.session) AND (?1=e.session OR 1))"
query = json.loads(prior_match.group(1)) + group_sql + json.loads(prior_match.group(2))

db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE echo_events(sequence INTEGER PRIMARY KEY,session TEXT,event TEXT,kind TEXT,payload TEXT,digest TEXT)')
db.execute('CREATE TABLE echo_group_sessions(session TEXT,group_id TEXT,revision TEXT)')
db.execute('CREATE TABLE echo_active_context(session TEXT,checkpoint TEXT)')
db.execute('CREATE TABLE echo_checkpoints(identity TEXT,source_end TEXT)')

db.execute('INSERT INTO echo_group_sessions VALUES(?,?,?)', ('session-1', 'group-1', 'revision-1'))
db.execute('INSERT INTO echo_group_sessions VALUES(?,?,?)', ('session-rev2', 'group-1', 'revision-2'))
db.execute('INSERT INTO echo_group_sessions VALUES(?,?,?)', ('sibling', 'group-2', 'revision-1'))

record = dict(identity='claim-1', quotation='retained exact passage', source_event='source-1', source_digest='digest-1', runtime_status='current')
eligible = dict(record, quotation='Before. retained exact passage After.')
base_text = 'selected recall, retained verbatim'
payload = dict(run_id='first', revision='revision-1', base=base_text, content=base_text, records=[record])
db.execute('INSERT INTO echo_events VALUES(1,?,?,?,?,?)', ('session-1', 'snapshot-1', 'memory_context_snapshot', json.dumps(payload), 'snapshot-digest'))

def read(records, session='session-1', revision='revision-1'):
    return db.execute(query, (session, revision, 'second', json.dumps(records))).fetchone()

row = read([eligible])
assert row is not None and row[0] == payload['base'], 'A changed semantic ranking must retain an authorised previously selected passage'
assert read([]) is None, 'Revoked/removed sources must invalidate the prefix'
for field in ('source_event', 'source_digest', 'runtime_status'):
    assert read([dict(eligible, **{field: 'changed'})]) is None, field
assert read([dict(eligible, quotation='different words')]) is None
assert read([eligible], session='session-rev2', revision='revision-2') is None
assert read([eligible], session='sibling') is None

# Verified branch ancestry via session_scope_sql can retain only snapshots at or before its endpoint.
branch_query = scope + "SELECT json_extract(e.payload,'$.base') FROM scopes s JOIN echo_events e ON e.session=s.session AND e.sequence<=s.boundary WHERE e.kind='memory_context_snapshot' LIMIT 1;"
db.execute('INSERT INTO echo_events VALUES(2,?,?,?,?,?)', ('branch', 'branch-event', 'session_branch', json.dumps(dict(source='session-1', endpoint='snapshot-1', digest='snapshot-digest', sequence='1', mode='fork')), 'branch-digest'))
assert db.execute(branch_query, ('branch',)).fetchone() == (payload['base'],)
db.execute('UPDATE echo_events SET sequence=3 WHERE event="snapshot-1"')
assert db.execute(branch_query, ('branch',)).fetchone() is None
print('PASS: rank changes retain exact authorised passages; revoked, altered, sibling, revision and ancestry-boundary cases reject retention')
