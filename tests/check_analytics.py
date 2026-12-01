"""Supplementary SQLite checks using the SQL in storage.rs (no Rust compiler needed)."""
import json
import pathlib
import re
import sqlite3
import time

SOURCE = (pathlib.Path(__file__).resolve().parents[1] / 'src/storage.rs').read_text(encoding='utf-8')
SCHEMA = re.search(r'conn\.execute_batch\("(.*?)"\)\?', SOURCE, re.S).group(1)


def sql(prefix):
    return re.search(r'"(' + re.escape(prefix) + r'[^"\n]*)"', SOURCE).group(1)


def main():
    now = int(time.time())
    with sqlite3.connect(':memory:') as db:
        # Migration from the v0.3 schema: existing records have no replay input.
        db.executescript(SCHEMA.split('CREATE TABLE IF NOT EXISTS event_replay')[0])
        insert = sql('INSERT INTO events(ts,device,stage,country,country_source,asn,score,decision,effective,reasons)')
        def event(ts, decision, effective):
            return db.execute(insert, (ts, 'device-test', 'chat', 'DE', 'test', 123, 40, decision, effective, '[]')).lastrowid
        legacy = event(now, 'allow', 'allow')
        db.commit()
        db.executescript(SCHEMA)
        db.executescript(SCHEMA)
        assert db.execute('SELECT COUNT(*) FROM events').fetchone()[0] == 1
        snap = sql('INSERT INTO event_replay(event_id,input)')
        raw = json.dumps({'network': {'country': 'DE'}, 'changed': False, 'approved': False, 'enrollment': False})
        for i in range(2003):
            row = event(now, 'verify', 'allow')
            db.execute(snap, (row, raw))
        old = event(now - 8*86400, 'deny', 'deny')
        db.execute(snap, (old, raw))
        future = event(now + 100, 'deny', 'deny')
        db.execute(snap, (future, raw))
        db.commit()
        args = (now - 7*86400, now)
        buckets = db.execute(sql('SELECT ts/86400,stage,decision,effective,COUNT(*)'), args).fetchall()
        eligible = db.execute(sql('SELECT COUNT(*) FROM events e JOIN event_replay'), args).fetchone()[0]
        sample = db.execute(sql('SELECT r.input,e.effective FROM events e JOIN event_replay'), (*args, 2000)).fetchall()
        assert sum(b[-1] for b in buckets) == 2004 and eligible == 2003 and len(sample) == 2000
        assert all(effective == 'allow' for _, effective in sample)
        assert db.execute('SELECT COUNT(*) FROM event_replay WHERE event_id=?', (legacy,)).fetchone()[0] == 0
        db.execute(sql('DELETE FROM events WHERE ts<'), (now - 7*86400,))
        assert db.execute('SELECT COUNT(*) FROM event_replay WHERE event_id=?', (old,)).fetchone()[0] == 0
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
        # An event and its replay input must roll back together on failure.
        db.commit()
        try:
            with db:
                new = event(now, 'allow', 'allow')
                db.execute(snap, (new, None))
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError('expected failed insert')
        assert db.execute('SELECT COUNT(*) FROM events WHERE id=?', (new,)).fetchone()[0] == 0
    print('PASS: v0.3 migration, period bounds, replay coverage and cap, retention cascade, atomic rollback')


if __name__ == '__main__':
    main()
