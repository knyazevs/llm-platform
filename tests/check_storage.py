"""Run the actual SQLite schema and approval queries extracted from Rust.
A supplementary check when cargo is unavailable, not a replacement for Rust tests.
"""
import pathlib
import re
import sqlite3
import time


def main():
    source = (pathlib.Path(__file__).resolve().parents[1] / 'src/storage.rs').read_text()
    schema = re.search(r'conn\.execute_batch\("(.*?)"\)\?', source, re.S).group(1)
    insert = re.search(r'"(INSERT INTO reviews\(device,.*?revoked=0)"', source).group(1)
    scope = re.search(r'"(SELECT EXISTS\(SELECT 1 FROM reviews.*?\))"', source).group(1)
    now = int(time.time())
    with sqlite3.connect(':memory:') as db:
        db.executescript(schema)
        db.executescript(schema)
        db.execute('INSERT INTO devices(id,user_id,public_key,created) VALUES (?,?,?,?)', ('test', 'user', 'pk', now))
        db.execute(insert, ('test', 'DE', 123, now, now + 60, 'test'))
        assert db.execute(scope, ('test', 'DE', 123, now)).fetchone()[0] == 1
        for args in [('test', 'FR', 123, now), ('test', 'DE', 124, now), ('test', 'DE', 123, now + 60), ('other', 'DE', 123, now)]:
            assert db.execute(scope, args).fetchone()[0] == 0
        assert db.execute(insert, ('other', 'DE', 123, now, now + 60, 'test')).rowcount == 0
        db.execute('UPDATE devices SET revoked=1')
        assert db.execute(scope, ('test', 'DE', 123, now)).fetchone()[0] == 0
        db.execute('UPDATE devices SET revoked=0')
        db.execute('UPDATE reviews SET revoked=1')
        assert db.execute(scope, ('test', 'DE', 123, now)).fetchone()[0] == 0
    print('PASS: schema idempotence, review scope, expiration, revocation')


if __name__ == '__main__':
    main()
