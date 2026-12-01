"""Exercise the access nonce SQL directly, including migration and concurrency."""
import contextlib, concurrent.futures, pathlib, re, sqlite3, tempfile, time
source=(pathlib.Path(__file__).resolve().parents[1]/'src/storage.rs').read_text()
schema=re.search(r'conn\.execute_batch\("(.*?)"\)\?',source,re.S).group(1)
consume=re.search(r'"(INSERT OR IGNORE INTO access_nonces\(.*?WHERE id=\?1)"',source).group(1)
cleanup='DELETE FROM access_nonces WHERE expires<=?1'
now=int(time.time())
with tempfile.TemporaryDirectory() as d:
    path=str(pathlib.Path(d)/'db.sqlite3')
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.executescript(schema)
        db.execute('DROP TABLE access_nonces')
        db.execute('INSERT INTO devices(id,user_id,public_key,created) VALUES(?,?,?,?)',('d','u','pk',now))
        db.execute('INSERT INTO devices(id,user_id,public_key,created,revoked) VALUES(?,?,?,?,?)',('r','u','pk2',now,1))
        db.commit();db.executescript(schema);db.executescript(schema)
        assert db.execute(consume,('d','n',now+121)).rowcount==1
        assert db.execute(consume,('d','n',now+121)).rowcount==0
        assert db.execute(consume,('missing','n',now+121)).rowcount==0
        assert db.execute(consume,('r','n',now+121)).rowcount==1
        assert db.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
        assert db.execute(cleanup,(now+120,)).rowcount==0
        assert db.execute(cleanup,(now+121,)).rowcount==2
    def race(_):
        with contextlib.closing(sqlite3.connect(path,timeout=10)) as db, db:
            db.execute('BEGIN IMMEDIATE');db.execute(cleanup,(now,))
            return db.execute(consume,('d','race',now+121)).rowcount
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(race,range(16)))==1
print('PASS: access nonce migration, expiry, scope, revoked status, no sessions, concurrency')
