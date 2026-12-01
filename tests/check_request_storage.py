"""Execute the actual Rust schema and nonce SQL with SQLite, no Rust runtime needed."""
import pathlib,re,sqlite3,tempfile,time,concurrent.futures,contextlib
source=(pathlib.Path(__file__).resolve().parents[1]/'src/storage.rs').read_text()
schema=re.search(r'conn\.execute_batch\("(.*?)"\)\?',source,re.S).group(1)
consume=re.search(r'"(INSERT OR IGNORE INTO request_nonces\(.*?d\.revoked=0)"',source).group(1)
now=int(time.time())
with tempfile.TemporaryDirectory() as d:
    path=str(pathlib.Path(d)/'db.sqlite3')
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.executescript(schema.replace('CREATE TABLE IF NOT EXISTS request_nonces(token_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE, nonce_hash TEXT NOT NULL, PRIMARY KEY(token_hash,nonce_hash));',''))
        db.execute('INSERT INTO devices(id,user_id,public_key,created) VALUES(?,?,?,?)',('d','u','pk',now))
        db.execute('INSERT INTO sessions VALUES(?,?,?,?)',('t','d',now+120,0))
        db.commit();db.executescript(schema);db.executescript(schema)
        assert db.execute(consume,('t','first',now)).rowcount==1
        assert db.execute(consume,('t','first',now)).rowcount==0
        assert db.execute(consume,('missing','other',now)).rowcount==0
        assert db.execute(consume,('t','expired',now+120)).rowcount==0
        db.commit()
    def race(_):
        with contextlib.closing(sqlite3.connect(path,timeout=10)) as db, db:
            db.execute('PRAGMA foreign_keys=ON')
            return db.execute(consume,('t','race',now)).rowcount
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(race,range(16)))==1
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute('PRAGMA foreign_keys=ON');db.execute('UPDATE devices SET revoked=1')
        assert db.execute(consume,('t','revoked',now)).rowcount==0
        db.execute('DELETE FROM sessions WHERE token_hash=?',('t',))
        assert db.execute('SELECT count(*) FROM request_nonces').fetchone()[0]==0
print('PASS: legacy schema migration, duplicate nonce, missing/expired/revoked session, concurrent nonce race, cascade')
