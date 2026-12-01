"""Supplemental SQL checks using the exact schema and statements from Rust."""
import pathlib, re, sqlite3, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
src = (ROOT / 'src/chat_history.rs').read_text(encoding='utf-8')
schema = re.search(r'const SCHEMA: &str = "(.*?)";', src, re.S)[1]
insert = re.search(r'"(INSERT INTO conversations[^"\n]+)"', src)[1]
update = re.search(r'"(UPDATE conversations[^"\n]+)"', src)[1]
with tempfile.TemporaryDirectory() as d:
    db = sqlite3.connect(pathlib.Path(d) / 'history.sqlite3')
    db.executescript(schema); db.executescript(schema)
    row = ('demo', 'server', 'device', 'workspace', 'model', 100, 'g1', '[]')
    db.execute(insert, row)
    assert db.execute(update, ('[1]', 101, 'demo', 0, 'g1')).rowcount == 1
    assert db.execute(update, ('[2]', 102, 'demo', 0, 'g1')).rowcount == 0
    assert db.execute('SELECT messages,revision FROM conversations').fetchone() == ('[1]',1)
    db.execute('DELETE FROM conversations WHERE id=?', ('demo',))
    db.execute(insert, (*row[:6], 'g2', '[]'))
    assert db.execute(update, ('[3]', 103, 'demo', 0, 'g1')).rowcount == 0
    assert db.execute(update, ('[4]', 104, 'demo', 0, 'g2')).rowcount == 1
    db.commit(); db.close()
print('PASS: history schema, optimistic update, stale writer, delete/recreate generation guard')
