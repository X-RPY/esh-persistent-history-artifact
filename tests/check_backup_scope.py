"""Fixed-scope SQLite Online Backup experiment with generated known answers."""
import hashlib
import json
import os
import sqlite3
import sys
from zipfile import ZipFile
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

code = Path(__file__).resolve().parents[1] / 'artifact/code'
sys.path[:0] = [str(code / 'config'), str(code)]
from core.aead import encrypt, decrypt
from core.shamir import sample_polynomial, evaluate_polynomial, scalar_to_bytes, interpolate_at_zero


def backup(db, path):
    with closing(sqlite3.connect(path)) as copy:
        db.backup(copy)


def export_catalog(root, catalog, target, threshold):
    """Gate the specified logical catalog for this single-epoch job."""
    keys, records = set(), set()
    for name in catalog:
        uri = (root / (name + '.db')).as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as db:
            keys.update(row[0] for row in db.execute('SELECT i FROM vault'))
            records.update(row[0] for row in db.execute('SELECT i FROM shares'))
    if len(keys & records) >= threshold:
        return False
    with ZipFile(target, 'x') as archive:
        for name in catalog:
            archive.write(root / (name + '.db'), name + '.db')
    return True


def paired_job(root, job):
    poly = sample_polynomial(int.from_bytes(os.urandom(31), 'big'), 2)
    expected = hashlib.sha256(scalar_to_bytes(poly[0])).digest()
    aad = str(job).encode()
    with closing(sqlite3.connect(root/'live.db')) as live:
        live.executescript('CREATE TABLE shares(i INTEGER PRIMARY KEY,c BLOB); CREATE TABLE vault(i INTEGER PRIMARY KEY,k BLOB);')
        for i in range(1,6):
            key = os.urandom(32)
            data = scalar_to_bytes(evaluate_polynomial(poly,i))
            live.execute('INSERT INTO shares VALUES (?,?)',(i,encrypt(key,data,aad+bytes([i]))))
            live.execute('INSERT INTO vault VALUES (?,?)',(i,key))
        live.commit()
        backup(live,root/'before.db')
        live.execute('DELETE FROM vault')
        live.commit()
        assert live.execute('SELECT COUNT(*) FROM vault').fetchone() == (0,)
        backup(live,root/'after.db')
    rows = []
    fixed_records = None
    for catalog in [('after',),('after','before')]:
        keys, records = {}, {}
        for name in catalog:
            uri = (root/(name+'.db')).as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True)) as restore:
                assert restore.execute('PRAGMA integrity_check').fetchone()==('ok',)
                keys.update(restore.execute('SELECT i,k FROM vault'))
                restored_records = dict(restore.execute('SELECT i,c FROM shares'))
                if fixed_records is None:
                    fixed_records = restored_records.copy()
                if restored_records != fixed_records:
                    raise AssertionError('ciphertext bytes changed between paired catalogs')
                records.update(restored_records)
        assert len(records)==5
        points = [(i,int.from_bytes(decrypt(k,records[i],aad+bytes([i])), 'big')) for i,k in keys.items()]
        recovered = len(points)>=3 and hashlib.sha256(scalar_to_bytes(interpolate_at_zero(sorted(points)[:3],2))).digest()==expected
        assert (len(points), recovered)==((0,False) if len(catalog)==1 else (5,True))
        target = root / ('-'.join(catalog) + '.zip')
        exported = export_catalog(root, catalog, target, threshold=3)
        assert exported == target.exists() == (len(catalog) == 1)
        if exported:
            with ZipFile(target) as archive:
                assert archive.namelist() == ['after.db'] and archive.testzip() is None
        rows.append(dict(job=job,catalog=list(catalog),readable=len(points),
                         recovered=recovered,exported=exported, fixed_ciphertexts_verified=True))
    return rows


def check_threshold_boundary(root):
    # Create immutable catalog inputs for the logical 3-of-5 export policy.
    # Each database contains a disjoint subset of keys for the same five rows.
    paired_job(root, 'boundary')
    for name, members in [('pair', (1, 2)), ('third', (3,))]:
        with closing(sqlite3.connect(root/'before.db')) as src:
            backup(src, root/(name+'.db'))
        with closing(sqlite3.connect(root/(name+'.db'))) as db:
            db.executemany('DELETE FROM vault WHERE i=?',
                           [(i,) for i in range(1, 6) if i not in members])
            db.commit()
    accepted = root/'two.zip'
    third_only = root/'third-only.zip'
    refused = root/'three.zip'
    if not export_catalog(root, ('pair',), accepted, 3):
        raise AssertionError('two readable nodes must pass the logical gate')
    if not export_catalog(root, ('third',), third_only, 3):
        raise AssertionError('the third backup must pass when reviewed alone')
    if export_catalog(root, ('pair','third'), refused, 3) or refused.exists():
        raise AssertionError('a third distinct node must block the export')
    with ZipFile(accepted) as archive:
        if archive.namelist() != ['pair.db'] or archive.testzip() is not None:
            raise AssertionError('unexpected export')
        restored = root/'restore.db'
        restored.write_bytes(archive.read('pair.db'))
    with closing(sqlite3.connect(restored.as_uri()+'?mode=ro',uri=True)) as db:
        rows = db.execute('SELECT i,k,c FROM vault JOIN shares USING(i) ORDER BY i').fetchall()
        if [row[0] for row in rows] != [1, 2]:
            raise AssertionError('exported archive has the wrong logical key set')
        for i, key, ciphertext in rows:
            decrypt(key, ciphertext, b'boundary'+bytes([i]))
    with ZipFile(third_only) as archive:
        if archive.namelist() != ['third.db'] or archive.testzip() is not None:
            raise AssertionError('unexpected third-only export')
    return {'individual_pair_exported': True, 'individual_third_exported': True,
            'two_distinct_nodes_exported': True, 'exported_db_readable_nodes': 2,
            'cumulative_three_distinct_nodes_blocked': True,
            'three_distinct_nodes_blocked': True}


if __name__=='__main__':
    rows=[]
    for job in range(30):
        with TemporaryDirectory() as temp:
            rows.extend(paired_job(Path(temp).resolve(),job))
    with TemporaryDirectory() as temp:
        boundary=check_threshold_boundary(Path(temp).resolve())
    result=dict(engine=sqlite3.sqlite_version,unit='paired backup job',rows=rows,
                threshold_control=boundary)
    Path(sys.argv[1]).write_text(json.dumps(result,indent=2),encoding='utf-8')
    print('Checked 60 catalog restores across 30 paired jobs.')
