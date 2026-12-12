"""Trace local AEAD reads, delayed key access and linear refresh leakage."""
import json
import os
import sys
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from event_view import EventView


def main(output):
    v = EventView(7, 2, 2, 5, 'trace-control')
    # f0=4+2X+3X², f1=4+5X+X², with deliberately revealed delta later.
    secret = 4
    value = lambda e, x: (secret + (2, 5)[e]*x + (3, 1)[e]*x*x) % 7
    def event(eid, kind, node, epoch=0, **more):
        return dict(id=eid, kind=kind, node=node, epoch=epoch, **more)
    def snapshot(eid, rid, node, epoch, key):
        context = v.context(node, epoch)
        nonce = os.urandom(12)
        raw = bytes([value(epoch, node+1)])
        blob = nonce + AESGCM(key).encrypt(nonce, raw, v.aad(context))
        with tempfile.TemporaryDirectory(prefix='esh-observation-') as temp:
            path = Path(temp)/'snapshot.bin'
            path.write_bytes(blob)
            disk_snapshot = path.read_bytes()
        assert disk_snapshot == blob
        return event(eid, 'snapshot', node, epoch, record=rid, context=context, ciphertext=disk_snapshot)
    k0, k2 = os.urandom(32), os.urandom(32)
    snap = snapshot('s0', 'old-node0', 0, 0, k0)
    assert v.apply(snap)['row_count'] == 0
    assert v.apply(event('k0', 'key', 0, key=k0))['row_count'] == 1
    assert v.apply(dict(snap, id='s0-again'))['row_count'] == 1
    assert v.apply(event('old1', 'share', 1, value=value(0, 2)))['secret_recoverable'] is False
    assert v.apply(event('k2', 'key', 2, 1, key=k2))['row_count'] == 2
    assert v.apply(snapshot('s2', 'new-node2', 2, 1, k2))['secret_recoverable'] is False
    result = v.apply(event('delta2', 'delta', 2, value=(value(1, 3)-value(0, 3)) % 7))
    assert result['secret_recoverable'] and result['reconstructed_secret'] == secret
    positives = 7
    negative = []
    for name, invalid, exception in [
        ('duplicate-event', event('delta2', 'delta', 2, value=0), ValueError),
        ('invalid-coordinate', event('bad-node', 'share', 5, value=0), ValueError),
        ('invalid-delta-epoch', event('bad-epoch', 'delta', 1, 1, value=0), ValueError),
        ('unknown-kind', event('bad-kind', 'decrypt-all', 0), ValueError),
        ('conflicting-key', event('bad-key', 'key', 0, key=os.urandom(32)), ValueError),
        ('changed-context', dict(snap, id='bad-context', context=dict(v.context(0, 0), session='other')), ValueError),
        ('changed-record', dict(snap, id='bad-record', ciphertext=os.urandom(30)), ValueError),
    ]:
        before = (len(v.ledger), len(v.rows), len(v.seen))
        try:
            v.apply(invalid)
        except exception:
            pass
        else:
            raise AssertionError(name)
        assert before == (len(v.ledger), len(v.rows), len(v.seen))
        negative.append(name)
    bad = EventView(7, 2, 2, 5, 'trace-control')
    bad.apply(dict(snap, id='new-snapshot'))
    try:
        bad.apply(event('wrong-key', 'key', 0, key=os.urandom(32)))
    except InvalidTag:
        pass
    else:
        raise AssertionError('wrong key accepted')
    assert not bad.keys and not bad.rows and len(bad.ledger) == 1
    assert bad.apply(event('right-key', 'key', 0, key=k0))['row_count'] == 1
    negative.append('wrong-key-transactional-rejection')
    # Direct-event labels and snapshot record labels occupy separate namespaces.
    collision = EventView(7, 2, 2, 5, 'trace-control')
    collision.apply(event('old-node0', 'share', 1, value=value(0, 2)))
    collision.apply(dict(snap, id='collision-snapshot'))
    assert collision.apply(event('collision-key', 'key', 0, key=k0))['row_count'] == 2
    negative.append('event-record-label-collision')
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dict(
        scope='synthetic local AEAD events, not production PSS or backup discovery',
        field=7, secret=secret, coefficients=[[2, 3], [5, 1]],
        positive_trace_steps=positives, rejection_controls=negative,
        ledger=v.ledger, matrix_rows=v.rows, actual_values=v.values), indent=2), encoding='utf-8')
    print('7 actual AEAD/linear trace steps, 8 rejection controls and 1 namespace control passed')


if __name__ == '__main__':
    main(sys.argv[1])
