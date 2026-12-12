"""Replay actual AEAD snapshot/key events into a fixed linear-observation view.

The adapter validates event structure and context and decrypts before adding a
row. It cannot discover unreported observations, validate a malicious PSS share,
or decide whether a backup contains a key. Events must describe one fixed,
declared linear experiment; rank output is not an adaptive security theorem.
"""
import hashlib
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from linear_exposure import LinearView


class EventView:
    def __init__(self, q, epochs, threshold, nodes, session):
        self.model = LinearView(q, epochs, threshold)
        if type(nodes) is not int or not threshold < nodes < q or not isinstance(session, str) or not session:
            raise ValueError('invalid committee/session')
        self.nodes, self.session = nodes, session
        self.records, self.keys, self.observed = {}, {}, {}
        self.rows, self.values, self.ledger, self.seen = [], [], [], set()

    @staticmethod
    def aad(context):
        return json.dumps(context, sort_keys=True, separators=(',', ':')).encode()

    def context(self, node, epoch):
        if type(node) is not int or not 0 <= node < self.nodes or type(epoch) is not int or not 0 <= epoch < self.model.epochs:
            raise ValueError('invalid node/epoch')
        return dict(session=self.session, node=node, epoch=epoch, record_type='share')

    def apply(self, event):
        event = dict(event)
        eid, kind = event['id'], event['kind']
        if not isinstance(eid, str) or not eid or eid in self.seen:
            raise ValueError('invalid/duplicate event id')
        ctx = self.context(event['node'], event['epoch'])
        index = (ctx['node'], ctx['epoch'])
        records, keys = dict(self.records), dict(self.keys)
        additions = []
        detail = dict(id=eid, kind=kind, context=ctx)
        if kind == 'snapshot':
            if event['context'] != ctx:
                raise ValueError('snapshot context mismatch')
            rid, blob = event['record'], event['ciphertext']
            if not isinstance(rid, str) or not rid or not isinstance(blob, bytes) or len(blob) < 28:
                raise ValueError('invalid snapshot')
            item = (index, blob, ctx)
            if rid in records and records[rid] != item:
                raise ValueError('record id changed contents')
            records[rid] = item
            detail.update(record=rid, ciphertext_sha256=hashlib.sha256(blob).hexdigest())
        elif kind == 'key':
            key = event['key']
            if not isinstance(key, bytes) or len(key) != 32 or (index in keys and keys[index] != key):
                raise ValueError('invalid/conflicting key')
            keys[index] = key
            detail['key_sha256'] = hashlib.sha256(key).hexdigest()
        elif kind in ('share', 'delta'):
            value = event['value']
            if type(value) is not int or not 0 <= value < self.model.q:
                raise ValueError('invalid field encoding')
            row = (self.model.share if kind == 'share' else self.model.delta)(ctx['epoch'], ctx['node']+1)
            additions.append((('event', eid), row, value))
        else:
            raise ValueError('unsupported event kind')
        for rid, (idx, blob, context) in records.items():
            if ('record', rid) in self.observed or idx not in keys:
                continue
            raw = AESGCM(keys[idx]).decrypt(blob[:12], blob[12:], self.aad(context))
            # Canonical field encoding is independent of secret value/epoch.
            width = (self.model.q.bit_length()+7)//8
            if len(raw) != width or int.from_bytes(raw, 'big') >= self.model.q:
                raise ValueError('invalid encrypted share encoding')
            additions.append((('record', rid), self.model.share(idx[1], idx[0]+1), int.from_bytes(raw, 'big')))
        # Publish only after every newly available record authenticates.
        self.records, self.keys = records, keys
        self.seen.add(eid)
        for label, row, value in additions:
            self.observed[label] = len(self.rows)
            self.rows.append(row)
            self.values.append(value)
        result = self.model.analyze(self.rows)
        detail.update(added_rows=[a[0] for a in additions], row_count=len(self.rows), **result)
        if result['secret_recoverable']:
            detail['reconstructed_secret'] = sum(a*b for a, b in zip(result['witness'], self.values)) % self.model.q
        self.ledger.append(detail)
        return detail
