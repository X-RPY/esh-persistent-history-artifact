"""Compare the archived first-visit and current persistent-key rules trial by trial."""
from pathlib import Path
import csv
import hashlib
import importlib.util
import json
import sys
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
ARCHIVE=ROOT/'evidence/model-revision'
sys.path.insert(0,str(ROOT/'artifact/code/config'))

def load_model(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module

class RecordedDraws:
    def __init__(self,seed):
        self.generator=np.random.default_rng(seed)
        self.digest=hashlib.sha256()

    def record(self,kind,array):
        self.digest.update(f'{kind},{array.dtype},{array.shape}'.encode())
        self.digest.update(array.tobytes())
        return array

    def integers(self,*args,**kwargs):
        return self.record('targets',self.generator.integers(*args,**kwargs))

    def random(self,*args,**kwargs):
        return self.record('residue',self.generator.random(*args,**kwargs))

class VisitFixture:
    def __init__(self):
        self.draw=0

    def integers(self,*args,**kwargs):
        return np.array([[[0],[1],[2],[0]]],dtype=np.int64)

    def random(self,size):
        self.draw+=1
        values=np.ones(size)
        if self.draw==1:
            values[0,11,[0,2]]=0
        return values

def reference(path):
    with path.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))

def config(model,row):
    return model.SimulationConfig(**{
        name:int(row[name]) for name in ('node_count','threshold','epochs','attack_start',
                                         'attack_interval','corruptions_per_attack')},
        deletion_failure_probability=float(row['deletion_failure_probability']),
        correlated_failure_probability=float(row['correlated_failure_probability']),
        include_active_share_observations=row['include_active_share_observations']=='True',
        transition_window=row['transition_window']=='True')

def main(out):
    current_path=ROOT/'artifact/code/experiments/security_model.py'
    archived_path=ARCHIVE/'first_visit_model.py'
    new=load_model('current_exposure_model',current_path)
    old=load_model('historical_exposure_model',archived_path)
    rows=reference(ARCHIVE/'first-visit-reference.csv')
    current=reference(ROOT/'artifact/security-model/reference/full-exposure-security-20261214.csv')
    assert len(rows)==len(current)==40
    result=[]
    for before,after in zip(rows,current,strict=True):
        co,cn=config(old,before),config(new,after)
        policy=before['policy']
        assert policy==after['policy'] and vars_for(co)==vars_for(cn)
        old_seed=old._configuration_seed(policy,co,20260819)
        assert old_seed==new._configuration_seed(policy,cn,20260819)
        go,gn=RecordedDraws(old_seed),RecordedDraws(old_seed)
        stats=np.zeros(4,dtype=np.int64)
        for size in (4096,4096,1808):
            left=old.simulate_batch(policy,co,size,go).compromised
            right=new.simulate_batch(policy,cn,size,gn).compromised
            stats+=np.bincount(2*left.astype(int)+right.astype(int),minlength=4)
        assert go.digest.digest()==gn.digest.digest()
        neither,new_only,old_only,both=map(int,stats)
        assert old_only==0 and old_only+both==int(before['compromised_trials'])
        assert new_only+both==int(after['compromised_trials'])
        result.append(dict(policy=policy,n=co.node_count,t=co.threshold,
            epsilon=co.deletion_failure_probability,old_count=both+old_only,new_count=both+new_only,
            old_only=old_only,new_only=new_only,both=both,neither=neither,
            joint_draw_stream_sha256=gn.digest.hexdigest()))
    witness=dict(node_count=5,threshold=2,epochs=16,attack_start=9,attack_interval=2,
                 corruptions_per_attack=1,deletion_failure_probability=.01,
                 include_active_share_observations=True,transition_window=True)
    left=old.simulate_batch('epoch_key_rotation',old.SimulationConfig(**witness),1,VisitFixture())
    right=new.simulate_batch('epoch_key_rotation',new.SimulationConfig(**witness),1,VisitFixture())
    assert not left.compromised[0] and right.compromised[0]
    assert (right.first_compromised_target_epoch[0],right.first_compromise_discovery_epoch[0])==(11,15)
    data=dict(base_seed=20260819, batch_sizes=[4096,4096,1808],trials_per_row=10000,
        source_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (archived_path,current_path)},
        changed_count=sum(x['old_count']!=x['new_count'] for x in result),rows=result,
        witness=dict(visits=[[9,0],[11,1],[13,2],[15,0]],target=11,residual_nodes=[0,2],
                     readable_before_final_visit=[1,2],first_visit_final=[1,2],any_later_visit_final=[0,1,2]))
    out.write_text(json.dumps(data,indent=2),encoding='utf8')
    print(f"Verified {len(rows)} paired rows, {data['changed_count']} changed success counts, all draw streams matched.")

def vars_for(configuration):
    from dataclasses import asdict
    return asdict(configuration)

if __name__=='__main__':
    main(Path(sys.argv[1]))

