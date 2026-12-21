"""Pair the same measured workloads before and after a change, preserving loss."""
import argparse
import json
from pathlib import Path
from summarize import summarize

KEYS=('stack','topic','transport','bytes','concurrency','subscribers','response_timing','daemon_candidate')


def compare(before,after):
    old={tuple(row.get(key) for key in KEYS):row for row in summarize(before)}
    new={tuple(row.get(key) for key in KEYS):row for row in summarize(after)}
    result=[]
    for identity,current in new.items():
        if identity not in old:raise ValueError('after workload absent from baseline: '+str(identity))
        previous=old[identity]
        if previous['repeats']!=current['repeats']:raise ValueError('different repeat count: '+str(identity))
        result.append(dict(workload={key:value for key,value in zip(KEYS,identity) if value is not None},before=previous,after=current))
    required=('someipx','fanout',None,64,None,16,None,None)
    if required not in new:raise ValueError('required 16-target 64-byte streaming workload is missing')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('before',type=Path);p.add_argument('after',type=Path);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.write_text(json.dumps(compare(json.loads(a.before.read_text()),json.loads(a.after.read_text())),indent=2)+'\n')
