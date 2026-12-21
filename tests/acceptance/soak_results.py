"""Summarize periodically persisted soak samples without mixing process lifetimes."""
import csv
import json
from pathlib import Path


def slope(points):
    if len(points)<2:return None
    mean_t=sum(t for t,_ in points)/len(points)
    mean_rss=sum(r for _,r in points)/len(points)
    denominator=sum((t-mean_t)**2 for t,_ in points)
    return (sum((t-mean_t)*(r-mean_rss) for t,r in points)/denominator*3600
            if denominator else None)


def write_summary(output):
    output=Path(output);groups={};samples=0
    with (output/'rss.csv').open('w',newline='') as dest:
        table=csv.writer(dest);table.writerow(['elapsed_s','host','process','pid','rss_kib','fd','cpu_seconds'])
        with (output/'observations.jsonl').open() as observations:
            for line in observations:
                row=json.loads(line)
                if row['event']!='sample':continue
                samples+=1
                for host,view in row['hosts'].items():
                    for name,p in view['processes'].items():
                        table.writerow([row['elapsed_s'],host,name,p['pid'],p['rss_kib'],p['fd'],p['cpu_seconds']])
                        groups.setdefault((host,name,p['pid']),[]).append((row['elapsed_s'],p))
    summary=[]
    for (host,name,pid),rows in sorted(groups.items()):
        points=[(t,p['rss_kib']) for t,p in rows]
        tail=[point for point in points if point[0]>=points[-1][0]-10800]
        summary.append(dict(host=host,process=name,pid=pid,samples=len(rows),
            begin_s=points[0][0],end_s=points[-1][0],first_kib=points[0][1],last_kib=points[-1][1],
            peak_kib=max(r for _,r in points),slope_kib_per_hour=slope(points),
            last_three_hours_slope_kib_per_hour=slope(tail),
            fd_min=min(p['fd'] for _,p in rows),fd_max=max(p['fd'] for _,p in rows)))
    result=dict(periodic_samples=samples,processes=summary,
        method='ordinary least squares, KiB/hour; each PID is independent; tail covers up to its last 3 hours')
    (output/'rss-summary.json').write_text(json.dumps(result,indent=2)+'\n')
    return result
