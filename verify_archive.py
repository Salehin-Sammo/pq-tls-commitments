"""Check archived inputs and reconcile the published tables. No provers are invoked."""
from pathlib import Path
from collections import Counter
import csv
import hashlib
import json
import re

base = Path(__file__).resolve().parent

def read_json(name):
    return json.loads((base/name).read_text(encoding='utf-8'))

def read_table(index):
    with (base/'tables'/f'Supplementary_Table_S{index}.csv').open(encoding='utf-8', newline='') as file:
        return list(csv.DictReader(file))

def sha(path):
    return hashlib.sha256((base/path).read_bytes()).hexdigest()

def check(valid, message):
    if not valid:
        raise ValueError(message)

def result(run):
    if run['status']=='OK':
        return run['results'][0]['verdict']
    return run['status']

def main():
    for line in (base/'SHA256SUMS.txt').read_text().splitlines():
        expected, name = line.split('  ',1)
        check(sha(name)==expected,name)
    runs = read_json('runs.json')
    for item in runs:
        check(sha(item['input'])==item['sha256'],item['run'])
        for stream in ('stdout','stderr'):
            if stream in item:
                check((base/item[stream]).is_file(),item['run'])
    identity = [item for item in runs if item['run'].startswith('identity-')]
    check(Counter(map(result,identity))=={'VERIFIED':408,'FALSIFIED':160,'TIMEOUT':20},'identity tally')
    choices = {'WRITE_UNAUTH':'D1','CLEAR_UNAUTH':'D2','PORT_SCOPED':'D3',
               'RESUME_UNGUARDED':'D4','STALE_CHECK':'D5'}
    principal = ('commitment_enforced','committed_sessions_authenticated')
    records = {}
    for run in identity:
        query = next(arg[8:] for arg in run['arguments'] if arg.startswith('--prove='))
        if query not in principal:
            continue
        col = 'Disabled' if 'NO_CRQC' in run['flags'] else 'Enabled'
        profile = tuple(sorted(choices[f] for f in run['flags'] if f in choices))
        records[profile,col,query] = (result(run),run['sha256'])
    s1=read_table(1)
    check(len(s1)==64 and len(records)==128, 'S1 coverage')
    for row in s1:
        profile = tuple(re.findall('D[1-5]',row['Choices differing from strict identity-wide profile']))
        for query in principal:
            recorded=records.pop((profile,row['Classical signing-key disclosure'],query))
            check(recorded==(row[query],row[query+' executed input SHA-256']),str(row))
    subset = [row for row in s1 if row['Classical signing-key disclosure']=='Disabled'
              and row['D3 cache lookup key']=='Server identity']
    check(len(subset)==16 and all(row[principal[1]]=='VERIFIED' for row in subset),'agreement')
    check(sum(row[principal[0]]=='FALSIFIED' for row in subset)==14,'enforcement')
    policies={'endpoint':'Endpoint','identity':'Identity','no_enforcement':'Endpoint control without enforcement'}
    bounded={}
    for run in runs:
        if run['run'].startswith('bounded-endpoints-'):
            case,query=run['case'].split('/')
            bounded[policies[case],query]=(result(run),run['sha256'])
    s2=read_table(2)
    check(len(bounded)==len(s2)==24,'S2 coverage')
    for row in s2:
        check(bounded.pop((row['Policy'],row['Query']))==(row['Verdict'],row['Executed input SHA-256']),str(row))
    endpoint={r['run']:r for r in read_json('endpoint/runs.json')}
    s3=read_table(3)
    check(len(s3)==49 and len(endpoint)==33,'S3 coverage')
    for row in s3:
        r=endpoint[row['Run']]
        check(sha('endpoint/inputs/'+row['Input'])==row['SHA-256']==r['sha256'],row['Run'])
        if row['Result']=='TIMEOUT':
            check(r['status']=='TIMEOUT',row['Run'])
        else:
            check(dict(query=row['Lemma'],verdict=row['Result'],steps=int(row['Steps'])) in r['results'],row['Run'])
    for num in ('01','02'):
        log=(base/f'endpoint/logs/Confirmation_{num}.stdout.txt').read_text()
        check(log.count('(all-traces): verified')==9 and 'by sorry' not in log, 'endpoint confirmation '+num)
    harness=read_json('openssl/ticket-origin/manifest.json')
    for filename in ('psk_policy.c','overlap_support.c','fixtures/manifest.json'):
        check(sha('openssl/ticket-origin/'+filename)==harness['inputs'][filename],filename)
    runtime=(base/'openssl/ticket-origin/run.stdout.log').read_text()
    check(runtime.count('CASE PASS:')==4 and 'PASS: four PSK-policy probes' in runtime,'Table 14')
    print('Verified checksums, 588 keyed checks, S1–S3, both endpoint confirmations and the four OpenSSL outcomes.')

if __name__ == '__main__':
    main()

