#!/usr/bin/env python3
"""Verify the preparation CLI really exits nonzero on inadmissible inputs."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--inputs-dir',type=Path,default=HERE)
parser.add_argument('--validator',type=Path,default=HERE/'validate_preparation.py')
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
inputs=args.inputs_dir.resolve()
base_records=json.loads((inputs/'records.json').read_text())
base_inventory=json.loads((inputs/'inherited_199.json').read_text())
tests=[]
fake=copy.deepcopy(base_records)
fake['records'][0]['formal_verdict']='PASS'
tests.append(('forged_formal_pass','records',fake,'FORMAL_VERDICT_FORBIDDEN'))
collision=copy.deepcopy(base_records)
collision['records'].append(copy.deepcopy(collision['records'][0]))
tests.append(('duplicate_record_id','records',collision,'RECORD_ID_COLLISION'))
missing=copy.deepcopy(base_inventory)
missing['r3_candidate_cases'].pop()
missing['r3_candidate_ids'].pop()
tests.append(('removed_inherited_id','inventory',missing,'INHERITED_BYTES_CHANGED'))
results=[]
with tempfile.TemporaryDirectory(prefix='cyx-v303-preparation-cli-') as temp:
    root=Path(temp)
    for name,target,payload,expected in tests:
        bad=root/f'{name}.json'
        bad.write_text(json.dumps(payload,ensure_ascii=False,indent=2)+'\n')
        report_path=root/f'{name}-report.json'
        command=[sys.executable,str(args.validator.resolve()),'--register',str(inputs/'freeze_register.json'),
                 '--inventory',str(bad if target=='inventory' else inputs/'inherited_199.json'),
                 '--candidates',str(inputs/'candidates_8.json'),
                 '--records',str(bad if target=='records' else inputs/'records.json'),
                 '--output',str(report_path)]
        run=subprocess.run(command,text=True,capture_output=True,check=False)
        report=json.loads(report_path.read_text())
        codes=sorted({r['code'] for r in report['errors']})
        results.append({'case':name,'mutation_target':target,'expected_error':expected,
                        'exit_code':run.returncode,'observed_codes':codes,
                        'expected_nonzero_observed':run.returncode==2 and expected in codes,
                        'stdout':run.stdout.strip(),'stderr':run.stderr.strip(),
                        'formal_gate':report['gate'],'formal_gate_promotion':report['formal_gate_promotion']})
out={'kind':'validator_cli_negative_integration_checks_not_os_tests',
     'case_count':len(results),'all_expected_nonzero_exits_observed':all(r['expected_nonzero_observed'] for r in results),
     'cases':results}
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'cases':len(results),'all_expected_nonzero_exits_observed':out['all_expected_nonzero_exits_observed']}))
sys.exit(0 if out['all_expected_nonzero_exits_observed'] else 1)
