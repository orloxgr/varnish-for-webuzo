"""Qualify the exact candidate ZIP in an explicitly disposable Linux SDK stage."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PATTERNS=('test_startup_runtime.py','test_startup_systemd.py','test_startup.py',
          'test_origin_admission.py','test_admission_handover.py')


def qualify(package,output,stage_parent,sdk):
    actual=subprocess.check_output(['pkg-config','--modversion','varnishapi'],text=True).strip()
    if actual!=sdk:raise ValueError('The installed SDK differs from the requested qualification SDK')
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(package_sha256=hashlib.sha256(package.read_bytes()).hexdigest(),sdk=actual,passed=False,tests=[])
    try:
        with tempfile.TemporaryDirectory(prefix='wvs-qualified-',dir=stage_parent) as temporary:
            stage=Path(temporary)
            with zipfile.ZipFile(package) as archive:
                for entry in archive.infolist():
                    path=Path(entry.filename)
                    if path.is_absolute() or '..' in path.parts or path.parts[0]!='varnish-for-webuzo':
                        raise ValueError('Unexpected candidate package member')
                    if entry.external_attr>>16&0o170000==0o120000:raise ValueError('Candidate source links are not allowed')
                archive.extractall(stage)
            payload=stage/'varnish-for-webuzo'
            report['version']=json.loads((payload/'info.json').read_text())['version']
            env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',WV_STARTUP_QUALIFICATION='1',
                     WV_QUALIFICATION_ROOT=str(stage),WV_QUALIFIED_PACKAGE_ROOT=str(payload),
                     WV_SYSTEMD_EVIDENCE=str(output/'systemd'))
            runner=('import json,sys,unittest\n'
                    'suite=unittest.defaultTestLoader.discover("tests",pattern=sys.argv[1])\n'
                    'result=unittest.TextTestRunner(verbosity=2).run(suite)\n'
                    'print("QUALIFICATION_RESULT "+json.dumps(dict(tests=result.testsRun,skipped=len(result.skipped))))\n'
                    'sys.exit(0 if result.wasSuccessful() and result.testsRun and not result.skipped else 1)\n')
            for pattern in PATTERNS:
                log=output/(pattern+'.log')
                with log.open('w') as stream:
                    completed=subprocess.run([sys.executable,'-c',runner,pattern],cwd=ROOT,env=env,stdout=stream,stderr=subprocess.STDOUT)
                report['tests'].append(dict(pattern=pattern,exit=completed.returncode,log_sha256=hashlib.sha256(log.read_bytes()).hexdigest()))
                if completed.returncode:raise RuntimeError('Native qualification failed: '+pattern)
            report['passed']=True
    finally:
        (output/'qualification.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable',action='store_true',required=True)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--stage-parent',type=Path,required=True)
    parser.add_argument('--sdk-version',required=True)
    args=parser.parse_args()
    if not sys.platform.startswith('linux') or os.geteuid()!=0:parser.error('Use the coordinated Linux/root SDK stage')
    print(json.dumps(qualify(args.package,args.output,args.stage_parent,args.sdk_version),indent=2))
