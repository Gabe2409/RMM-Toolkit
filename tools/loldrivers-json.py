#!/usr/bin/env python3
"""Makes the input for Update-DriverList.ps1 out of the files of the LOLDrivers project.

    git clone --depth 1 https://github.com/magicsword-io/LOLDrivers
    python3 tools/loldrivers-json.py LOLDrivers/yaml drivers.json

Their web site offers a drivers.json too, but since the end of 2026 without file names and makers.
"""
import json
import pathlib
import sys

import yaml

loader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)
drivers = []
for f in sorted(pathlib.Path(sys.argv[1]).glob('*.y*ml')):
    d = yaml.load(f.read_text(encoding='utf-8'), Loader=loader)
    samples = [{k: s.get(k) for k in ('SHA256', 'Authentihash', 'Company', 'OriginalFilename')} for s in d.get('KnownVulnerableSamples') or []]
    drivers.append({'Id': d.get('Id'), 'Tags': d.get('Tags'), 'Category': d.get('Category'), 'KnownVulnerableSamples': samples})
if len(drivers) < 100:
    sys.exit(f'only {len(drivers)} files in {sys.argv[1]}')
pathlib.Path(sys.argv[2]).write_text(json.dumps(drivers, default=str), encoding='utf-8')
print(f'{len(drivers)} drivers')
