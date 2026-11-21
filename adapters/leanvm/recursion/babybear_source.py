"""Specialize and link the four fixed record verifier kernels into the upstream recursive guest."""
import ast
import io
import re
import struct
import tokenize
from pathlib import Path


def linked_kernel(path, kind):
    src = path.read_text()
    parsed = ast.parse(src)
    names = {n.name for n in parsed.body if isinstance(n, ast.FunctionDef)}
    constants = {v.id for node in parsed.body if isinstance(node, ast.Assign)
                 for v in node.targets if isinstance(v, ast.Name)}
    prefix = 'bb_' + kind + '_'
    tokens = tokenize.generate_tokens(io.StringIO(src).readline)
    src = tokenize.untokenize([
        token._replace(string=prefix + token.string)
        if token.type == tokenize.NAME and token.string in names | constants else token for token in tokens
    ])
    # The standalone public value becomes this subroutine's return value. The
    # caller compares it to the digest required for the specific task index.
    src, changed = re.subn(r'^    public = 1\n    public\[1\] = ([^\n]+)\n    public\[GEN\] = ([^\n]+)\n    return$', r'    return \1,\2', src, flags=re.M)
    if changed != 1:
        raise ValueError(f'unexpected public output in {kind}')
    lines = src.splitlines()
    return ([line for line in lines if re.match(r'^[a-zA-Z]\w*\s*=', line)],
            [line for line in lines if not re.match(r'^[a-zA-Z]\w*\s*=', line) and line != 'from snark_lib import *'])


def attach(guest, folder):
    magic, queries, air, opened, ap, op = struct.unpack('<8sIII32s32s', (folder / 'profile.bin').read_bytes())
    if magic != b'IMTBBP01' or not all(0 < n < 65536 for n in (queries,air,opened)):
        raise ValueError('invalid BabyBear verifier profile')
    numbers = dict(BB_QUERIES=queries, BB_AIR_PAGES=air, BB_OPEN_PAGES=opened, BB_TOTAL=1+queries+air+opened)
    for name, raw in dict(BB_MANIFEST_TAG=b'IMT-BB-BUNDLE-01', BB_TASK_TAG=b'IMT-BB-RANGE-V01',
                          BB_PAGE_TAG=b'IMT-BB-GATE-ST01', BB_BIND_TAG=b'IMT-BB-INPUT-V01', BB_QUERY_TAG=b'IMT-BB-QUERY-V01',
                          BB_A0=ap[:16], BB_A1=ap[16:], BB_O0=op[:16], BB_O1=op[16:]).items():
        assert len(raw) == 16
        numbers[name] = int.from_bytes(raw,'little')
    constants = [f'{k} = {v}' for k,v in numbers.items()]
    functions = []
    for kind in ('bind','fold','air','open'):
        cs,fns = linked_kernel(folder / (kind+'.py'), kind)
        constants.extend(cs)
        functions.extend(fns)
    a,b = guest.index('def main():'), guest.index('def aggregate_claims(')
    dispatcher = Path(__file__).with_name('babybear_guest.py').read_text()
    return '\n'.join(constants)+'\n'+guest[:a]+'\n'.join(functions)+'\n'+dispatcher+'\n'+guest[b:], (queries,air,opened)
