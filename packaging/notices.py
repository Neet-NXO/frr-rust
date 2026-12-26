#!/usr/bin/env python3
"""The notices of all that is in our programs but is not ours, which have to go with them.

    packaging/notices.py TARGET [NAME=FILE...] >third-party-licenses.txt

These are the crates that `frr`, `vtysh` and `ospfclient` consist of for the TARGET (or
`host`), with the C libraries in them, and the standard library of Rust. NAME=FILE adds
others. Fails if a crate has neither a notice nor an entry in NO_FILE.
"""
import html, json, os, re, subprocess, sys

# Published without a file. Their licence is that of Cargo.toml, and whom to name is there.
NO_FILE = {'convert_case', 'etherparse', 'tonic-prost'}
# Crates of the standard library that are in programs for Linux.
OF_STD = {'addr2line', 'adler2', 'cfg-if', 'gimli', 'hashbrown', 'libc', 'memchr', 'miniz_oxide', 'object', 'rustc-demangle', 'unwinding'}
MIT = '''Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.'''

NOTICE = re.compile(r'(un)?licen[sc]e|copying|copyright|notice', re.I)
texts = {}  # without white space: the text, and what it is for


def add(name, text):
    text = text.strip('\n').expandtabs()
    if not text.strip():
        sys.exit(f'{name}: an empty notice')
    texts.setdefault(' '.join(text.split()), (text, []))[1].append(name)


def run(*a):
    return subprocess.run(a, stdout=subprocess.PIPE, text=True, check=True).stdout


def read(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        return f.read()


def files(p):
    """The notices of a crate. Where we may choose, and MIT is one of them, those of that."""
    top = os.path.dirname(p['manifest_path'])
    found = [os.path.join(top, f) for f in sorted(os.listdir(top)) if NOTICE.match(f) and os.path.isfile(os.path.join(top, f))]
    if p['links'] or p['name'].endswith('-sys'):
        # C sources, without what is only for their tests and tools.
        for d, dirs, names in os.walk(top):
            dirs[:] = sorted(x for x in dirs if x not in ('tests', 'tools', 'doc', 'examples'))
            found += [os.path.join(d, f) for f in sorted(names) if d != top and NOTICE.match(f) and not f.endswith(('.c', '.h', '.rs'))]
    choice = re.split(r' OR |/', p['license'])
    mit = [f for f in found if re.search(r'\bmit\b', os.path.basename(f), re.I)]
    if ' AND ' not in p['license'] and 'MIT' in [c.strip() for c in choice] and mit:
        others = re.compile(r'apache|unlicense|zlib|bsd|bsl|lgpl', re.I)
        found = [f for f in found if not others.search(os.path.basename(f))]
    return found


def crates(target):
    of = ['--locked', '-p', 'frr', '-p', 'ospf', '--target', target, '-e', 'normal', '--prefix', 'none', '-f', '{p}']
    used = {tuple(l.split()[:2]) for l in run('cargo', 'tree', *of).splitlines() if l}
    everything = json.loads(run('cargo', 'metadata', '--locked', '--format-version', '1', '--filter-platform', target))
    for p in sorted(everything['packages'], key=lambda p: (p['name'], p['version'])):
        if p['source'] is None or (p['name'], 'v' + p['version']) not in used:
            continue
        name = f"{p['name']} {p['version']} ({p['license']})"
        found = files(p)
        for f in found:
            add(name, read(f))
        if not found:
            if p['name'] not in NO_FILE or 'MIT' not in p['license']:
                sys.exit(f"{name}: no notice in {p['manifest_path']}. See NO_FILE.")
            add(name, f"Copyright (c) {', '.join(p['authors'])}\n\n{MIT}")


def standard_library():
    doc = run('rustc', '--print', 'sysroot').strip() + '/share/doc/rust'
    page = read(doc + '/COPYRIGHT-library.html')
    ours, others = page.split('id="in-tree-files"')[1].split('id="out-of-tree-dependencies"')
    plain = lambda s: ' '.join(html.unescape(re.sub(r'<[^>]*>', '', s)).split())
    lines = [plain(l) for l in re.findall(r'<b>(?:File/Directory|License|Copyright):</b>.*?</p>', ours, re.S)]
    if not lines:
        sys.exit('the notices of the standard library have another form now')
    lines = ['', *(('\n' if l.startswith('File') else '    ') + l for l in lines)]
    add('Rust: which licences apply to the standard library', '\n'.join(lines))
    for f in sorted(os.listdir(doc + '/licenses')):
        if f[:-4] in re.findall(r'[\w.-]+', '\n'.join(lines)):
            add(f'Rust: the text of {f[:-4]}', read(f'{doc}/licenses/{f}'))
    for part in others.split('<h3>')[1:]:
        name = plain(part.split('</h3>')[0]).lstrip('📦 ')
        if name.rsplit('-', 1)[0] not in OF_STD:
            continue
        notices = re.findall(r'<summary>(.*?)</summary>\s*<pre>(.*?)</pre>', part, re.S)
        mit = [n for n in notices if 'MIT' in n[0]]
        for _, text in mit or notices:
            add(f'{name}, in the standard library of Rust', html.unescape(text))


if len(sys.argv) < 2 or any('=' not in a for a in sys.argv[2:]):
    sys.exit(__doc__)
target = sys.argv[1]
if target == 'host':
    target = re.search(r'^host: (.*)', run('rustc', '-vV'), re.M)[1]
crates(target)
standard_library()
for a in sys.argv[2:]:
    name, file = a.split('=', 1)
    add(name, read(file))

print('''The programs of frr-rust contain software of others. Its notices and licences follow, each
once, after the names of what it applies to. The licence of frr-rust itself is in the file
`copyright`.''')
for text, names in sorted(texts.values(), key=lambda t: t[1][0].lower()):
    print('\n' + '=' * 90)
    print('\n'.join(dict.fromkeys(names)))
    print('-' * 90 + '\n')
    print(text)
