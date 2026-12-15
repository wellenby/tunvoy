import sys

if not sys.flags.isolated:
    raise SystemExit('Run python3 -I -B build_release.py from the source directory.')

import argparse
import ast
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile


SUPPORT = (
    '__main__.py', 'build_release.py', 'README.md', 'GUIDE.md',
    'REINSTALL.md', 'REVIEW.md', '.gitignore', '.gitattributes', 'SHA256SUMS',
)
LIMIT = 1024 * 1024


def read_source(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= LIMIT:
            raise ValueError(f'Invalid source file {path.name}.')
        data = stream.read(LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError('The source changed during the build.')
        return data


def literal(source, name):
    values = [node.value for node in ast.parse(source).body
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
    if len(values) != 1:
        raise ValueError(f'Expected exactly one {name} assignment.')
    value = values[0]
    if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add) and isinstance(value.left, ast.Name):
        return literal(source, value.left.id) + ast.literal_eval(value.right)
    return ast.literal_eval(value)


def manifest(data, names):
    return ''.join(f'{hashlib.sha256(data[name]).hexdigest()}  {name}\n'
                   for name in sorted(names) if name != 'SHA256SUMS').encode('ascii')


def seal(data, filename, field, names, refresh):
    source = data[filename]
    current = literal(source, field)
    if not isinstance(current, str) or not re.fullmatch('[0-9a-f]{64}', current):
        raise ValueError(f'Invalid {field} in {filename}.')
    expected = hashlib.sha256(manifest(data, names)).hexdigest()
    if current == expected:
        return
    if not refresh:
        raise ValueError(f'Incorrect {field} in {filename}. Review the changes before using --refresh.')
    old = f"{field} = '{current}'".encode()
    if source.splitlines().count(old) != 1:
        raise ValueError(f'Unexpected format of {field} in {filename}.')
    data[filename] = re.sub(b'^' + re.escape(old) + b'$', f"{field} = '{expected}'".encode(), source, flags=re.M)
    if literal(data[filename], field) != expected:
        raise ValueError(f'Could not update {field} in {filename}.')


def reviewed_tree(root, refresh):
    package = root / 'tunvoy_core'
    if package.is_symlink() or not package.is_dir():
        raise ValueError('Unsafe module directory.')
    entry = read_source(root / '__main__.py')
    version = literal(entry, 'VERSION')
    if not isinstance(version, str) or not re.fullmatch(r'(?:0|[1-9][0-9]*)[.](?:0|[1-9][0-9]*)', version):
        raise ValueError('Use a two-part version such as 1.10.')
    modules = literal(entry, 'MODULES')
    if (not isinstance(modules, tuple) or not modules or len(set(modules)) != len(modules)
            or any(not isinstance(m, str) or not re.fullmatch('[a-z_][a-z0-9_]*', m) for m in modules)
            or literal(entry, 'SUPPORT') != SUPPORT):
        raise ValueError('Unexpected release file list.')
    runtime = ('tunvoy',) + tuple(f'tunvoy_core/{m}.py' for m in modules)
    program = ('install.py',) + runtime
    original = {name: read_source(root / name) for name in program + SUPPORT}
    channel = literal(original['tunvoy_core/releases.py'], 'CHANNEL')
    if (type(channel) is not tuple or len(channel) != 2 or type(channel[0]) is not int
            or not 0 < channel[0] < 2**63 or not isinstance(channel[1], str)
            or not re.fullmatch(r'[0-9a-f]{64}', channel[1])):
        raise ValueError('The release needs a pinned GitHub repository and owner.')
    if (entry != original['__main__.py'] or literal(original['install.py'], 'MODULES') != modules
            or set(literal(original['tunvoy_core/installer.py'], 'MODULES')) != {m + '.py' for m in modules}):
        raise ValueError('Inconsistent module lists between the installer and the ZIP.')
    for source in ('install.py', 'tunvoy_core/__init__.py'):
        if literal(original[source], 'VERSION') != version:
            raise ValueError(f'Version mismatch in {source}.')
    data = original.copy()
    seal(data, 'install.py', 'PAYLOAD', runtime, refresh)
    seal(data, '__main__.py', 'PROGRAM_SHA256', program, refresh)
    for name in program + ('__main__.py', 'build_release.py'):
        compile(data[name], name, 'exec')
    data['SHA256SUMS'] = manifest(data, data)
    if not refresh and original != data:
        raise ValueError('Release checksum mismatch. Review the changes before using --refresh.')
    return f'tunvoy-{version}.zip', original, data


def archive_bytes(data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(data):
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            mode = 0o755 if name == 'tunvoy' else 0o644
            entry.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(entry, data[name])
    if buffer.tell() > 4 * LIMIT:
        raise ValueError('The release archive exceeds the launcher size limit.')
    with zipfile.ZipFile(buffer) as archive:
        if archive.namelist() != sorted(data) or any(archive.read(k) != data[k] for k in data):
            raise ValueError('ZIP verification failed.')
    return buffer.getvalue()


def build():
    parser = argparse.ArgumentParser(description='Build a reproducible Tunvoy release archive.')
    parser.add_argument('--refresh', action='store_true', help='reseal the reviewed source and refresh checksums')
    root = Path(__file__).resolve().parent
    name, original, data = reviewed_tree(root, parser.parse_args().refresh)
    raw = archive_bytes(data)
    target = root / 'dist'
    if target.is_symlink() or (target / name).is_symlink():
        raise ValueError('Unexpected link at the build destination.')
    target.mkdir(mode=0o755, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as folder:
        stage = Path(folder)
        changed = [key for key in ('install.py', '__main__.py', 'SHA256SUMS') if data[key] != original[key]]
        for key in changed:
            (stage / key).write_bytes(data[key])
            (stage / key).chmod(stat.S_IMODE((root / key).stat().st_mode) & 0o755)
        path = stage / name
        path.write_bytes(raw)
        if any(read_source(root / key) != original[key] for key in original):
            raise ValueError('The source changed during the build.')
        for key in changed:
            os.replace(stage / key, root / key)
        os.replace(path, target / name)
    print(hashlib.sha256(raw).hexdigest() + f'  dist/{name}')


if __name__ == '__main__':
    try:
        build()
    except (ValueError, SyntaxError, OSError, TypeError, RecursionError, zipfile.BadZipFile) as error:
        raise SystemExit(f'Build failed. {error}') from None
