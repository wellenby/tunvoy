from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import tempfile
import uuid

from . import audit, common as c, eventlog, installer as inst

BASE = Path('/var/backups/tunvoy')
MARK = '.deleting.json'
LIMIT = 64 * 1024 * 1024


def new_name():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8]


def _require(test, message=None):
    if not test:
        if message is None:
            message = c.tr('Unexpected removal backup contents. No unknown files will be deleted.',
                           'Неожиданное содержимое копии. Неизвестные файлы останутся на месте.')
        raise c.Error(message)


def _name(name):
    _require(isinstance(name, str) and inst.BACKUP_NAME.fullmatch(name), c.tr(
        'Invalid removal backup ID.',
        'Неверный идентификатор копии, сохранённой при удалении.'))
    return name


def _directory(p, *, private=True):
    info = p.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o7022,
             c.tr('Unsafe backup directory or parent.',
                  'Небезопасная папка резервной копии или её родительская папка.'))
    if private:
        _require(stat.S_IMODE(info.st_mode) == 0o700, c.tr(
            'Expected a private backup directory.',
            'Папка резервной копии должна быть доступна только root.'))
    return info


def _file(p):
    info = p.lstat()
    _require(stat.S_ISREG(info.st_mode) and not info.st_uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, c.tr(
                 'Unsafe backup file.',
                 'Небезопасный файл резервной копии.'))
    return info


def _no_mounts(root):
    with open('/proc/self/mountinfo', encoding='utf-8', errors='surrogateescape') as mounts:
        for record in mounts:
            path = Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), record.split()[4]))
            _require(not path.is_relative_to(root), c.tr(
                'A backup path contains a mount point.',
                'В пути резервной копии есть точка монтирования.'))


def _storage(root, *, create=False):
    for p in reversed(root.parents):
        if not audit.found(p):
            if not create:
                return False
            p.mkdir(mode=0o700)
            inst._sync_directory(p.parent)
        _directory(p, private=False)
    if not audit.found(root):
        if not create:
            return False
        root.mkdir(mode=0o700)
        inst._sync_directory(root.parent)
    _directory(root)
    _no_mounts(root)
    return True


def _digest(p):
    info = _file(p)
    raw = c.read_text(p).encode()
    _require(len(raw) == info.st_size, c.tr('Unexpected backup file encoding.',
                                            'Неожиданная кодировка файла резервной копии.'))
    return hashlib.sha256(raw).hexdigest()


def _write_header(folder, key, data):
    c.write_json(folder / (key + '.json'), data)
    checksum = _digest(folder / (key + '.json'))
    c.atomic(folder / (key + '.sha256'), checksum)
    return checksum


def _read_snapshot(folder, *, exported=False):
    _directory(folder)
    for p in folder.iterdir():
        _file(p)
    manifest, entries = inst.manifest(_name(folder.name), base=folder.parent)
    expected = {'manifest.json', 'manifest.sha256'}
    for path, entry, data in entries:
        if data is not None:
            _require(not exported or not _program(path), c.tr(
                'An exported backup contains executable components.',
                'Экспортированная копия содержит исполняемые компоненты.'))
            expected.add(entry['file'])
    _require({p.name for p in folder.iterdir()} == expected)
    return manifest, entries


def _program(path):
    return path == c.BIN or path.parent in (c.UNIT_DIR, c.LIB / 'tunvoy_core')


def validate_local():
    if not _storage(c.BACKUPS):
        return []
    names = sorted(_name(p.name) for p in c.BACKUPS.iterdir())
    for name in names:
        _read_snapshot(c.BACKUPS / name)
    return names


def _header(folder, manifest):
    guard = next((e for e in manifest['entries'] if e['path'] == str(c.GUARD) and e['present']), None)
    if guard:
        data = c.read_text(folder / guard['file'])
        match = re.search(r'oifname "protonvpn" meta skuid ([0-9]{1,10}) drop$', data, re.M)
        if match and 0 < int(match[1]) < 2**32 - 1:
            manifest['proxy_uid'] = int(match[1])
    return _write_header(folder, 'manifest', manifest)


def _current(folder):
    items = inst.paths()
    _require(len(items) <= inst.MAX_ENTRIES, c.tr(
        'Too many installation files for a backup.',
        'Слишком много файлов установки для резервной копии.'))
    inst._snapshot(folder, [p for p in items if not _program(p)])
    header = c.load_json(folder / 'manifest.json')
    header['entries'].extend({'path': str(p), 'present': False} for p in items if _program(p))
    header['logging'] = eventlog.enabled()
    return _header(folder, header)


def _copy_snapshot(source, dest, *, strip=False):
    header, entries = _read_snapshot(source, exported=not strip)
    dest.mkdir(mode=0o700)
    output = []
    for path, entry, data in entries:
        if strip and _program(path):
            output.append({'path': str(path), 'present': False})
            continue
        if data is not None:
            c.atomic(dest / entry['file'], data)
        output.append(entry)
    header['entries'] = output
    return _header(dest, header)


def _verify_folder(root, name):
    _directory(root)
    _require({p.name for p in root.iterdir()} == {'current', 'history', 'export.json', 'export.sha256'})
    _file(root / 'export.sha256')
    _require(_digest(root / 'export.json') == c.read_text(root / 'export.sha256', 64),
             c.tr('Removal backup index checksum mismatch.',
                  'Не совпадает контрольная сумма индекса копии, сохранённой при удалении.'))
    index = c.load_json(root / 'export.json')
    _require(set(index) == {'schema', 'name', 'current', 'history'}
             and index['schema'] == 'tunvoy-removal-1' and index['name'] == name
             and isinstance(index['history'], dict))
    for group, ids in (('current', {name: index['current']}), ('history', index['history'])):
        directory = root / group
        _directory(directory)
        _require({p.name for p in directory.iterdir()} == set(ids))
        for key, checksum in ids.items():
            snapshot = directory / _name(key)
            _directory(snapshot)
            _require(_digest(snapshot / 'manifest.json') == checksum, c.tr(
                'Removal backup manifest changed.',
                'Описание копии, сохранённой при удалении, изменилось.'))
            header, entries = _read_snapshot(snapshot, exported=True)
            if group == 'current':
                _require(header['kind'] == 'managed' and type(header.get('logging')) is bool)
                files = {path: raw for path, _, raw in entries if raw is not None}
                _require({c.SETTINGS, c.AUTH, c.GUARD, c.ACTIVE, c.MIHOMO} <= files.keys())
                settings = inst._settings(json.loads(files[c.SETTINGS]))
                _require(c.PROFILES / settings['selected'] in files, c.tr(
                    'Missing active profile in removal backup.',
                    'В копии, сохранённой при удалении, нет активного профиля.'))
    return index


def verify(name):
    _name(name)
    _require(_storage(BASE), c.tr('No removal backups found.', 'Нет копий, сохранённых при удалении.'))
    return _identity(BASE / name, name)


def _identity(folder, name):
    inode = _directory(folder).st_ino
    digest = _digest(folder / 'export.json')
    _verify_folder(folder, name)
    _require(_directory(folder).st_ino == inode and _digest(folder / 'export.json') == digest,
             c.tr('A saved backup changed during verification.',
                  'Сохранённая копия изменилась во время проверки.'))
    return [inode, digest]


def create(name):
    _name(name)
    inst.check_storage_paths()
    _require(inst.mode() == 'managed' and not audit.found(c.PENDING),
             c.tr('A complete installation with no pending transaction is required.',
                  'Нужна полная установка без незавершённых операций.'))
    history = validate_local()
    _storage(BASE, create=True)
    target = BASE / name
    _require(not audit.found(target) and not audit.found(BASE / MARK), c.tr(
        'Backup ID is in use or deletion is pending.',
        'Идентификатор копии занят или ожидается завершение удаления.'))
    with tempfile.TemporaryDirectory(prefix='.stage-', dir=BASE) as temp:
        stage = Path(temp)
        for group in ('current', 'history'):
            (stage / group).mkdir(mode=0o700)
        index = {'schema': 'tunvoy-removal-1', 'name': name, 'current': _current(stage / 'current' / name),
                 'history': {key: _copy_snapshot(c.BACKUPS / key, stage / 'history' / key, strip=True)
                             for key in history}}
        _write_header(stage, 'export', index)
        _verify_folder(stage, name)
        for group in ('current', 'history'):
            inst._sync_directory(stage / group)
        inst._sync_directory(stage)
        _require(not audit.found(target), c.tr(
            'Backup ID is already in use.',
            'Идентификатор копии уже используется.'))
        stage.rename(target)
        inst._sync_directory(BASE)
    verify(name)
    return target


def available():
    if not _storage(BASE):
        return []
    _require(not audit.found(BASE / MARK), c.tr(
        'Finish the previous backup deletion first.',
        'Сначала завершите предыдущее удаление резервной копии.'))
    result = []
    for p in BASE.iterdir():
        if inst.BACKUP_NAME.fullmatch(p.name):
            _verify_folder(p, p.name)
            result.append(p.name)
    return sorted(result, reverse=True)


def import_saved(name):
    _name(name)
    inst.check_storage_paths()
    _require(inst.mode() == 'managed' and not audit.found(c.PENDING),
             c.tr('Install Tunvoy and finish any pending recovery before importing a backup.',
                  'Перед импортом копии установите Tunvoy и завершите начатое восстановление.'))
    _require(_storage(BASE) and not audit.found(BASE / MARK), c.tr(
        'No usable removal backup found.',
        'Нет подходящих копий, сохранённых при удалении.'))
    folder = BASE / name
    index = _verify_folder(folder, name)
    local = validate_local()
    imported = {(key[:-8], _digest(c.BACKUPS / key / 'manifest.json')): key for key in local}
    _storage(c.BACKUPS, create=True)
    tasks = [('history', key, checksum) for key, checksum in index['history'].items()]
    tasks.append(('current', name, index['current']))
    with tempfile.TemporaryDirectory(prefix='.stage-', dir=c.BACKUPS) as temp:
        staged = []
        for group, key, checksum in tasks:
            dest = key
            previous = imported.get((key[:-8], checksum))
            if audit.found(c.BACKUPS / dest) or audit.found(Path(temp) / dest):
                if previous:
                    dest = previous
                    continue
                dest = key[:-8] + uuid.uuid4().hex[:8]
            target = Path(temp) / dest
            _require(not audit.found(c.BACKUPS / dest) and not audit.found(target), c.tr(
                'Backup ID collision.',
                'Совпадают идентификаторы разных резервных копий.'))
            _require(_copy_snapshot(folder / group / key, target) == checksum,
                     c.tr('Backup contents changed during import.',
                          'Содержимое копии изменилось во время импорта.'))
            _read_snapshot(target, exported=True)
            staged.append(target)
            imported[key[:-8], checksum] = dest
        for source in staged:
            target = c.BACKUPS / source.name
            _require(not audit.found(target), c.tr(
                'Backup ID collision.',
                'Совпадают идентификаторы разных резервных копий.'))
            source.rename(target)
            inst._sync_directory(c.BACKUPS)
    inst.manifest(dest)
    return dest


def _catalog(folder):
    result = {}

    def visit(path):
        item = path.lstat()
        key = str(path.relative_to(folder))
        if stat.S_ISDIR(item.st_mode):
            _directory(path)
            _require(len(Path(key).parts) <= 2)
            for child in path.iterdir():
                visit(child)
            result[key] = [item.st_ino, None]
        else:
            result[key] = [item.st_ino, _digest(path)]

    visit(folder)
    return result


def _pending():
    path = BASE / MARK
    if not audit.found(path):
        return None, {}, None
    _file(path)
    try:
        job = json.loads(c.read_text(path, LIMIT))
    except (ValueError, RecursionError):
        raise c.Error(c.tr('Invalid backup deletion record.',
                           'Некорректная запись об удалении резервной копии.')) from None
    _require(isinstance(job, dict) and set(job) == {'schema', 'name', 'items'}
             and job['schema'] == 'tunvoy-delete-1' and isinstance(job['items'], dict))
    name, items = _name(job['name']), job['items']
    _require({'.', 'export.json', 'export.sha256', 'current', 'history',
              'current/' + name, 'current/' + name + '/manifest.json'} <= items.keys())
    for key, value in items.items():
        parts = Path(key).parts
        _require(str(Path(key)) == key and isinstance(value, list) and len(value) == 2 and type(value[0]) is int)
        directory = value[1] is None
        if not directory:
            _require(isinstance(value[1], str) and re.fullmatch('[a-f0-9]{64}', value[1]))
        if key in ('.', 'current', 'history'):
            _require(directory)
        elif key in ('export.json', 'export.sha256'):
            _require(not directory)
        else:
            _require(len(parts) == (2 if directory else 3) and parts[0] in ('current', 'history'))
            _name(parts[1])
            _require(parts[0] == 'history' or parts[1] == name)
            if not directory:
                _require(re.fullmatch(r'(?:manifest\.(?:json|sha256)|[0-9]{4}\.txt)', parts[2]))
    live = {}
    if audit.found(BASE / name):
        live = _catalog(BASE / name)
        _require(all(items.get(key) == entry for key, entry in live.items()),
                 c.tr('A removal backup changed during deletion.',
                      'Экспортированная копия изменилась во время удаления.'))
    return name, live, [items['.'][0], items['export.json'][1]]


def inventory(*, resume=False):
    if not _storage(BASE):
        return {}
    pending, _, identity = _pending()
    _require(not pending or resume, c.tr('Finish the previous backup deletion first.',
                                         'Сначала завершите предыдущее удаление резервной копии.'))
    names = sorted((_name(p.name) for p in BASE.iterdir() if p.name != MARK), reverse=True)
    return {name: identity if name == pending else _identity(BASE / name, name) for name in names}


def validate_all():
    return list(inventory(resume=True))


def _finish_delete(approved):
    name, live, identity = _pending()
    if name is None:
        return
    folder = BASE / name
    if live:
        _require(approved.get(name) == identity, c.tr(
            'A saved backup changed during removal.',
            'Сохранённая копия изменилась во время удаления.'))
        for key, (inode, checksum) in live.items():
            path = folder / key
            _require(path.lstat().st_ino == inode, c.tr(
                'A removal backup changed during deletion.',
                'Экспортированная копия изменилась во время удаления.'))
            if checksum is None:
                path.rmdir()
            else:
                path.unlink()
        inst._sync_directory(BASE)
    inst.remove_file(BASE / MARK)


def erase_all(*, expected=None):
    names = inventory(resume=True)
    if expected is not None:
        _require(isinstance(expected, dict) and all(expected.get(k) == v for k, v in names.items()),
                 c.tr('A saved backup changed or appeared during removal.',
                      'Во время удаления появилась или изменилась сохранённая копия.'))
    if not audit.found(BASE):
        return
    _finish_delete(names)
    for name, identity in names.items():
        folder = BASE / name
        if not audit.found(folder):
            continue
        _require(verify(name) == identity, c.tr(
            'A saved backup changed during removal.',
            'Сохранённая копия изменилась во время удаления.'))
        job = {'schema': 'tunvoy-delete-1', 'name': name, 'items': _catalog(folder)}
        _require([job['items']['.'][0], job['items']['export.json'][1]] == identity,
                 c.tr('A saved backup changed during deletion.',
                      'Сохранённая копия изменилась во время удаления.'))
        encoded = json.dumps(job, separators=(',', ':'))
        _require(len(encoded) <= LIMIT, c.tr('This backup exceeds the automatic deletion limit.',
                                             'Резервная копия превышает лимит для автоматического удаления.'))
        c.atomic(BASE / MARK, encoded)
        _finish_delete(names)
    BASE.rmdir()
    inst._sync_directory(BASE.parent)
