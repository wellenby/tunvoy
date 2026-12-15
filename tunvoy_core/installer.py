import contextlib
from datetime import datetime, timezone
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from . import common as c, profiles, network, mihomo, services, host, audit
from .host import tools
from .services import unit_texts

MODULES = (
    '__init__.py', 'common.py', 'eventlog.py', 'profiles.py', 'network.py',
    'mihomo.py', 'connect.py', 'installer.py', 'cli.py', 'dns.py',
    'services.py', 'host.py', 'audit.py', 'selftest.py',
    'remove_network.py', 'remove_services.py', 'remove_account.py', 'removed_backup.py', 'uninstall.py',
    'first_run.py', 'nodes.py', 'updates.py', 'performance.py', 'releases.py', 'proton.py',
)
BACKUP_NAME = re.compile(r'\d{8}T\d{6}Z-[a-f0-9]{8}\Z', re.ASCII)
MAX_ENTRIES = 1024


def proxy_account(create=True):
    try:
        account = pwd.getpwnam(c.USER)
    except KeyError:
        if not create:
            raise c.Error(c.tr('The Tunvoy proxy account is missing.', 'Нет учётной записи прокси Tunvoy.')) from None
        shell = host.which('nologin') or '/bin/false'
        c.run('useradd', '--system', '--user-group', '--no-create-home', '--home-dir', str(c.STATE), '--shell', shell, c.USER)
        account = pwd.getpwnam(c.USER)
    if any(p.pw_name != c.USER and p.pw_uid == account.pw_uid for p in pwd.getpwall()):
        raise c.Error(c.tr('The proxy UID belongs to more than one account.',
                           'UID прокси принадлежит нескольким учётным записям.'))
    if account.pw_dir != str(c.STATE) or set(os.getgrouplist(c.USER, account.pw_gid)) != {account.pw_gid}:
        raise c.Error(c.tr('The proxy account has an unexpected home directory or extra groups.',
                           'У прокси другая домашняя папка или лишние группы.'))
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise c.Error(c.tr('The proxy UID and GID must both be nonzero.',
                           'UID и GID прокси должны отличаться от нуля.'))
    if account.pw_shell not in ('/usr/sbin/nologin', '/sbin/nologin', '/usr/bin/nologin', '/bin/nologin', '/bin/false', '/usr/bin/false'):
        raise c.Error(c.tr('The proxy account must have a noninteractive shell.',
                           'Для прокси нужна оболочка без интерактивного входа.'))
    group = grp.getgrgid(account.pw_gid)
    if group.gr_name != c.USER or any(n != c.USER for n in group.gr_mem) or any(p.pw_name != c.USER and p.pw_gid == account.pw_gid for p in pwd.getpwall()):
        raise c.Error(c.tr('The proxy account requires its own group with no other members.',
                           'Прокси нужна отдельная группа без других участников.'))
    return account


def provision_dirs(account):
    for folder in (c.BIN.parent, c.LIB.parent, c.UNIT_DIR):
        if not folder.exists():
            c.ensure_dir(folder, 0o755)
        st = folder.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise c.Error(c.tr('Unsafe system directory.', 'Небезопасная системная папка.'))
    c.ensure_dir(c.ROOT, 0o750, account.pw_gid)
    for p in (c.OVPN, c.PROFILES, c.BACKUPS):
        c.ensure_dir(p)
    c.ensure_dir(c.LIB, 0o755)
    c.ensure_dir(c.LIB / 'tunvoy_core', 0o755)


def retained():
    marker = c.LIB / 'standalone.json'
    if not audit.found(marker):
        return False
    check_storage_paths()
    st = marker.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o077:
        raise c.Error(c.tr('Unsafe standalone marker.', 'Небезопасный файл состояния автономной установки.'))
    data = c.load_json(marker)
    package = c.LIB / 'tunvoy_core'
    expected = {c.BIN, *(package / name for name in MODULES)}
    if (set(data) != {p.name for p in expected} or set(c.LIB.iterdir()) != {package, marker}
            or set(package.iterdir()) != expected - {c.BIN}):
        raise c.Error(c.tr('Incomplete standalone installation.', 'Неполная автономная установка.'))
    for file in expected:
        st = file.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o7022:
            raise c.Error(c.tr('Unsafe standalone program file.', 'Небезопасный файл автономной программы.'))
        _verified_text(file, data[file.name])
    return True


def mode():
    if any(path.is_symlink() for path in (c.ROOT, c.LIB, c.OVPN, c.PROFILES, c.BACKUPS, c.LIB/'tunvoy_core')):
        return 'partial'
    if c.SETTINGS.is_file() and not c.SETTINGS.is_symlink():
        return 'managed'
    if retained() and not profiles.names() and not any(audit.found(p) for p in (
            c.MIHOMO, c.GUARD, c.ACTIVE, c.AUTH, c.STATE, *(c.UNIT_DIR / u for u in c.UNITS))):
        return 'clean'
    for x in (c.SETTINGS, c.MIHOMO, c.GUARD, c.ACTIVE, c.AUTH, c.BIN, c.STATE,
              *(c.UNIT_DIR/u for u in c.UNITS)):
        if audit.found(x):
            return 'partial'
    for x in (c.ROOT, c.LIB, c.OVPN, c.PROFILES, c.BACKUPS, c.LIB/'tunvoy_core'):
        if x.is_symlink() or (x.exists() and not x.is_dir()):
            return 'partial'
    if profiles.names() or any(audit.found(c.LIB/'tunvoy_core'/m) for m in MODULES):
        return 'partial'
    return 'clean'


def _mode_label(kind):
    return {'clean': 'чистая установка', 'partial': 'неполная установка', 'managed': 'настроено'}.get(kind, kind)


def check_storage_paths():
    for path in (c.ROOT.parent, c.ROOT, c.OVPN, c.PROFILES, c.BACKUPS, c.LIB.parent, c.LIB,
                 c.LIB / 'tunvoy_core', c.BIN.parent.parent, c.BIN.parent, c.UNIT_DIR.parent, c.UNIT_DIR):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise c.Error(c.tr(f'Unsafe installation directory: {path}',
                               f'Небезопасная папка установки: {path}'))


def paths(extra=()):
    return sorted(set([c.SETTINGS, c.MIHOMO, c.GUARD, c.ACTIVE, c.AUTH, c.BIN,
                       *(c.UNIT_DIR/u for u in c.UNITS),
                       *(c.LIB/'tunvoy_core'/m for m in MODULES),
                       *(c.PROFILES/n for n in profiles.names()), *extra]), key=str)


def allowed(path):
    if path.parent == c.PROFILES:
        return bool(c.NAME.fullmatch(path.name))
    return (path in (c.SETTINGS,c.MIHOMO,c.GUARD,c.ACTIVE,c.AUTH,c.BIN)
            or (path.parent == c.UNIT_DIR and path.name in c.UNITS)
            or (path.parent == c.LIB/'tunvoy_core' and path.name in MODULES))


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove_file(path):
    try:
        path.unlink()
    except FileNotFoundError:
        return
    _sync_directory(path.parent)


def _snapshot(folder, items):
    c.ensure_dir(folder)
    entries = []
    standalone = not audit.found(c.SETTINGS) and retained()
    for index, path in enumerate(items):
        if not allowed(path):
            raise c.Error(c.tr('Invalid backup path.', 'Недопустимый путь в резервной копии.'))
        if path.is_symlink():
            raise c.Error(c.tr(f'Unexpected symbolic link in the installation: {path}',
                               f'Неожиданная символическая ссылка в установке: {path}'))
        if not path.exists() or (standalone and (path == c.BIN or path.parent == c.LIB / 'tunvoy_core')):
            entries.append({'path': str(path), 'present': False})
            continue
        s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o7022:
            raise c.Error(c.tr(f'Unsafe installation file: {path}', f'Небезопасный файл установки: {path}'))
        file = f'{index:04d}.txt'
        text = c.read_text(path)
        c.atomic(folder/file, text)
        digest = hashlib.sha256(text.encode()).hexdigest()
        entries.append({
            'path': str(path), 'present': True, 'file': file, 'sha256': digest,
            'mode': stat.S_IMODE(s.st_mode), 'gid': s.st_gid,
        })
    enabled = {u: c.system('is-enabled', u, check=False).stdout.strip() == 'enabled' for u in c.UNITS}
    running = {u: c.system('is-active', '--quiet', u, check=False).returncode == 0 for u in c.UNITS}
    c.write_json(folder/'manifest.json', {
        'schema': 2, 'kind': 'clean' if standalone else mode(), 'entries': entries,
        'standalone': standalone,
        'enabled': enabled, 'running': running, 'modules': list(MODULES),
    })
    c.atomic(folder/'manifest.sha256', hashlib.sha256((folder/'manifest.json').read_bytes()).hexdigest())


def backup(extra=()):
    check_storage_paths()
    items = paths(extra)
    if len(items) > MAX_ENTRIES:
        raise c.Error(c.tr('The backup exceeds the limit of 1,024 entries.',
                           'В резервной копии больше 1024 записей.'))
    name = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8]
    c.ensure_dir(c.BACKUPS)
    with tempfile.TemporaryDirectory(prefix='.stage-', dir=c.BACKUPS) as stage:
        folder = Path(stage) / name
        _snapshot(folder, items)
        manifest(name, base=Path(stage))
        if audit.found(c.BACKUPS / name):
            raise c.Error(c.tr('The backup ID is already in use.',
                               'Такой идентификатор резервной копии уже используется.'))
        os.replace(folder, c.BACKUPS / name)
        _sync_directory(c.BACKUPS)
    print(c.tr(f'Backup saved: {name} (root only, contains secrets).',
               f'Резервная копия сохранена: {name} (секреты, только root).'), flush=True)
    return name


def list_backups(*, restorable_only=False):
    if c.BACKUPS.is_symlink() or not c.BACKUPS.is_dir():
        return []
    names = []
    for folder in c.BACKUPS.iterdir():
        if not BACKUP_NAME.fullmatch(folder.name):
            continue
        try:
            header = _read_manifest(folder)
        except (c.Error, OSError):
            continue
        if not restorable_only or header['kind'] == 'managed':
            names.append(folder.name)
    return sorted(names, reverse=True)


def _verified_text(path, digest):
    content = c.read_text(path)
    data = content.encode()
    if len(data) != path.lstat().st_size or hashlib.sha256(data).hexdigest() != digest:
        raise c.Error(c.tr('Backup checksum mismatch.', 'Контрольная сумма резервной копии не совпадает.'))
    return content


def _private_backup_file(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
        raise c.Error(c.tr('Unsafe backup file. Check ownership, links and permissions.',
                           'Небезопасный файл резервной копии. Проверьте владельца, ссылки и права.'))


def _read_manifest(folder):
    for path in (folder.parent, folder):
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise c.Error(c.tr('Unsafe backup directory.', 'Небезопасная папка резервной копии.'))
    for name in ('manifest.json', 'manifest.sha256'):
        _private_backup_file(folder / name)
    content = _verified_text(folder / 'manifest.json', c.read_text(folder / 'manifest.sha256', 64))
    try:
        m = json.loads(content)
    except (ValueError, RecursionError):
        raise c.Error(c.tr('Invalid backup manifest.', 'Некорректное описание резервной копии.')) from None
    if (not isinstance(m, dict) or type(m.get('schema')) is not int or m['schema'] != 2
            or m.get('kind') not in ('managed', 'clean', 'partial')
            or not isinstance(m.get('entries'), list) or not 1 <= len(m['entries']) <= MAX_ENTRIES):
        raise c.Error(c.tr('Unsupported backup format.', 'Формат резервной копии не поддерживается.'))
    for field in ('enabled', 'running'):
        values = m.get(field)
        if not isinstance(values, dict) or any(type(values.get(u)) is not bool for u in c.UNITS):
            raise c.Error(c.tr('Invalid service state in backup.',
                               'В резервной копии указано неверное состояние служб.'))
    return m


def manifest(name, *, base=None):
    if not isinstance(name, str) or not BACKUP_NAME.fullmatch(name):
        raise c.Error(c.tr('Invalid backup ID.', 'Неверный идентификатор резервной копии.'))
    folder = (c.BACKUPS if base is None else base) / name
    try:
        m = _read_manifest(folder)
    except OSError:
        raise c.Error(c.tr('Backup is missing or unreadable.',
                           'Резервная копия отсутствует или недоступна для чтения.')) from None
    result, seen, file_names = [], set(), set()
    for entry in m['entries']:
        if (not isinstance(entry, dict) or not isinstance(entry.get('path'), str)
                or type(entry.get('present')) is not bool):
            raise c.Error(c.tr('Invalid backup entry.', 'Некорректная запись в резервной копии.'))
        path = Path(entry['path'])
        if not allowed(path) or path in seen or str(path) != entry['path'] or path.is_symlink():
            raise c.Error(c.tr('Invalid or duplicate backup path.',
                               'Недопустимый или повторяющийся путь в резервной копии.'))
        seen.add(path)
        data = None
        if entry['present']:
            filename = entry.get('file')
            bits = entry.get('mode')
            if (not isinstance(filename, str) or not re.fullmatch(r'[0-9]{4}\.txt', filename)
                    or filename in file_names or type(entry.get('gid')) is not int or entry['gid'] < 0
                    or type(bits) is not int or not 0 <= bits <= 0o777 or bits & 0o022):
                raise c.Error(c.tr('Invalid backup metadata.', 'Некорректные метаданные резервной копии.'))
            file_names.add(filename)
            try:
                _private_backup_file(folder / filename)
                data = _verified_text(folder / filename, entry.get('sha256'))
            except OSError:
                raise c.Error(c.tr('A backup file is missing or unreadable.',
                                   'Файл резервной копии отсутствует или недоступен для чтения.')) from None
        result.append((path, entry, data))
    required = {p for p in paths() if p.parent != c.PROFILES}
    if m.get('modules') != list(MODULES):
        raise c.Error(c.tr('Unknown module list in backup.', 'Неизвестный список модулей в резервной копии.'))
    if 'logging' in m and type(m['logging']) is not bool:
        raise c.Error(c.tr('Invalid event logging preference.', 'Неверная настройка журнала событий.'))
    if 'proxy_uid' in m and (type(m['proxy_uid']) is not int or not 0 < m['proxy_uid'] < 4294967295):
        raise c.Error(c.tr('Invalid proxy UID in backup.', 'Неверный UID прокси в резервной копии.'))
    if not required <= seen:
        raise c.Error(c.tr('Incomplete backup manifest.', 'Неполное описание резервной копии.'))
    return m, result


def stop_chain(proxy=True):
    args = (c.UNITS[2], c.UNITS[1]) if proxy else (c.UNITS[2],)
    present = []
    for unit in args:
        state = c.system('show', '-p', 'LoadState', '--value', unit, check=False)
        if state.stdout.strip() != 'not-found':
            present.append(unit)
    if present:
        c.system('stop', *present, timeout=55)
    with contextlib.suppress(FileNotFoundError):
        c.STATUS.unlink()


def start_chain():
    network.verify_guard()
    c.system('start', '--no-block', c.UNITS[1], c.UNITS[2])


def wait_connected(name, wait=240):
    deadline = time.monotonic() + wait
    last = 0
    while time.monotonic() < deadline:
        try:
            s = c.load_json(c.STATUS)
            pid = c.system('show', '-p', 'MainPID', '--value', c.UNITS[2]).stdout.strip()
            if c.fresh_connection(s, name, pid) and network.tunnel_route():
                network.verify_guard()
                print(c.tr('Tunnel verified:', 'Туннель проверен:'), c.label(s.get('ipv4')), flush=True)
                return
        except (c.Error, KeyError, TypeError, OSError):
            pass
        if time.monotonic() - last >= 15:
            print(c.tr('Waiting for the tunnel. Run tunvoy status to check progress.',
                       'Ожидание туннеля. Проверить состояние можно командой tunvoy status.'), flush=True)
            last = time.monotonic()
        time.sleep(2)
    raise c.Error(c.tr('Tunnel verification timed out.', 'Время ожидания проверки туннеля истекло.'))


def _settings(value):
    from . import nodes
    if (not isinstance(value, dict) or type(value.get('schema')) is not int
            or value['schema'] != 1 or not isinstance(value.get('network'), dict)):
        raise c.Error(c.tr('Unsupported manager settings. Check the installed Tunvoy version.',
                           'Настройки не поддерживаются. Проверьте установленную версию Tunvoy.'))
    network.validate_network(value['network'])
    c.profile_name(value.get('selected'))
    nodes.validate(value)
    return value


def restore(name, wait=240, activate=True, *, snapshot=False):
    check_storage_paths()
    m, entries = manifest(name)
    if m['kind'] != 'managed':
        raise c.Error(c.tr('Only a backup of a managed installation can be restored. The network guard stays in place.',
                           'Восстановить можно только копию настроенной установки. Сетевая защита сохраняется.'))
    files = {path: text for path, _, text in entries if text is not None}
    if not {c.GUARD, c.ACTIVE, c.AUTH, c.MIHOMO, c.SETTINGS} <= files.keys():
        raise c.Error(c.tr('The backup is missing required configuration files.',
                           'В резервной копии нет необходимых файлов настроек.'))
    try:
        cfg = _settings(json.loads(files[c.SETTINGS]))
        proxy = json.loads(files[c.MIHOMO])
    except (ValueError, RecursionError):
        raise c.Error(c.tr('Invalid JSON in the backup configuration.',
                           'В настройках резервной копии некорректный JSON.')) from None
    if not isinstance(proxy, dict) or 'proxy-providers' not in proxy:
        raise c.Error(c.tr('The backup is missing Mihomo subscription settings.',
                           'В резервной копии нет настроек подписок Mihomo.'))
    selected = c.PROFILES / cfg['selected']
    if selected not in files:
        raise c.Error(c.tr('The selected profile is missing from the backup.',
                           'В резервной копии нет выбранного профиля.'))
    parsed = {path: profiles.parse(text) for path, text in files.items() if path.parent == c.PROFILES}
    old = parsed[selected]
    guard_data = files[c.GUARD]
    validate_auth(files[c.AUTH])
    binary = tools()
    account = proxy_account(False)
    current = network.detect()
    if any(cfg['network'][key] != current[key] for key in ('interface', 'lan')):
        raise c.Error(c.tr('The local network changed. Restore stopped.',
                           'Локальная сеть изменилась. Восстановление остановлено.'))
    network.check_ssh(current)
    servers = network.dns_list(proxy)
    if (files[c.ACTIVE] != profiles.active_text(old)
            or proxy != mihomo.build(proxy['proxy-providers'], servers)
            or guard_data != network.rules(current, m.get('proxy_uid', account.pw_uid), old.endpoints, servers)):
        raise c.Error(c.tr('The backup does not match the current network, proxy UID or generated files.',
                           'Резервная копия не соответствует текущей сети, UID прокси или созданным файлам.'))
    guard_data = network.rules(current, account.pw_uid, old.endpoints, servers)
    validate_mihomo(proxy, binary, account)
    validate_guard(guard_data)
    sources = _release_sources()
    if snapshot and _guard_present():
        candidates = [guard_data]
        try:
            active = _settings(c.load_json(c.SETTINGS))
            if all(active['network'][key] == current[key] for key in ('interface', 'lan')):
                existing = profiles.get(active['selected'])
                resolvers = network.dns_list(c.load_json(c.MIHOMO))
                candidates.append(network.rules(current, account.pw_uid, existing.endpoints, resolvers))
        except (c.Error, OSError):
            pass
        _verified_live_guard(*candidates)
    rollback = False
    if not snapshot and audit.found(c.PENDING):
        pending = c.load_json(c.PENDING)
        rollback = pending.get('kind') == 'managed' and pending.get('backup') == name

    def apply():
        provision_dirs(account)
        _replace_guard(guard_data)
        for path, _, data in entries:
            if path in (c.GUARD, c.BIN) or path.parent in (c.UNIT_DIR, c.LIB / 'tunvoy_core'):
                continue
            if data is None:
                if rollback:
                    remove_file(path)
            elif path == c.MIHOMO:
                c.atomic(path, data, 0o640, account.pw_gid)
            else:
                c.atomic(path, data, 0o600)
        install_files(binary, sources=sources)
        c.system('daemon-reload')
        c.system('enable', c.UNITS[0])
        c.system('start', c.UNITS[0])
        network.verify_guard(expected_text=guard_data)
        if activate:
            for unit in c.UNITS[1:]:
                c.system('enable' if m['enabled'][unit] else 'disable', unit)
            if m['running'][c.UNITS[2]]:
                start_chain()
                wait_connected(cfg['selected'], wait)
            elif m['running'][c.UNITS[1]]:
                c.system('start', '--no-block', c.UNITS[1])
        if 'logging' in m:
            from . import eventlog
            eventlog.configure(m['logging'])

    if snapshot:
        extra = tuple(p for p in files if p.parent == c.PROFILES)
        if mode() == 'partial':
            if audit.found(c.PENDING):
                raise c.Error(c.tr('Run tunvoy recover to resume the pending operation.',
                                   'Выполните tunvoy recover, чтобы продолжить незавершённую операцию.'))
            previous = backup(extra)
            c.write_json(c.PENDING, {'kind': 'restore', 'backup': previous, 'target': name})
            try:
                apply()
            except (Exception, KeyboardInterrupt):
                print(c.tr('Restore interrupted. Run tunvoy recover to retry the selected backup.',
                           'Восстановление прервано. Повторите его командой tunvoy recover.'), flush=True)
                raise
            remove_file(c.PENDING)
        elif mode() == 'managed':
            transaction(apply, extra=extra, wait=wait)
        else:
            raise c.Error(c.tr('Restoring requires an existing installation.',
                               'Для восстановления нужна существующая установка.'))
    else:
        apply()
        remove_file(c.PENDING)
    print(c.tr('Backup restored. The network guard is active.',
               'Резервная копия восстановлена. Сетевая защита активна.'), flush=True)


def _guard_present():
    return any(line.split()[:3] == ['table', 'inet', c.TABLE]
               for line in c.run('nft', 'list', 'tables').stdout.splitlines())


def _verified_live_guard(*choices):
    for candidate in dict.fromkeys(choices):
        try:
            network.verify_guard(expected_text=candidate)
            return candidate
        except (c.Error, OSError):
            continue
    raise c.Error(c.tr('The live firewall differs from the expected Tunvoy rules. Review it before continuing.',
                       'Правила межсетевого экрана отличаются от правил Tunvoy. Проверьте их.'))


def _replace_guard(guard_data):
    try:
        network.verify_guard()
    except (c.Error, OSError):
        if _guard_present():
            _verified_live_guard(guard_data)
        else:
            c.atomic(c.GUARD, guard_data)
            network.create_guard(guard_data)
            stop_chain()
            return
    stop_chain()
    c.atomic(c.GUARD, guard_data)
    network.apply()


def transaction(action, extra=(), wait=240, *, saved=None):
    if audit.found(c.PENDING):
        raise c.Error(c.tr('An operation is pending. Run tunvoy recover first.',
                           'Есть незавершённая операция. Сначала выполните tunvoy recover.'))
    kind = mode()
    name = backup(extra)
    pending = {'backup': name, 'kind': kind}
    if saved is not None:
        pending['saved'] = saved
    c.write_json(c.PENDING, pending)
    try:
        action()
    except (Exception, KeyboardInterrupt) as error:
        print(c.tr(f'Operation failed ({type(error).__name__}). Backup: {name}.',
                   f'Сбой операции ({type(error).__name__}). Резервная копия: {name}.'), flush=True)
        if kind == 'managed':
            try:
                restore(name, wait=wait)
            except (Exception, KeyboardInterrupt):
                print(c.tr('Rollback could not be verified. Check the guard locally and run tunvoy recover.',
                           'Не удалось подтвердить откат. Проверьте защиту локально и выполните tunvoy recover.'), flush=True)
        else:
            print(c.tr('Setup was interrupted. Run tunvoy recover from a local console. Direct access is not restored automatically.',
                       'Настройка прервана. В локальной консоли выполните tunvoy recover. Прямой доступ сам не восстановится.'), flush=True)
        raise
    else:
        remove_file(c.PENDING)


def validate_guard(text):
    with tempfile.TemporaryDirectory(prefix='tunvoy-guard-', dir='/run') as d:
        path = Path(d)/'guard.nft'
        c.atomic(path, text)
        result = c.run('nft', '-c', '-f', path, check=False)
        if result.returncode:
            raise c.Error('nft -c: ' + c.label(result.stderr))


def validate_mihomo(config, binary, account):
    if not account.pw_uid or not account.pw_gid:
        raise c.Error(c.tr('Mihomo validation requires a nonzero UID and GID.',
                           'Для проверки Mihomo нужны ненулевые UID и GID.'))
    with tempfile.TemporaryDirectory(prefix='tunvoy-test-', dir='/run') as d:
        path = Path(d)
        os.chown(path, 0, account.pw_gid)
        os.chmod(path, 0o710)
        cache = path/'cache'
        cache.mkdir(mode=0o700)
        os.chown(cache, account.pw_uid, account.pw_gid)
        candidate = path/'candidate.json'
        try:
            c.write_json(candidate, config, mode=0o640, gid=account.pw_gid)
            try:
                result = subprocess.run([binary, '-t', '-d', cache, '-f', candidate],
                    timeout=60, user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                    umask=0o077, cwd=cache, env={**c.ENV, 'HOME': str(cache)},
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                raise c.Error(c.tr('Could not run mihomo -t with restricted permissions.',
                                   'Не удалось запустить mihomo -t с ограниченными правами.')) from None
            if result.returncode:
                raise c.Error(c.tr('Mihomo validation failed. Check its version and configuration. Output is hidden to protect subscription URLs.',
                                   'Ошибка проверки Mihomo. Проверьте версию и настройки. Вывод скрыт для защиты ссылок на подписки.'))
        finally:
            with contextlib.suppress(FileNotFoundError):
                candidate.unlink()


def validate_auth(text):
    lines = text.replace('\r\n', '\n').removesuffix('\n').split('\n')
    if len(lines) != 2 or any(
        not line.strip() or not line.isprintable() or len(line.encode('utf-8')) > 127 for line in lines
    ):
        raise c.Error(c.tr('OpenVPN credentials must contain two nonempty lines of at most 127 bytes each.',
                           'Данные OpenVPN должны состоять из двух непустых строк до 127 байт каждая.'))
    return '\n'.join(lines) + '\n'


def _release_sources():
    source = Path(__file__).resolve().parent
    launcher = c.BIN if source.parent == c.LIB else source.parent / 'tunvoy'
    sources = {}
    for path in (launcher, *(source / name for name in MODULES)):
        try:
            text = c.read_text(path)
            compile(text, str(path), 'exec')
        except (SyntaxError, OSError, ValueError, RecursionError, c.Error):
            raise c.Error(c.tr(f'Incomplete or invalid release file: {path.name}. Verify the archive.',
                               f'Файл выпуска отсутствует или повреждён: {path.name}. Проверьте архив.')) from None
        sources[path.name] = text
    return sources


def _manager_parents(path, *, create=False):
    for folder in reversed(path.parents):
        if not audit.found(folder):
            if not create:
                break
            folder.mkdir(mode=0o755)
            folder.chmod(0o755)
            _sync_directory(folder.parent)
        st = folder.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise c.Error(c.tr(f'Unsafe installation directory: {folder}',
                               f'Небезопасная папка установки: {folder}'))


def _undo_manager(files):
    for path, original in reversed(files.items()):
        if audit.found(path) and os.path.samestat(path.lstat(), original):
            if stat.S_ISDIR(original.st_mode):
                path.rmdir()
            else:
                path.unlink()
    for folder in (c.LIB.parent, c.BIN.parent):
        _sync_directory(folder)


def release_hashes():
    return {name: hashlib.sha256(text.encode()).hexdigest() for name, text in _release_sources().items()}


def install_manager():
    for path in (c.LIB, c.BIN):
        _manager_parents(path)
    check_storage_paths()
    if audit.found(c.PENDING) or audit.found(c.REMOVING):
        raise c.Error(c.tr('Finish the interrupted operation before installing the manager.',
                           'Перед установкой менеджера завершите прерванную операцию.'))
    if mode() != 'clean':
        raise c.Error(c.tr('Tunvoy is already configured or incomplete. Run tunvoy audit first.',
                           'Tunvoy уже настроен или установлен не полностью. Сначала выполните tunvoy audit.'))
    sources = _release_sources()
    hashes = {name: hashlib.sha256(text.encode()).hexdigest() for name, text in sources.items()}
    if retained():
        if c.load_json(c.LIB / 'standalone.json') != hashes:
            raise c.Error(c.tr('A different manager is installed. Remove it using its own menu first.',
                               'Установлен другой менеджер. Сначала удалите его через собственное меню.'))
        c.require_file_mode(c.BIN, 0o755)
        return
    if audit.found(c.LIB) or audit.found(c.BIN):
        raise c.Error(c.tr('The installation path is already in use. No files were replaced.',
                           'Путь установки уже занят. Файлы не заменены.'))
    for path in (c.LIB, c.BIN):
        _manager_parents(path, create=True)
    with tempfile.TemporaryDirectory(prefix='.tunvoy-', dir=c.LIB.parent) as modules, \
            tempfile.TemporaryDirectory(prefix='.tunvoy-', dir=c.BIN.parent) as executables:
        package = Path(modules) / 'tunvoy_core'
        marker = Path(modules) / 'standalone.json'
        launcher = Path(executables) / 'tunvoy'
        c.ensure_dir(package, 0o755)
        for name in MODULES:
            c.atomic(package / name, sources[name], 0o644)
        c.write_json(marker, hashes)
        c.atomic(launcher, sources['tunvoy'], 0o755)
        c.LIB.mkdir(mode=0o700)
        installed = {c.LIB: c.LIB.lstat()}
        try:
            for path in (package, *(package / name for name in MODULES), marker):
                installed[c.LIB / path.relative_to(modules)] = path.lstat()
            package.rename(c.LIB / package.name)
            marker.rename(c.LIB / marker.name)
            c.LIB.chmod(0o755)
            _sync_directory(c.LIB)
            _sync_directory(c.LIB.parent)
            installed[c.BIN] = launcher.lstat()
            os.link(launcher, c.BIN, follow_symlinks=False)
            launcher.unlink()
            _sync_directory(c.BIN.parent)
            if shutil.which('restorecon', path=c.ENV['PATH']):
                c.run('restorecon', '-R', c.LIB, c.BIN, timeout=60)
            if not retained() or c.load_json(c.LIB / marker.name) != hashes:
                raise c.Error(c.tr('Manager verification failed.', 'Проверка менеджера не пройдена.'))
        except BaseException:
            _undo_manager(installed)
            raise


def install_files(binary, *, sources=None):
    if sources is None:
        sources = _release_sources()
    units = unit_texts(binary)
    for name in MODULES:
        c.atomic(c.LIB / 'tunvoy_core' / name, sources[name], 0o644)
    c.atomic(c.BIN, sources['tunvoy'], 0o755)
    for unit, text in units.items():
        c.atomic(c.UNIT_DIR/unit, text, 0o755 if c.OPENRC else 0o644)
    if shutil.which('restorecon', path=c.ENV['PATH']):
        c.run('restorecon', '-R', c.ROOT, c.LIB, c.BIN, *(c.UNIT_DIR/u for u in c.UNITS), timeout=60)
    services.verify()
    if audit.found(c.LIB / 'standalone.json'):
        remove_file(c.LIB / 'standalone.json')


def local_access():
    current = network.detect()
    network.check_ssh(current)
    if mode() == 'managed':
        saved = _settings(c.load_json(c.SETTINGS))['network']
        if any(saved[k] != current[k] for k in ('interface', 'lan')):
            raise c.Error(c.tr('The interface or subnet changed. Check the network from a local console.',
                               'Интерфейс или подсеть изменились. Проверьте сеть из локальной консоли.'))
    return current


def interactive_access():
    if network.ssh_session():
        local_access()


def read_secret(prompt):
    interactive_access()
    return c.secret(prompt)


def read_auth():
    from . import proton
    username = c.checked_line(read_secret(c.tr('OpenVPN username: ', 'Логин OpenVPN: ')), 127)
    password = c.checked_line(read_secret(c.tr('OpenVPN password: ', 'Пароль OpenVPN: ')), 127)
    auth = validate_auth(username + '\n' + password + '\n')
    proton.settings(auth)
    return auth


def _copy_preferences(settings, preferences):
    from . import nodes
    nodes.copy_preference(settings, preferences)
    if 'update_repo' in settings or 'update_repo_id' in settings:
        if (not isinstance(settings.get('update_repo'), str) or type(settings.get('update_repo_id')) is not int
                or not settings['update_repo'] or settings['update_repo_id'] <= 0):
            raise c.Error(c.tr('Invalid saved update repository.', 'Неверный адрес или идентификатор репозитория обновлений.'))
        preferences.update(update_repo=settings['update_repo'], update_repo_id=settings['update_repo_id'])


def _saved_config(backup_id, current, *, preferences=None):
    from . import removed_backup
    removed_backup.verify(backup_id)
    header, entries = manifest(backup_id, base=removed_backup.BASE / backup_id / 'current')
    payload = {path: value for path, _, value in entries if value is not None}
    settings = _settings(json.loads(payload[c.SETTINGS]))
    if any(settings['network'][key] != current[key] for key in ('interface', 'lan')):
        raise c.Error(c.tr('The network differs from the saved installation.',
                           'Текущая сеть отличается от сети сохранённой установки.'))
    active = settings['selected']
    items = {c.profile_name(p.name): profiles.parse(raw) for p, raw in payload.items() if p.parent == c.PROFILES}
    proxy = json.loads(payload[c.MIHOMO])
    servers = network.dns_list(proxy)
    if (header['kind'] != 'managed' or 'proxy_uid' not in header
            or proxy != mihomo.build(proxy['proxy-providers'], servers)
            or profiles.active_text(items[active]) != payload[c.ACTIVE]
            or payload[c.GUARD] != network.rules(current, header['proxy_uid'], items[active].endpoints, servers)):
        raise c.Error(c.tr('The saved installation is inconsistent. No network changes made.',
                           'Данные сохранённой установки не совпадают. Параметры сети не изменены.'))
    if preferences is not None:
        _copy_preferences(settings, preferences)
    return active, items, validate_auth(payload[c.AUTH]), proxy, header['logging']


def _bootstrap_saved(config, *, confirm=True):
    providers = config['proxy-providers']
    if any(item['proxy'] == 'DIRECT' for item in providers.values()):
        return config
    key = next(iter(providers))
    if confirm:
        print(c.tr('All saved subscriptions require the proxy, but the node cache is empty.',
                   'Все сохранённые подписки требуют прокси, но в кеше нет узлов.'))
        print(c.tr(f'Use DIRECT updates for {key} on this installation? The saved backup will stay unchanged.',
                   f'Включить прямые обновления (DIRECT) для {key}? Копия не изменится.'))
        print(c.tr('This exposes your direct IP to the subscription provider until you change its update route.',
                   'До смены маршрута обновления провайдер подписки будет видеть ваш реальный IP.'))
        if not sys.stdin.isatty() or c.read_input(c.tr(
            'Type YES to allow direct updates or press Enter to cancel: ',
            'Введите YES для прямых обновлений или нажмите Enter для отмены: '), limit=16) != 'YES':
            raise c.Error(c.tr('Installation cancelled. No update route was changed.',
                               'Установка отменена. Маршрут обновления не изменён.'))
    updated = {**providers, key: {**providers[key], 'proxy': 'DIRECT'}}
    return mihomo.build(updated, network.dns_list(config))


def _import_history(saved):
    from . import removed_backup
    try:
        removed_backup.import_saved(saved)
    except (c.Error, OSError):
        raise c.Error(c.tr('The connection is installed. Backup history import failed. The export is still available.',
                           'Подключение настроено. История не импортирована. Сохранённая копия доступна.')) from None


def setup(wait=240, install_missing=False, *, saved=None, initial=None, progress=None):
    def report(stage):
        if progress is not None and initial is not None:
            progress(stage)

    report('validate')
    check_storage_paths()
    if audit.found(c.PENDING):
        raise c.Error(c.tr('An operation is pending. Run tunvoy recover first.',
                           'Есть незавершённая операция. Сначала выполните tunvoy recover.'))
    kind = mode()
    if kind == 'partial':
        raise c.Error(c.tr('Partial installation detected. Run tunvoy audit and check for pending recovery.',
                           'Неполная установка. Проверьте через tunvoy audit, нужно ли восстановление.'))
    if initial is not None and (saved is not None or kind != 'clean'):
        raise c.Error(c.tr('The installation state changed. Reopen the menu.',
                           'Состояние установки изменилось. Откройте меню заново.'))
    if saved is not None and kind != 'clean':
        raise c.Error(c.tr('Saved installation requires a clean host.',
                           'Для восстановления сохранённой установки нужна чистая система.'))
    sources = _release_sources()
    binary = tools(install_missing)
    current = local_access()
    if kind == 'clean':
        network.check_free()
    if initial is not None:
        settings = {'schema': 1}
        name, imported, auth, config, logging = initial.validated()
        profile = imported[name]
    elif saved is not None:
        settings = {'schema': 1}
        name, imported, auth, config, logging = _saved_config(saved, current, preferences=settings)
        config = _bootstrap_saved(config)
        profile = imported[name]
    elif kind == 'managed':
        old = c.load_json(c.MIHOMO)
        config = mihomo.build(old['proxy-providers'], network.dns_list(old))
        settings = _settings(c.load_json(c.SETTINGS))
        name = settings['selected']
        profile = profiles.get(name)
        auth = validate_auth(c.read_text(c.AUTH, 4096))
    else:
        settings = {'schema': 1}
        raw = Path(c.read_input(c.tr('Absolute path to the official Proton TCP profile (.ovpn): ',
                                     'Полный путь к официальному TCP-профилю Proton (.ovpn): ')).strip())
        if not raw.is_absolute():
            raise c.Error(c.tr('Enter an absolute path.', 'Укажите абсолютный путь.'))
        name = profiles.import_name(raw.name)
        profile = profiles.parse(c.read_text(raw, 512*1024))
        auth = read_auth()
        urls = {}
        while len(urls) < 32:
            value = read_secret(c.tr('Mihomo subscription URL (HTTPS, press Enter when done): ',
                                     'Ссылка на подписку Mihomo (HTTPS, Enter для завершения): ')).strip()
            if not value:
                if urls:
                    break
                raise c.Error(c.tr('Enter at least one subscription.', 'Добавьте хотя бы одну подписку.'))
            if any(item['url'] == value for item in urls.values()):
                print(c.tr('That link is already in the list.', 'Эта ссылка уже в списке.'))
                continue
            if len(urls) >= 32:
                raise c.Error(c.tr('Enter up to 32 links.', 'Допускается до 32 ссылок.'))
            key = f'subscription-{len(urls)+1}'
            urls[key] = mihomo.provider(key, value)
        print(c.tr('Mihomo contacts the bootstrap resolver and downloads subscriptions outside the VPN.',
                   'Mihomo обращается к начальному DNS-серверу и загружает подписки в обход VPN.'))
        print(c.tr('Press Enter for Cloudflare DNS over HTTPS. A bare IPv4 address enables plaintext DNS.',
                   'Enter — DNS через HTTPS от Cloudflare. Только IPv4 — DNS без шифрования.'))
        dns = c.read_input(c.tr(f'Bootstrap resolvers [{c.DEFAULT_DNS}]: ',
                                f'Начальные DNS-серверы [{c.DEFAULT_DNS}]: '), limit=1024).split()
        config = mihomo.build(urls, list(dict.fromkeys(dns)) or [c.DEFAULT_DNS])
    if not network.dns_list(config)[0].startswith('https://'):
        print(c.tr('WARNING: Bootstrap DNS queries can leave the host unencrypted.',
                   'ВНИМАНИЕ: запросы к начальному DNS могут передаваться без шифрования.'))
    if saved is None and initial is None:
        imported = {name: profile}
    elif any(audit.found(c.PROFILES / key) for key in imported):
        raise c.Error(c.tr('Existing profiles would be overwritten.',
                           'Операция привела бы к перезаписи существующих профилей.'))
    for key, candidate in imported.items():
        c.profile_name(key)
        profiles.require_same_ca(candidate, profile)
    account = proxy_account(kind == 'clean')
    settings.update(selected=name, network=current)
    guard = network.rules(current, account.pw_uid, profile.endpoints, network.dns_list(config))
    validate_guard(guard)
    validate_mihomo(config, binary, account)
    if local_access() != current:
        raise c.Error(c.tr('The network route changed during setup.',
                           'Во время настройки изменился сетевой маршрут.'))
    if kind == 'clean':
        network.check_free(account.pw_uid)
    else:
        network.check_policy(account.pw_uid, current)
        if _guard_present():
            _verified_live_guard(guard)
    report('files')
    provision_dirs(account)
    print(c.tr(f'Mode: {kind} | Interface: {current["interface"]} | Network: {current["lan"]} | Profile: {name}',
               f'Режим: {_mode_label(kind)} | Интерфейс: {current["interface"]} | Сеть: {current["lan"]} | Профиль: {name}'))

    def action():
        if kind != 'clean':
            _replace_guard(guard)
        for filename, item in imported.items():
            c.atomic(c.PROFILES / filename, item.text)
        c.atomic(c.AUTH, auth)
        c.atomic(c.ACTIVE, profiles.active_text(profile))
        c.write_json(c.MIHOMO, config, mode=0o640, gid=account.pw_gid)
        if kind == 'clean':
            c.atomic(c.GUARD, guard)
        c.write_json(c.SETTINGS, settings)
        if initial is not None:
            from . import eventlog
            eventlog.configure(logging)
        install_files(binary, sources=sources)
        c.system('daemon-reload')
        if kind == 'clean':
            report('firewall')
            network.check_free(account.pw_uid)
            network.create_guard(guard)
        c.system('enable', c.UNITS[0])
        c.system('start', c.UNITS[0])
        network.verify_guard(expected_text=guard)
        c.system('enable', *c.UNITS[1:])
        report('tunnel')
        start_chain()
        wait_connected(name, wait)
        if saved is not None:
            from . import eventlog
            eventlog.configure(logging)
    transaction(action, extra=tuple(c.PROFILES / key for key in imported), wait=wait, saved=saved)
    if saved is not None:
        _import_history(saved)
    print(c.tr('Setup complete. The VPN tunnel is verified.', 'Настройка завершена. VPN-туннель проверен.'))


def resume_clean(wait=240, *, new_auth=False, replacement=None):
    pending = c.load_json(c.PENDING)
    if pending.get('kind') != 'clean' or mode() != 'managed':
        raise c.Error(c.tr('There is no fully staged installation to resume.',
                           'Нет полностью подготовленной установки для продолжения.'))
    previous, _ = manifest(pending['backup'])
    if previous['kind'] != 'clean':
        raise c.Error(c.tr('This backup does not belong to a clean installation.',
                           'Эта резервная копия не относится к чистой установке.'))
    binary = tools(False)
    account = proxy_account(False)
    current = local_access()
    cfg = c.load_json(c.SETTINGS)
    if cfg.get('schema') != 1 or cfg.get('network') != current:
        raise c.Error(c.tr('Network settings changed. Recovery stopped.',
                           'Параметры сети изменились. Восстановление остановлено.'))
    name = c.profile_name(cfg['selected'])
    profile = profiles.get(name)
    config = c.load_json(c.MIHOMO)
    if config != mihomo.build(config['proxy-providers'], network.dns_list(config)):
        raise c.Error(c.tr('The Mihomo configuration differs from the expected settings.',
                           'Конфигурация Mihomo отличается от ожидаемых настроек.'))
    saved = pending.get('saved')
    for other in profiles.names():
        c.require_file_mode(c.PROFILES / other, 0o600)
        profiles.require_same_ca(profiles.get(other), profile)
    if saved is not None:
        if replacement is not None:
            raise c.Error(c.tr('Cannot replace subscriptions during a saved backup restore.',
                               'Нельзя заменять подписки во время восстановления из сохранённой копии.'))
        saved_preferences, active_preferences = {}, {}
        selected, imported, _, expected, logging = _saved_config(saved, current, preferences=saved_preferences)
        _copy_preferences(cfg, active_preferences)
        if (selected != name or saved_preferences != active_preferences
                or config != _bootstrap_saved(expected, confirm=False)
                or set(imported) != set(profiles.names())
                or any(item.text != c.read_text(c.PROFILES / key) for key, item in imported.items())):
            raise c.Error(c.tr('The staged installation differs from its saved backup.',
                               'Подготовленная установка отличается от сохранённой копии.'))
    for path, mode_bits, gid in (
        (c.SETTINGS, 0o600, 0), (c.PROFILES/name, 0o600, 0),
        (c.AUTH, 0o600, 0), (c.ACTIVE, 0o600, 0),
        (c.MIHOMO, 0o640, account.pw_gid), (c.GUARD, 0o600, 0),
    ):
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or
                st.st_gid != gid or stat.S_IMODE(st.st_mode) != mode_bits):
            raise c.Error(c.tr(f'Unsafe file permissions: {path.name}',
                               f'Небезопасные права доступа к файлу: {path.name}'))
    validate_auth(c.read_text(c.AUTH, 4096))
    if c.read_text(c.ACTIVE) != profiles.active_text(profile):
        raise c.Error(c.tr('active.conf does not match the selected profile.',
                           'active.conf не соответствует выбранному профилю.'))
    guard = network.rules(current, account.pw_uid, profile.endpoints, network.dns_list(config))
    if c.read_text(c.GUARD) != guard:
        raise c.Error(c.tr('guard.nft does not match the selected profile.',
                           'guard.nft не соответствует выбранному профилю.'))
    missing = not _guard_present()
    if missing:
        network.check_free(account.pw_uid)
    else:
        _verified_live_guard(guard)
    print(c.tr('[ OK ] Firewall configuration ready (10 rules, default drop).',
               '[ OK ] Правила межсетевого экрана готовы (10 правил, по умолчанию DROP).'), flush=True)
    if replacement is not None:
        providers = {}
        existing = config['proxy-providers']
        if not 1 <= len(replacement) <= 32:
            raise c.Error(c.tr('Enter between 1 and 32 subscription links.',
                               'Введите от 1 до 32 ссылок на подписки.'))
        for url in replacement:
            key = next_provider(existing | providers)
            providers[key] = mihomo.provider(key, url)
        config = mihomo.build(providers, network.dns_list(config))
    validate_guard(guard)
    validate_mihomo(config, binary, account)
    if missing and any(c.system('is-active', '--quiet', u, check=False).returncode == 0 for u in c.UNITS):
        raise c.Error(c.tr('Services are running without the network guard. Check the host from a local console.',
                           'Службы работают без сетевой защиты. Проверьте систему из локальной консоли.'))
    if new_auth:
        new_value = read_auth()
        if local_access() != current:
            raise c.Error(c.tr('The network route changed during recovery.',
                               'Во время восстановления изменился сетевой маршрут.'))
        backup()
        c.atomic(c.AUTH, new_value)
    provision_dirs(account)
    if not missing:
        stop_chain()
    if replacement is not None:
        c.write_json(c.MIHOMO, config, mode=0o640, gid=account.pw_gid)
    install_files(binary)
    c.system('daemon-reload')
    if missing:
        network.check_free(account.pw_uid)
        network.create_guard(guard)
    c.system('enable', c.UNITS[0])
    c.system('start', c.UNITS[0])
    network.verify_guard(expected_text=guard)
    c.system('enable', *c.UNITS[1:])
    start_chain()
    wait_connected(name, wait)
    if saved is not None:
        from . import eventlog
        eventlog.configure(logging)
    remove_file(c.PENDING)
    if saved is not None:
        _import_history(saved)
    print(c.tr('RECOVERY_OK: Setup complete. The tunnel is verified.',
               'RECOVERY_OK: Настройка завершена. Туннель проверен.'), flush=True)


def switch(name, wait=240):
    name = c.profile_name(name)
    settings = c.load_json(c.SETTINGS)
    config = c.load_json(c.MIHOMO)
    new = profiles.get(name)
    old = profiles.get(settings['selected'])
    profiles.require_same_ca(new, old)
    local_access()
    account = proxy_account(False)
    guard = network.rules(settings['network'], account.pw_uid, new.endpoints, network.dns_list(config))
    intermediate = network.rules(settings['network'], account.pw_uid, (*old.endpoints, *new.endpoints), network.dns_list(config))
    validate_guard(guard)
    validate_guard(intermediate)
    network.verify_guard()
    def action():
        c.atomic(c.GUARD, intermediate)
        network.apply()
        stop_chain(proxy=False)
        c.atomic(c.ACTIVE, profiles.active_text(new))
        settings['selected'] = name
        c.write_json(c.SETTINGS, settings)
        c.atomic(c.GUARD, guard)
        network.apply()
        start_chain()
        wait_connected(name, wait)
    transaction(action, wait=wait)


def next_provider(providers):
    cache = c.STATE / 'providers'
    for number in range(1, 10000):
        key = f'subscription-{number}'
        if key not in providers and not audit.found(cache / (key + '.yaml')):
            return key
    raise c.Error(c.tr('No unused subscription cache name is available.',
                       'Нет свободного имени для кеша подписки.'))


def change_auth(auth, wait=240):
    auth = validate_auth(auth)
    local_access()
    network.verify_guard()
    selected = c.profile_name(c.load_json(c.SETTINGS)['selected'])

    def apply():
        stop_chain(proxy=False)
        c.atomic(c.AUTH, auth)
        start_chain()
        wait_connected(selected, wait)
    transaction(apply, wait=wait)


def change_subscriptions(config, wait=240):
    settings = c.load_json(c.SETTINGS)
    local_access()
    account = proxy_account(False)
    binary = tools()
    config = mihomo.build(config['proxy-providers'], network.dns_list(config))
    validate_mihomo(config, binary, account)
    guard = network.rules(settings['network'], account.pw_uid, profiles.get(settings['selected']).endpoints, network.dns_list(config))
    validate_guard(guard)
    network.verify_guard()
    def action():
        stop_chain()
        c.atomic(c.GUARD, guard)
        network.apply()
        c.write_json(c.MIHOMO, config, mode=0o640, gid=account.pw_gid)
        start_chain()
        wait_connected(settings['selected'], wait)
    transaction(action, wait=wait)


def preflight(profile_path=None):
    kind = mode()
    print(c.tr(f'Mode: {kind}', f'Режим: {_mode_label(kind)}'))
    if kind == 'partial' or audit.found(c.PENDING):
        raise c.Error(c.tr('Incomplete installation. Run tunvoy audit and check for pending recovery.',
                           'Неполная установка. Проверьте через tunvoy audit, нужно ли восстановление.'))
    binary = tools()
    current = local_access()
    print(c.tr('[ OK ] Dependencies, TUN and IPv4 route.', '[ OK ] Зависимости, TUN и маршрут IPv4.'))
    if kind == 'clean':
        network.check_free()
        try:
            account = pwd.getpwnam('nobody')
        except KeyError:
            raise c.Error(c.tr('Preflight requires the unprivileged nobody account.',
                               'Для предварительной проверки нужна непривилегированная учётная запись nobody.')) from None
        config = mihomo.build({'subscription-1': mihomo.provider(
            'subscription-1', 'https://example.invalid/sample')}, [c.DEFAULT_DNS])
        endpoints = (('208.67.220.220',443),)
        if profile_path is None:
            print(c.tr('[INFO] Testing firewall syntax with a sample endpoint. Profiles are checked during import.',
                       '[INFO] Проверяем синтаксис правил на примере. Профили проверим при импорте.'))
    else:
        account = proxy_account(False)
        network.check_policy(account.pw_uid, current)
        old = c.load_json(c.MIHOMO)
        config = mihomo.build(old['proxy-providers'], network.dns_list(old))
        validate_auth(c.read_text(c.AUTH, 4096))
        endpoints = profiles.get(c.load_json(c.SETTINGS)['selected']).endpoints
    if profile_path is not None:
        if not profile_path.is_absolute():
            raise c.Error(c.tr('Enter an absolute path to the profile.', 'Укажите абсолютный путь к профилю.'))
        profiles.import_name(profile_path.name)
        endpoints = profiles.parse(c.read_text(profile_path, 512*1024)).endpoints
        print(c.tr('[ OK ] Proton TCP profile syntax.', '[ OK ] Синтаксис TCP-профиля Proton.'))
    validate_guard(network.rules(current, account.pw_uid, endpoints, network.dns_list(config)))
    validate_mihomo(config, binary, account)
    print(c.tr('[ OK ] nft -c and mihomo -t passed. VPN connectivity was not tested.',
               '[ OK ] Проверки nft -c и mihomo -t пройдены. Подключение к VPN не проверялось.'))
