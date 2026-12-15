import argparse
import contextlib
import io
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import sys
import tempfile


VERSION = '1.13'
PREVIOUS = {
    '664476faac6059217915aeb083f6f5d1ce7bcac0f7162d7fb36dc73cf02e39d6': '1.12',
    '12a9ca586e889f59e11c1a02cdb28dad8ea8a9b41eb887b0120792a164a69195': '1.11',
    '340f57a50590d9e9f3762253f50b8671419a2ff71dc44c8c1d4c529b58fe70b2': '1.10',
    '32db4d3b474300d78e09ee3ffb435520b89c5619dbace122bc173d0b34400727': '1.9',
    '32ad65ef58d7158431f9a760a9a32ca917dce93f21007237adce58338e3d4728': '1.8',
}
MIHOMO_TAG = 'v1.19.35'
RELEASES = 'https://github.com/MetaCubeX/mihomo/releases'
API = 'https://api.github.com/repos/MetaCubeX/mihomo/releases'
MODULES = (
    '__init__', 'audit', 'cli', 'common', 'connect', 'dns', 'eventlog', 'first_run',
    'host', 'installer', 'mihomo', 'network', 'profiles', 'remove_account',
    'remove_network', 'remove_services', 'removed_backup', 'selftest', 'services', 'uninstall',
    'nodes', 'updates', 'performance', 'releases', 'proton',
)
RUNTIME = ('tunvoy',) + tuple('tunvoy_core/' + name + '.py' for name in MODULES)
PAYLOAD = 'eaa5d7b6d8a271c48e3504d8284990495be004e44e54a53c344dd0d62d61a15e'
ENV = {'HOME': '/root', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
       'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'}
PYTHON = '/usr/bin/python3'
BIN = Path('/usr/local/bin/tunvoy')
LIMIT = 64 * 1024 * 1024


_runtime = None


def requested_language():
    code = None
    for index, arg in enumerate(sys.argv[1:], 1):
        if arg == '--':
            break
        if arg == '--lang' and index + 1 < len(sys.argv):
            code = sys.argv[index + 1]
        elif arg.startswith('--lang='):
            code = arg.partition('=')[2]
    return code


def tr(english, russian):
    if _runtime is not None:
        return _runtime.tr(english, russian)
    return russian if requested_language() == 'ru' else english


class Stop(Exception):
    pass


def read_source(file):
    try:
        fd = os.open(file, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as src:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 1 <= info.st_size <= 1024 * 1024:
                raise Stop(tr('Invalid program file. Extract a clean copy.',
                              'Некорректный файл программы. Распакуйте чистую копию.'))
            data = src.read(1024 * 1024 + 1)
            if len(data) != info.st_size:
                raise Stop(tr('A program file changed during verification.',
                              'Файл программы изменился во время проверки.'))
            return data
    except OSError:
        raise Stop(tr(f'Cannot read {file.name}. Extract the complete release again.',
                      f'Не удалось прочитать {file.name}. Распакуйте весь выпуск ещё раз.')) from None


def hashes(data):
    return {Path(name).name: hashlib.sha256(blob).hexdigest() for name, blob in data.items()}


def runtime_for(names):
    if set(names) == {Path(name).name for name in RUNTIME}:
        return RUNTIME
    raise Stop(tr('Unexpected manager files.', 'Обнаружены неожиданные файлы менеджера.'))


def fingerprint(checksums):
    runtime = runtime_for(checksums)
    if any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value)
           for value in checksums.values()):
        raise Stop(tr('Invalid program checksums.', 'Неверные контрольные суммы программы.'))
    manifest = ''.join(f'{checksums[Path(k).name]}  {k}\n' for k in sorted(runtime))
    return hashlib.sha256(manifest.encode()).hexdigest()


def verify(root):
    package = root / 'tunvoy_core'
    if package.is_symlink() or not package.is_dir():
        raise Stop(tr('Missing or unsafe tunvoy_core directory.',
                      'Папка tunvoy_core отсутствует или небезопасна.'))
    if {p.name for p in package.iterdir()} != {name + '.py' for name in MODULES}:
        raise Stop(tr('Unexpected or missing application modules. Use a fresh extraction directory.',
                      'Лишние или недостающие модули приложения. Распакуйте выпуск в пустую папку.'))
    data = {name: read_source(root / name) for name in RUNTIME}
    if fingerprint(hashes(data)) != PAYLOAD:
        raise Stop(tr('Application checksum mismatch. No code from the package was loaded.',
                      'Контрольная сумма приложения не совпадает. Код из пакета не загружался.'))
    for name, blob in data.items():
        compile(blob, name, 'exec')
    return data


def write_stage(directory, data):
    (directory / 'tunvoy_core').mkdir(mode=0o700)
    for name, blob in data.items():
        target = directory / name
        with target.open('xb') as f:
            f.write(blob)
        target.chmod(0o700 if name == 'tunvoy' else 0o600)


def confirm(question):
    from tunvoy_core.cli import screen
    screen.note(question, '1;33')
    prompt = screen.paint(tr('  Type YES to continue or press Enter to cancel: ',
                             '  Для продолжения введите YES, для отмены нажмите Enter: '), '1;36')
    if not sys.stdin.isatty() or screen.ask(prompt) != 'YES':
        raise Stop(tr('Cancelled. Any packages installed earlier are still installed.',
                      'Установка отменена. Ранее установленные пакеты остались в системе.'))


def request(curl, url, maximum, output):
    account = pwd.getpwnam('nobody')
    if not account.pw_uid or not account.pw_gid:
        raise Stop(tr('Downloads need an unprivileged nobody account.',
                      'Для загрузки нужна непривилегированная учётная запись nobody.'))
    args = [curl, '-q', '--fail', '--silent', '--location', '--max-redirs', '4',
            '--proto', '=https', '--proto-redir', '=https', '--noproxy', '*',
            '--connect-timeout', '10', '--max-time', '150', '--max-filesize', str(maximum),
            '--user-agent', 'Tunvoy-Installer/' + VERSION, url]
    try:
        result = subprocess.run(args, cwd='/', env={**ENV, 'HOME': '/'}, timeout=160,
                                user=account.pw_uid, group=account.pw_gid, extra_groups=(),
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        raise Stop(tr('Download failed. Install a verified Mihomo build manually and retry.',
                      'Ошибка загрузки. Установите проверенную сборку Mihomo вручную и повторите попытку.')) from None
    if result.returncode or not 0 < output.tell() <= maximum:
        raise Stop(tr('GitHub download failed. Install Mihomo manually and retry. See ',
                      'Ошибка загрузки с GitHub. Установите Mihomo вручную и повторите попытку. См. ') + RELEASES)
    output.seek(0)


def rpm_info(metadata, machine):
    arch = {'x86_64': 'amd64-v1', 'aarch64': 'arm64'}.get(machine)
    if not arch:
        raise Stop(tr('Install a verified Mihomo build for this architecture manually.',
                      'Установите проверенную сборку Mihomo для этой архитектуры вручную.'))
    if (not isinstance(metadata, dict) or metadata.get('tag_name') != MIHOMO_TAG
            or metadata.get('draft') is not False or metadata.get('prerelease') is not False
            or not isinstance(metadata.get('assets'), list)):
        raise Stop(tr('Unexpected Mihomo release metadata.', 'Неожиданный формат сведений о выпуске Mihomo.'))
    names = {f'mihomo-linux-{arch}-{v}.rpm' for v in (MIHOMO_TAG, MIHOMO_TAG[1:])}
    found = [a for a in metadata['assets'] if isinstance(a, dict) and isinstance(a.get('name'), str)
             and a['name'] in names]
    if len(found) != 1:
        raise Stop(tr('No unique baseline RPM for this CPU. Install a verified Mihomo package from ',
                      'Не удалось однозначно выбрать RPM для этого процессора. Установите проверенный пакет Mihomo с ') + RELEASES)
    asset = found[0]
    url = f"{RELEASES}/download/{MIHOMO_TAG}/{asset['name']}"
    size = asset.get('size')
    digest = asset.get('digest')
    if (asset.get('state') != 'uploaded' or asset.get('browser_download_url') != url
            or type(size) is not int or not 0 < size <= LIMIT
            or not isinstance(digest, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest)):
        raise Stop(tr('The upstream RPM metadata could not be verified. No RPM was installed.',
                      'Не удалось проверить сведения о пакете RPM у разработчика. Пакет не установлен.'))
    return url, size, digest[7:]


def fetch_rpm(directory, curl, machine):
    with tempfile.TemporaryFile(dir=directory) as meta:
        request(curl, API + '/tags/' + MIHOMO_TAG, 2 * 1024 * 1024, meta)
        try:
            url, size, digest = rpm_info(json.load(meta), machine)
        except (ValueError, RecursionError):
            raise Stop(tr('Invalid GitHub response. No RPM was installed.',
                          'Неверный ответ GitHub. Пакет RPM не установлен.')) from None
    print(tr('  Asset   ', '  Файл    ') + url.rsplit('/', 1)[-1])
    print('  SHA256  ' + digest, flush=True)
    rpm = directory / url.rsplit('/', 1)[-1]
    with rpm.open('xb+') as output:
        request(curl, url, size, output)
        if os.fstat(output.fileno()).st_size != size:
            raise Stop(tr('The Mihomo package size is incorrect.', 'Неверный размер пакета Mihomo.'))
        actual = hashlib.sha256()
        for block in iter(lambda: output.read(128 * 1024), b''):
            actual.update(block)
        if actual.hexdigest() != digest:
            raise Stop(tr('Mihomo checksum mismatch. No RPM was installed.',
                          'Контрольная сумма Mihomo не совпадает. Пакет RPM не установлен.'))
    return rpm


def dnf(host, packages):
    binary = host.executable('dnf')
    from tunvoy_core.cli import screen
    screen.scrollback()
    print(tr('  DNF will show its transaction for review.',
             '  DNF покажет список изменений для проверки.'), flush=True)
    result = subprocess.run([binary, 'install', *packages], env=ENV, cwd='/')
    if result.returncode:
        raise Stop(tr('DNF did not finish. Check the transaction before retrying.',
                      'DNF не завершил установку. Проверьте список изменений перед повторной попыткой.'))


def requirements(host, directory, check):
    missing = set(host.missing_tools())
    for utility in ('userdel', 'groupdel', 'unshare'):
        if not host.which(utility):
            missing.add(utility)
    fedora = host.distro() == 'fedora' and not Path('/run/ostree-booted').exists()
    packages = set(host.package_command(missing, 'fedora')[2:])
    if missing & {'userdel', 'groupdel'}:
        packages.add('shadow-utils')
    if 'unshare' in missing:
        packages.add('util-linux-core')
    if missing:
        print(tr('  Missing tools: ', '  Отсутствуют утилиты: ') + ', '.join(sorted(missing)))
    if packages and fedora:
        print(tr('  Fedora packages: ', '  Пакеты Fedora: ') + ', '.join(sorted(packages)))
    if check or not fedora:
        if 'mihomo' in missing:
            print(tr('  Mihomo releases: ', '  Выпуски Mihomo: ') + RELEASES)
        if missing:
            names = ', '.join(sorted(missing))
            raise Stop(tr(f'Missing requirements: {names}. See the installation guide.',
                          f'Не хватает компонентов: {names}. См. руководство по установке.'))
        return
    if packages:
        print()
        confirm(tr('Install the missing Fedora packages with DNF?',
                   'Установить недостающие пакеты Fedora через DNF?'))
        dnf(host, sorted(packages))
    if not host.which('mihomo'):
        arch = platform.machine()
        if arch not in ('x86_64', 'aarch64'):
            raise Stop(tr('Install Mihomo for your CPU from ',
                          'Установите Mihomo для вашего процессора с ') + RELEASES)
        from tunvoy_core.cli import screen
        screen.start(tr('Install Mihomo', 'Установка Mihomo'))
        screen.field('Mihomo', f'{MIHOMO_TAG}  /  {arch}', '1;36')
        screen.field(tr('Source', 'Источник'), tr('MetaCubeX on GitHub', 'MetaCubeX на GitHub'))
        print()
        screen.note(tr('The RPM and its SHA-256 come from the same upstream release.',
                       'RPM и его контрольная сумма SHA-256 взяты из одного выпуска разработчика.'))
        screen.note(tr('GitHub will see your IP. DNF policy stays enabled.',
                       'GitHub увидит ваш IP-адрес. Политика DNF останется в силе.'), '2')
        screen.note(tr('A third-party RPM can run installation scripts as root.',
                       'Сторонний пакет RPM может запускать установочные скрипты с правами root.'), '33')
        print()
        confirm(tr('Download, verify and offer this RPM to DNF?',
                   'Скачать, проверить и передать этот пакет RPM в DNF?'))
        rpm = fetch_rpm(directory, host.executable('curl'), arch)
        dnf(host, [str(rpm)])
    if not all(host.which(cmd) for cmd in ('userdel', 'groupdel', 'unshare')):
        raise Stop(tr('Install shadow-utils and the package providing unshare before continuing.',
                      'Перед продолжением установите shadow-utils и пакет с утилитой unshare.'))


def stage_command(directory, action):
    from tunvoy_core import common as c
    options = ('--lang', 'ru') if c.language() == 'ru' else ()
    result = subprocess.run([PYTHON, '-I', '-B', str(directory / 'tunvoy'), *options, action],
                            cwd=directory, env=dict(os.environ), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
    lines = [''.join(ch if ch.isprintable() else ' ' for ch in line)[:512]
             for line in (getattr(result, 'stdout', '') or '').splitlines() if line.strip()]
    if result.returncode:
        problems = [line for line in lines if not line.startswith(('[ OK ]', '[INFO]'))]
        reason = '\n'.join((problems or lines)[-10:])
        raise Stop(tr(f'{action} did not finish. Resolve the error and retry.\n',
                      f'Команда {action} не завершилась. Устраните ошибку и повторите попытку.\n') + reason)
    return lines


def install_page(screen, rows, details, *, ready=False):
    if screen.active:
        screen.start(tr('Installation', 'Установка'))
    else:
        print(tr(f'\n  Tunvoy {VERSION}    Installation\n', f'\n  Tunvoy {VERSION}    Установка\n'))
    for label, value in rows:
        screen.field(label, value, '1;36' if value.endswith('...') else '32')
    for line in dict.fromkeys(details):
        if line.startswith(('[WARN', 'WARNING', 'Warning', 'ВНИМАНИЕ', 'Внимание')):
            screen.note(line, '33')
    if ready:
        print()
        screen.rule()
        screen.note(tr('Install the manager and create ~/Tunvoy/profiles.',
                       'Установить менеджер и создать папку ~/Tunvoy/profiles.'), '1')
        screen.note(tr('The VPN stays off until you confirm the final step.',
                       'VPN останется выключенным до подтверждения на последнем шаге.'))
        if not screen.compact:
            screen.note(tr('Activation affects this entire host and starts at boot.',
                           'После включения VPN будет работать для всей системы и запускаться при загрузке.'), '2')
        print()
        screen.option('D', tr('View check details', 'Подробности проверок'))
    sys.stdout.flush()


def exchange(left, right):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, 'renameat2'):
        raise Stop(tr('Atomic directory exchange is unavailable.', 'Атомарный обмен каталогов недоступен.'))
    swap = libc.renameat2
    swap.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    swap.restype = ctypes.c_int
    if swap(-100, os.fsencode(left), -100, os.fsencode(right), 2):
        raise Stop(tr(f'Atomic directory exchange failed (errno {ctypes.get_errno()}).',
                      f'Не удалось атомарно обменять каталоги (код ошибки {ctypes.get_errno()}).'))


def check_tree(folder, expected, *, launcher=None):
    from tunvoy_core import common as c, installer, uninstall
    runtime = runtime_for(expected)
    if launcher is None:
        launcher = c.BIN
    uninstall._mounts([folder, launcher])
    package = folder / 'tunvoy_core'
    marker = folder / 'standalone.json'
    for path in (folder, package):
        info = path.lstat()
        if info.st_mode != stat.S_IFDIR | 0o755 or info.st_uid or info.st_gid:
            raise Stop(tr('Unsafe standalone manager directory.', 'Небезопасная папка менеджера.'))
    if (set(folder.iterdir()) != {marker, package}
            or set(package.iterdir()) != {folder / name for name in runtime[1:]}):
        raise Stop(tr('Unexpected files in the manager directory.',
                      'В папке менеджера обнаружены неожиданные файлы.'))
    c.require_file_mode(marker, 0o600)
    if c.load_json(marker) != expected:
        raise Stop(tr('Manager marker changed.', 'Контрольный файл менеджера изменился.'))
    for name in runtime:
        path = launcher if name == 'tunvoy' else folder / name
        c.require_file_mode(path, 0o755 if name == 'tunvoy' else 0o644)
        installer._verified_text(path, expected[path.name])


def standalone_update(data):
    from tunvoy_core import audit, common as c, installer
    if not installer.retained():
        return False
    current = c.load_json(c.LIB / 'standalone.json')
    target = hashes(data)
    if current == target:
        return False
    previous = PREVIOUS.get(fingerprint(current))
    if not previous:
        raise Stop(tr('Unsupported standalone manager. Use its Maintenance menu before upgrading.',
                      'Версия менеджера не поддерживается. Перед обновлением откройте его меню обслуживания.'))
    for path in (c.BIN, c.LIB):
        installer._manager_parents(path)
    if installer.mode() != 'clean' or any(audit.found(p) for p in (c.ROOT, c.REMOVING, c.PENDING)):
        raise Stop(tr('This manager is not ready for a standalone update.',
                      'Менеджер не готов к обновлению без настройки VPN.'))
    check_tree(c.LIB, current)
    return previous


def discard_tree(folder, launcher, identities, expected):
    from tunvoy_core import installer
    if (not os.path.samestat(folder.lstat(), identities[0])
            or not os.path.samestat(launcher.lstat(), identities[1])
            or set(launcher.parent.iterdir()) != {launcher}):
        raise Stop(tr('The staging directory was replaced.', 'Временная папка установки была заменена.'))
    check_tree(folder, expected, launcher=launcher)
    for name in runtime_for(expected)[1:]:
        (folder / name).unlink()
    (folder / 'standalone.json').unlink()
    (folder / 'tunvoy_core').rmdir()
    folder.rmdir()
    launcher.unlink()
    launcher.parent.rmdir()
    installer._sync_directory(folder.parent)
    installer._sync_directory(launcher.parent.parent)


def _rollback_standalone(active, pending, original, staged, current, target):
    from tunvoy_core import installer
    old, new = [], []
    for live, temp, before, after in zip(active, pending, original, staged):
        if os.path.samestat(live.lstat(), before) and os.path.samestat(temp.lstat(), after):
            old.append(live)
            new.append(temp)
        elif os.path.samestat(live.lstat(), after) and os.path.samestat(temp.lstat(), before):
            old.append(temp)
            new.append(live)
        else:
            raise Stop(tr('Manager identity changed.', 'Обнаружена подмена файлов менеджера.'))
    check_tree(old[0], current, launcher=old[1])
    check_tree(new[0], target, launcher=new[1])
    for live, temp, prior in zip(active, pending, old):
        if prior == temp:
            exchange(temp, live)
            installer._sync_directory(live.parent)
            if live.parent != temp.parent:
                installer._sync_directory(temp.parent)
    check_tree(active[0], current)
    discard_tree(*pending, staged, target)


def update_standalone(data, *, expected=None):
    from tunvoy_core import common as c, host, installer
    target = hashes(data)
    if set(data) != set(RUNTIME) or fingerprint(target) != PAYLOAD:
        raise Stop(tr('The new manager changed. Verify the release again.',
                      'Новый менеджер изменился. Проверьте выпуск ещё раз.'))
    with c.lock():
        previous = standalone_update(data)
        if not previous or (expected is not None and previous != expected):
            raise Stop(tr('The installed version changed. Run the installer again.',
                          'Установленная версия изменилась. Запустите установщик ещё раз.'))
        current = c.load_json(c.LIB / 'standalone.json')
        active = (c.LIB, c.BIN)
        original = tuple(path.lstat() for path in active)
        stage = Path(tempfile.mkdtemp(prefix='.tunvoy-update-', dir=c.LIB.parent))
        try:
            launcher = Path(tempfile.mkdtemp(prefix='.tunvoy-update-', dir=c.BIN.parent)) / 'tunvoy'
        except BaseException:
            stage.rmdir()
            raise
        pending = (stage, launcher)
        staged = None
        try:
            c.ensure_dir(stage / 'tunvoy_core', 0o755)
            for name in RUNTIME[1:]:
                c.atomic(stage / name, data[name].decode('utf-8'), 0o644)
            c.atomic(launcher, data['tunvoy'].decode('utf-8'), 0o755)
            c.write_json(stage / 'standalone.json', target)
            c.ensure_dir(stage, 0o755)
            installer._sync_directory(stage)
            installer._sync_directory(stage.parent)
            installer._sync_directory(launcher.parent.parent)
            staged = tuple(path.lstat() for path in pending)
            check_tree(stage, target, launcher=launcher)
            if standalone_update(data) != previous or any(
                    not os.path.samestat(path.lstat(), st) for path, st in zip(active, original)):
                raise Stop(tr('The installed version changed during staging.',
                              'Установленная версия изменилась во время подготовки.'))
            for temp, live in zip(pending, active):
                exchange(temp, live)
            for parent in (c.LIB.parent, c.BIN.parent, launcher.parent):
                installer._sync_directory(parent)
            if host.which('restorecon'):
                c.run(host.executable('restorecon'), '-R', c.LIB, c.BIN, timeout=60)
            check_tree(c.LIB, target)
        except BaseException:
            try:
                if staged is None:
                    raise Stop(tr('The staging area is incomplete.', 'Подготовка временной папки не завершена.'))
                _rollback_standalone(active, pending, original, staged, current, target)
            except BaseException:
                raise Stop(tr(f'Update interrupted. Inspect {c.LIB}, {c.BIN}, {stage} and {launcher.parent}.',
                              f'Обновление прервано. Проверьте {c.LIB}, {c.BIN}, {stage} и {launcher.parent}.')) from None
            raise
        try:
            discard_tree(*pending, original, current)
        except BaseException:
            raise Stop(tr(f'Updated manager verified. Check the previous installation at {stage} and {launcher.parent}.',
                          f'Обновлённый менеджер проверен. Проверьте предыдущую установку в {stage} и {launcher.parent}.')) from None


def managed_version():
    from tunvoy_core import audit, common as c, installer, uninstall
    if audit.found(c.PENDING) or audit.found(c.REMOVING) or installer.mode() != 'managed':
        raise Stop(tr('The installation state changed. Check Tunvoy status before retrying.',
                      'Состояние установки изменилось. Проверьте состояние Tunvoy перед повторной попыткой.'))
    for path in (c.BIN, c.LIB):
        installer._manager_parents(path)
    installer.check_storage_paths()
    uninstall._mounts([c.LIB, c.BIN])
    package = c.LIB / 'tunvoy_core'
    if set(c.LIB.iterdir()) != {package}:
        raise Stop(tr('Unexpected manager files. Inspect the installation before updating. See REINSTALL.md.',
                      'Неожиданные файлы менеджера. Проверьте установку перед обновлением. См. REINSTALL.md.'))
    runtime = runtime_for(['tunvoy', *(path.name for path in package.iterdir())])
    if set(package.iterdir()) != {c.LIB / name for name in runtime[1:]}:
        raise Stop(tr('Unexpected files inside the manager package.',
                      'Неожиданные файлы внутри пакета менеджера.'))
    installed = {}
    for name in runtime:
        path = c.BIN if name == 'tunvoy' else c.LIB / name
        c.require_file_mode(path, 0o755 if name == 'tunvoy' else 0o644)
        installed[name] = read_source(path)
    digest = fingerprint(hashes(installed))
    if digest == PAYLOAD:
        return VERSION
    if digest not in PREVIOUS:
        raise Stop(tr('Unknown or modified Tunvoy release. No automatic update is available. See REINSTALL.md.',
                      'Неизвестная или изменённая версия Tunvoy. Автоматическое обновление недоступно. См. REINSTALL.md.'))
    return PREVIOUS[digest]


def managed_setup(args, data):
    from tunvoy_core import cli, common as c, installer
    if set(data) != set(RUNTIME) or fingerprint(hashes(data)) != PAYLOAD:
        raise Stop(tr('The release changed. Verify the archive again.',
                      'Файлы выпуска изменились. Проверьте архив ещё раз.'))
    with c.lock():
        previous = managed_version()
        print(tr(f'\n  Tunvoy {previous}    Installed\n', f'\n  Tunvoy {previous}    Уже установлен\n'), flush=True)
        print(tr('  Checking the saved configuration and network access',
                 '  Проверяем сохранённую конфигурацию и доступ к сети'), flush=True)
        installer.preflight()
    if args.check:
        print(tr('  Preflight passed. No update or restart was performed.',
                 '  Предварительная проверка пройдена. Обновление и перезапуск не выполнялись.'))
        return False
    if previous == VERSION:
        print(tr(f'  Tunvoy {VERSION} is already installed. No restart is needed.',
                 f'  Tunvoy {VERSION} уже установлен. Перезапуск не требуется.'))
    else:
        print(tr('  Ready to update the configured installation',
                 '  Всё готово для обновления настроенной системы'))
        print(tr('  Keep profiles, login, subscriptions and settings. Create a private backup containing secrets.',
                 '  Профили, логин, подписки и настройки сохранятся. Закрытая резервная копия будет содержать секреты.'))
        print(tr('  The update restarts the VPN and may interrupt SSH. Internet access may remain blocked on failure.',
                 '  Перезапуск VPN может прервать сеанс SSH. При сбое доступ в интернет может остаться заблокированным.'))
        print(tr('  Close other Tunvoy menus. Keep a local console and a second LAN SSH session available.',
                 '  Закройте другие меню Tunvoy. Сохраните доступ к локальной консоли и второму сеансу SSH в локальной сети.'))
        print(tr(f'Update Tunvoy from {previous} to {VERSION}?',
                 f'Обновить Tunvoy с {previous} до {VERSION}?'), flush=True)
        if not sys.stdin.isatty() or cli.screen.ask(tr('Type YES to continue or press Enter to cancel: ',
                                                       'Для продолжения введите YES, для отмены нажмите Enter: ')) != 'YES':
            raise Stop(tr('Update cancelled. No backup was created and the VPN was not restarted.',
                          'Обновление отменено. Резервная копия не создавалась, VPN не перезапускался.'))
        with c.lock():
            if managed_version() != previous:
                raise Stop(tr('The installed version changed. Run the installer again.',
                              'Установленная версия изменилась. Запустите установщик ещё раз.'))
            installer.setup()
            if managed_version() != VERSION:
                raise Stop(tr('Could not verify the updated program files. Check the installation locally.',
                              'Не удалось проверить обновлённые файлы программы. Проверьте установку из локальной консоли.'))
            print(tr('Running health checks...', 'Проверяем работоспособность...'), flush=True)
            if not cli.check():
                raise Stop(tr('Update installed, but health checks failed. Check the connection from a local console.',
                              'Обновление установлено, но проверки не пройдены. Проверьте соединение из локальной консоли.'))
        print(tr(f'[OK] Tunvoy {VERSION} updated and verified.', f'[OK] Tunvoy {VERSION} обновлён и проверен.'))
    return False if args.no_menu else 'managed'


def prepare_manager(directory, args, data):
    from tunvoy_core import audit, common as c, dns, host, installer
    from tunvoy_core.cli import screen
    if installer.mode() != 'clean' or audit.found(c.PENDING) or audit.found(c.REMOVING):
        raise Stop(tr('The installation changed. Reopen Tunvoy to check the current state.',
                      'Состояние установки изменилось. Откройте Tunvoy заново, чтобы проверить текущее состояние.'))
    updating = standalone_update(data)
    host_requirements(c)
    rows = [(tr('Release', 'Выпуск'), tr('Verified', 'Проверен'))]
    requirements_label = tr('Requirements', 'Требования')
    checking = tr('Checking...', 'Проверка...')
    if screen.active:
        install_page(screen, rows + [(requirements_label, checking)], [])
        print()
    requirements(host, directory, args.check)
    for cmd in ('userdel', 'groupdel', 'unshare'):
        host.executable(cmd)
    backend = 'systemd-resolved' if dns.backend() == 'resolved' else 'openresolv'
    notes = io.StringIO()
    with contextlib.redirect_stdout(notes):
        host.tools()
        installer.local_access()
    details = notes.getvalue().splitlines()
    rows += [(requirements_label, tr('Ready', 'Выполнены')), ('DNS', backend)]
    for label, action in ((tr('Firewall test', 'Сетевой экран'), 'doctor'),
                          (tr('Host checks', 'Система'), 'preflight')):
        if screen.active:
            install_page(screen, rows + [(label, checking)], details)
        details += stage_command(directory, action)
        rows.append((label, tr('Passed in isolation', 'Проверен в изоляции') if action == 'doctor'
                     else tr('Passed', 'Проверена')))
    if args.check:
        install_page(screen, rows, details)
        print(tr('\n  Checks passed. No installation, restart or live VPN test.',
                 '\n  Проверки пройдены. Установка, перезапуск и проверка действующего VPN не выполнялись.'))
        return False
    if updating:
        install_page(screen, rows, details)
        screen.note(tr('Close other menus. Profiles, backups and networking stay unchanged.',
                       'Закройте другие меню. Профили, резервные копии и настройки сети не изменятся.'))
        confirm(tr(f'Update Tunvoy from {updating} to {VERSION}?', f'Обновить Tunvoy с {updating} до {VERSION}?'))
        update_standalone(data, expected=updating)
    elif not installer.retained():
        while True:
            install_page(screen, rows, details, ready=True)
            print()
            screen.note(tr('Install Tunvoy in /usr/local?', 'Установить Tunvoy в /usr/local?'), '1;33')
            reply = screen.ask(screen.paint(tr('  YES to install, D for details, Enter to cancel: ',
                                               '  YES — установить, D — подробности, Enter — отменить: '), '1;36'))
            if reply == 'YES':
                break
            if reply.lower() in ('', '0', 'q', 'n', 'no'):
                raise Stop(tr('Cancelled. Any packages installed earlier are still installed.',
                              'Установка отменена. Ранее установленные пакеты остались в системе.'))
            if reply.lower() != 'd':
                screen.problem(tr('Type YES to install, D for details or press Enter to cancel.',
                                  'Введите YES для установки, D для подробностей или нажмите Enter для отмены.'))
                screen.pause()
                continue
            screen.start(tr('Check details', 'Подробности проверок'))
            screen.show(details, summary=tr('No live tunnel or SSH failover test was run.',
                                            'Проверка действующего туннеля и доступности SSH при сбое не выполнялась.'))
        if screen.active:
            install_page(screen, rows + [(tr('Manager', 'Менеджер'), tr('Installing...', 'Установка...'))], details)
        stage_command(directory, 'install')
    if not installer.retained() or c.load_json(c.LIB / 'standalone.json') != hashes(data):
        raise Stop(tr('The installation could not be verified. Run the audit command.',
                      'Не удалось проверить установку. Выполните tunvoy audit.'))
    if not screen.active:
        screen.note(tr('Manager verified. Run tunvoy to open the menu.',
                       'Менеджер проверен. Выполните tunvoy, чтобы открыть меню.') if args.no_menu
                    else tr('Manager verified.', 'Менеджер проверен.'))
    return False if args.no_menu else 'guided'


def host_requirements(c):
    if not c.OPENRC and not Path('/run/systemd/system').is_dir():
        raise Stop(tr('An active systemd or OpenRC host is required. Containers are not supported.',
                      'Требуется система с работающим systemd или OpenRC. Контейнеры не поддерживаются.'))
    if not Path('/dev/net/tun').is_char_device():
        raise Stop(tr('Missing /dev/net/tun. Enable TUN on the host before setup.',
                      'Отсутствует /dev/net/tun. Перед настройкой включите TUN в системе.'))


def setup(directory, args, data):
    global _runtime
    sys.path.insert(0, str(directory))
    from tunvoy_core import VERSION as found, audit, cli, common as c, host, installer, network
    try:
        if found != VERSION:
            raise Stop(tr('The installer and program versions do not match.',
                          'Версии установщика и программы не совпадают.'))
        _runtime = c
        explicit = getattr(args, 'lang', None)
        if explicit or not (args.check or args.no_menu):
            cli.initialize_language(explicit)
        initial = c.language()
        if args.action == 'install' and not args.no_menu and not explicit:
            with cli.screen.session(plain=args.plain):
                if not cli.select_language():
                    return 0
        args.launch_lang = c.language() if explicit or c.language() != initial or initial == 'ru' else None
        if audit.found(c.REMOVING) or audit.found(c.PENDING):
            raise Stop(tr('An operation is incomplete. Use the installed manager to recover first.',
                          'Операция не завершена. Сначала выполните восстановление в установленном менеджере.'))
        mode = installer.mode()
        if mode not in ('clean', 'managed'):
            raise Stop(tr('Incomplete installation. Use the audit command described in the guide.',
                          'Установка не завершена. Используйте команду аудита из руководства.'))
        if network.ssh_session() and not os.getenv('SSH_CONNECTION'):
            raise Stop(tr('Preserve SSH_CONNECTION with sudo or install from a local console.',
                          'При запуске через sudo сохраните SSH_CONNECTION или установите из локальной консоли.'))
        overview = not (args.action or args.no_menu or args.check)
        if (not overview or network.ssh_session()) and 'ip' not in host.missing_tools():
            network.check_ssh(network.detect())
        if mode == 'managed':
            if overview:
                with c.lock():
                    if managed_version() != VERSION:
                        args.launch_lang = None
                return 'managed'
            host_requirements(c)
            return managed_setup(args, data)
        if overview:
            standalone_update(data)

            def prepare():
                try:
                    prepare_manager(directory, args, data)
                except Stop as error:
                    raise c.Error(str(error)) from None

            return cli.menu(240, plain=args.plain, prepare=prepare)
        with cli.screen.session(plain=args.plain or args.check or args.no_menu):
            return prepare_manager(directory, args, data)
    except c.Error as err:
        raise Stop(str(err)) from None


class Parser(argparse.ArgumentParser):
    def format_usage(self):
        return super().format_usage().replace('usage: ', tr('usage: ', 'Запуск: '), 1)

    def format_help(self):
        text = super().format_help()
        if requested_language() == 'ru':
            text = text.replace('usage: ', 'Запуск: ', 1).replace('positional arguments:', 'Команды:')
            text = text.replace('optional arguments:', 'Параметры:').replace('options:', 'Параметры:')
        return text

    def fail(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, tr('Error: ', 'Ошибка: ') + message + '\n')

    def error(self, message):
        self.fail(tr('Invalid arguments. Use --lang en or --lang ru. See --help.',
                     'Неверные аргументы. Для выбора языка укажите --lang en или --lang ru. См. --help.'))


def arguments():
    parser = Parser(prog='install.py', allow_abbrev=False, add_help=False,
                    description=tr('Open the Tunvoy menu, verify a release or install Tunvoy.',
                                   'Откройте меню Tunvoy, проверьте выпуск или установите Tunvoy.'))
    parser.add_argument('-h', '--help', action='help', help=tr('show this help message and exit', 'показать эту справку и выйти'))
    parser.add_argument('--lang', choices=('en', 'ru'),
                        help=tr('use English or Russian for this run', 'выбрать английский или русский язык для этого запуска'))
    parser.add_argument('action', nargs='?', choices=('install',),
                        help=tr('install or update, then start guided setup if needed. Omit for Overview',
                                'установить или обновить Tunvoy и при необходимости запустить мастер настройки. '
                                'Без команды откроется главное меню'))
    parser.add_argument('--require-ssh', action='store_true',
                        help=tr('require direct LAN SSH access during setup',
                                'требовать прямое подключение SSH в локальной сети во время установки'))
    parser.add_argument('--plain', action='store_true',
                        help=tr('disable color and full-screen menus', 'отключить цвета и полноэкранные меню'))
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--verify', action='store_true',
                       help=tr('verify the extracted program files without root',
                               'проверить распакованные файлы программы без прав root'))
    group.add_argument('--check', action='store_true',
                       help=tr('test this host without installing packages or Tunvoy',
                               'проверить систему без установки пакетов и Tunvoy'))
    group.add_argument('--no-menu', action='store_true',
                       help=tr('install or update without opening the menu',
                               'установить или обновить без открытия меню'))
    args = parser.parse_args()
    if args.action and (args.check or args.verify):
        parser.fail(tr('install cannot be combined with --check or --verify',
                       'команда install несовместима с --check и --verify'))
    if args.require_ssh and args.verify:
        parser.fail(tr('--require-ssh applies to host checks and installation only',
                       'параметр --require-ssh применим только к проверке системы и установке'))
    return args


def main():
    global _runtime
    _runtime = None
    args = arguments()
    if not sys.platform.startswith('linux') or sys.version_info < (3, 10):
        raise Stop(tr('Tunvoy requires Linux and Python 3.10 or later.',
                      'Требуется Linux и Python 3.10 или новее.'))
    if not sys.flags.isolated:
        raise Stop(tr('Run /usr/bin/python3 -I -B ./install.py from the extracted release.',
                      'Выполните /usr/bin/python3 -I -B ./install.py из распакованной папки выпуска.'))
    os.umask(0o077)
    data = verify(Path(__file__).resolve().parent)
    if args.verify:
        print(tr(f'[OK] Tunvoy {VERSION} program files verified.',
                 f'[OK] Файлы программы Tunvoy {VERSION} проверены.'))
        return 0
    if os.geteuid() != 0:
        raise Stop(tr('Run sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./install.py',
                      'Выполните sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./install.py'))
    if not args.check and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise Stop(tr('Use an interactive terminal to install Tunvoy.',
                      'Для установки Tunvoy нужен интерактивный терминал.'))
    if (args.require_ssh or 'SSH_CLIENT' in os.environ) and not os.getenv('SSH_CONNECTION', '').strip():
        raise Stop(tr('SSH_CONNECTION is missing. Retry from your original SSH shell with '
                      'sudo --preserve-env=SSH_CONNECTION or use a local console without --require-ssh.',
                      'Переменная SSH_CONNECTION отсутствует. Повторите запуск из исходного сеанса SSH с '
                      'sudo --preserve-env=SSH_CONNECTION или используйте локальную консоль без --require-ssh.'))
    keep = ('SSH_CONNECTION', 'SSH_TTY', 'SUDO_UID', 'SUDO_GID', 'SUDO_USER', 'TERM', 'NO_COLOR')
    env = {**ENV, **{k: os.environ[k] for k in keep if k in os.environ}}
    os.environ.clear()
    os.environ.update(env)
    os.chdir('/')
    with tempfile.TemporaryDirectory(prefix='tunvoy-setup-', dir='/run') as temp:
        path = Path(temp)
        write_stage(path, data)
        launch = setup(path, args, data)
    if type(launch) is int:
        return launch
    if launch:
        command = [str(BIN)]
        if getattr(args, 'launch_lang', None):
            command.extend(('--lang', args.launch_lang))
        if env.get('SSH_CONNECTION'):
            command.append('--require-ssh')
        if launch == 'guided':
            command.append('--guided')
        if args.plain:
            command.append('--plain')
        os.execve(BIN, command, env)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        print(tr('\nSetup interrupted. Check the installed state before retrying.',
                 '\nУстановка прервана. Проверьте её состояние перед повторной попыткой.'), file=sys.stderr)
        sys.exit(130)
    except Stop as exc:
        print(tr('Error: ', 'Ошибка: ') + str(exc), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, IndexError, ImportError, SyntaxError,
            subprocess.SubprocessError, RecursionError) as exc:
        print(tr(f'Error: setup stopped ({type(exc).__name__}). Check permissions and package integrity.',
                 f'Ошибка: установка остановлена ({type(exc).__name__}). Проверьте права доступа и целостность пакета.'), file=sys.stderr)
        sys.exit(1)
