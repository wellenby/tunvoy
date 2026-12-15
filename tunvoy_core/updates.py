from pathlib import Path
import os
import platform
import socket
import subprocess
import sys
import tempfile

from . import VERSION, audit, common as c, host, installer as inst, network, profiles
from . import releases as rel


def ready(managed):
    expected = 'managed' if managed else 'clean'
    if (inst.mode() != expected or audit.found(c.PENDING) or audit.found(c.REMOVING)
            or (not managed and not inst.retained())):
        raise c.Error(c.tr(
            'The installation changed or needs recovery. Reopen Tunvoy.',
            'Состояние установки изменилось или требуется восстановление. Снова откройте Tunvoy.'))
    inst.check_storage_paths()
    c.require_file_mode(c.BIN, 0o755)
    text = c.read_text(c.LIB / 'tunvoy_core' / '__init__.py')
    if f"VERSION = '{VERSION}'" not in text.splitlines():
        raise c.Error(c.tr(
            'The installed version changed. Exit and reopen Tunvoy.',
            'Установленная версия изменилась. Закройте и снова откройте Tunvoy.'))


def guard(managed):
    from . import cli
    snapshot = None

    def verify():
        nonlocal snapshot
        ready(managed)
        if not managed:
            return
        record, healthy = cli.healthy_status()
        if not healthy:
            raise c.Error(c.tr(
                'A verified VPN is required for updates. Check the connection first.',
                'Для обновления нужен проверенный VPN. Сначала проверьте подключение.'))
        current = record['pid'], record['profile'], record['node'], record['ipv4'], socket.if_nametoindex(c.TUN)
        if snapshot is not None and current != snapshot:
            raise c.Error(c.tr(
                'VPN connection changed. Check for updates again.',
                'VPN-подключение изменилось. Проверьте обновления ещё раз.'))
        snapshot = current
    return verify


def configured(managed):
    return rel.CHANNEL


def latest(product, source, managed, verify):
    if product == 'Tunvoy':
        if not source:
            raise c.Error(c.tr('No release channel in this build.', 'В этой сборке нет канала обновлений.'))
        repo, _ = rel.identify(source[0], managed, verify, source[1])
    else:
        repo = rel.MIHOMO
    data = rel.metadata(repo, managed, verify)
    new, _ = rel.release_info(product, repo, data)
    return repo, new, data


def check(managed, source):
    from . import cli
    screen = cli.screen
    screen.start(c.tr('Check for updates', 'Проверка обновлений'))
    problem = screen.problem if screen.active else screen.note
    candidates = []
    with c.lock():
        verify = guard(managed)
        verify()
        if managed and source != configured(True):
            raise c.Error(c.tr(
                'The repository changed. Open Updates again.',
                'Репозиторий изменился. Заново откройте раздел «Обновления».'))
        for product in ('Tunvoy', 'Mihomo'):
            if product == 'Tunvoy' and not source:
                screen.field('Tunvoy', f'{VERSION}   ' + c.tr('No release channel', 'Нет канала обновлений'), '33')
                continue
            try:
                current = rel.local_version(product)
                if managed and product == 'Mihomo' and not running_current():
                    screen.note(c.tr(
                        'Mihomo on disk differs from the running proxy or could not be verified.',
                        'Файл Mihomo на диске отличается от запущенного прокси или не прошёл проверку.'), '33')
                    screen.note(c.tr(
                        'Choose Reconnect and verify the service. Versions below refer to disk.',
                        'Переподключитесь и проверьте службу. Ниже указаны версии на диске.'), '33')
                screen.note(c.tr(f'Checking {product}...', f'Проверяем {product}...'), '2')
                sys.stdout.flush()
                repo, new, data = latest(product, source, managed, verify)
                local, remote = rel.version(product, current), rel.version(product, new)
                if remote <= local:
                    message = (c.tr('Up to date', 'Последняя версия') if remote == local
                               else c.tr(f'Ahead of {new}', f'Новее версии {new}'))
                    screen.field(product, f'{current}   {message}', '1;32')
                    continue
                screen.field(product, f'{current}  ->  {new}', '1;36')
                if product == 'Mihomo' and not rpm_supported():
                    screen.note(c.tr('Use the package manager for your system.',
                                     'Используйте системный менеджер пакетов.') + f' https://github.com/{repo}/releases')
                    continue
                candidates.append(rel.asset(product, repo, data))
            except c.Error as err:
                problem(f'{product}  {err}')
            except (OSError, KeyError, ValueError):
                problem(f'{product}  ' + c.tr('Check failed. Verify the installation and retry.',
                                               'Проверка не удалась. Проверьте установку и повторите попытку.'))
        verify()
    screen.note(c.tr('No packages were installed.', 'Пакеты не устанавливались.'), '2')
    if not candidates:
        screen.hold = screen.active
        return
    print()
    for i, candidate in enumerate(candidates, 1):
        screen.option(i, c.tr('Review ', 'Подробнее о ') + f'{candidate.product} {candidate.version}')
    screen.option('0', c.tr('Back', 'Назад'))
    return cli.pick(candidates)


def running_current():
    if c.OPENRC:
        return True
    try:
        pid = c.system('show', '-p', 'MainPID', '--value', c.UNITS[1]).stdout.strip()
        if not pid.isascii() or not pid.isdecimal() or not 1 < int(pid) < 2**31:
            return False
        return os.path.samefile(f'/proc/{pid}/exe', host.executable('mihomo'))
    except (OSError, c.Error, ValueError):
        return False


def rpm_supported():
    return (host.distro() == 'fedora' and not Path('/run/ostree-booted').exists()
            and platform.machine() in ('x86_64', 'aarch64') and bool(host.which('rpm') and host.which('dnf')))


def rpm_owner(current):
    if not rpm_supported():
        raise c.Error(c.tr(
            'In-menu RPM updates require conventional Fedora on x86_64 or aarch64.',
            'Обновление RPM через меню доступно только в стандартной Fedora на x86_64 или aarch64.'))
    binary = host.executable('mihomo')
    rpm = host.executable('rpm')
    fmt = '%{NAME} %{VERSION} %{ARCH}'
    installed = c.run(rpm, '-q', '--qf', fmt, '-f', str(Path(binary).resolve(strict=True)), check=False)
    if installed.returncode or installed.stdout.strip() != f'mihomo {current} {platform.machine()}':
        raise c.Error(c.tr(
            'The active Mihomo binary is not owned by the expected RPM. Update it manually.',
            'Действующий исполняемый файл Mihomo не принадлежит ожидаемому RPM-пакету. Обновите его вручную.'))
    return binary


def verify_rpm(path, release, current):
    binary = rpm_owner(current)
    rpm = host.executable('rpm')
    candidate = c.run(rpm, '-q', '--qf', '%{NAME} %{VERSION} %{ARCH}', '-p', path, check=False)
    if candidate.returncode or candidate.stdout.strip() != f'mihomo {release.version} {platform.machine()}':
        raise c.Error(c.tr(
            'The RPM name, version or CPU architecture does not match the release.',
            'Имя, версия или архитектура RPM-пакета не соответствует выпуску.'))
    listing = c.run(rpm, '-qpl', path)
    if str(Path(binary).resolve(strict=True)) not in listing.stdout.splitlines():
        raise c.Error(c.tr(
            'The RPM does not provide the active Mihomo binary path.',
            'RPM-пакет не содержит действующий исполняемый файл Mihomo по ожидаемому пути.'))
    return binary


def update_rpm(path, release, managed, verify, wait):
    from . import cli
    current = rel.local_version('Mihomo')
    if rel.version('Mihomo', release.version) <= rel.version('Mihomo', current):
        raise c.Error(c.tr('The RPM is no longer an upgrade.', 'Уже установлена эта или более новая версия RPM-пакета.'))
    binary = verify_rpm(path, release, current)
    dnf = host.executable('dnf')
    inst.local_access()
    verify()
    if managed:
        inst.preflight()
        inst.backup()
    cli.screen.scrollback()
    print(c.tr('Review the local RPM transaction in DNF. Package policy remains in effect.',
               'Проверьте действия DNF с локальным RPM-пакетом. Правила установки пакетов сохраняются.'), flush=True)
    verify()
    try:
        result = subprocess.run([dnf, '--disable-repo=*', 'install', str(path)], cwd='/', env=c.ENV)
    except KeyboardInterrupt:
        raise c.Error(c.tr(
            'DNF interrupted. Verify the installed RPM and VPN before retrying.',
            'Работа DNF прервана. Проверьте установленный RPM-пакет и VPN перед повторной попыткой.')) from None
    if result.returncode:
        raise c.Error(c.tr(
            'DNF did not finish. Verify the installed RPM before retrying.',
            'DNF не завершил установку. Проверьте установленный RPM-пакет перед повторной попыткой.'))
    if rel.local_version('Mihomo') != release.version or rpm_owner(release.version) != binary:
        raise c.Error(c.tr(
            'The requested Mihomo version was not activated on disk. Check DNF and the executable path.',
            'На диске не обнаружена запрошенная версия Mihomo. Проверьте DNF и путь к исполняемому файлу.'))
    if managed:
        try:
            inst.local_access()
            cli.verified_guard()
            inst.validate_mihomo(c.load_json(c.MIHOMO), binary, inst.proxy_account(False))
            cli.reconnect(wait)
            if not running_current() or not cli.check():
                raise c.Error(c.tr('Check failed.', 'Проверка не пройдена.'))
        except (c.Error, OSError, KeyboardInterrupt):
            raise c.Error(c.tr(
                'The RPM was installed, but VPN verification failed. Use the local console. '
                'Tunvoy backups do not restore RPMs. Check the guard before reconnecting.',
                'RPM-пакет установлен, но VPN не прошёл проверку. Используйте локальную консоль. '
                'Резервные копии Tunvoy не восстанавливают RPM-пакеты. '
                'Перед повторным подключением проверьте защиту от утечек.')) from None
    print(c.tr(f'[OK] Mihomo {release.version} installed and verified.',
               f'[OK] Mihomo {release.version} установлен и проверен.'))


def update_zip(path, release):
    from . import cli
    keys = ('SSH_CONNECTION', 'SSH_TTY', 'SUDO_UID', 'SUDO_GID', 'SUDO_USER', 'TERM', 'NO_COLOR')
    env = {**c.ENV, **{key: os.environ[key] for key in keys if key in os.environ}}
    cmd = ['/usr/bin/python3', '-I', '-B', str(path), '--no-menu', '--lang', c.language()]
    if network.ssh_session():
        if not env.get('SSH_CONNECTION', '').strip():
            raise network.MissingSSH()
        cmd.append('--require-ssh')
    cli.screen.scrollback()
    print(c.tr('Starting the verified installer. Review its final prompt.',
               'Запускаем проверенный установщик. Прочитайте его итоговый запрос перед подтверждением.'), flush=True)
    try:
        result = subprocess.run(cmd, env=env, cwd='/')
        installed = c.run(c.BIN, '--version').stdout.strip()
        if installed != release.version:
            cli.screen.problem(c.tr(
                'The requested version was not activated. Reopen Tunvoy and check the installation.',
                'Запрошенная версия не активирована. Откройте Tunvoy и проверьте установку.'))
        elif result.returncode:
            cli.screen.problem(c.tr(
                f'Tunvoy {release.version} is on disk, but setup did not finish. Check tunvoy status and tunvoy check.',
                f'Файлы Tunvoy {release.version} установлены, но настройка не завершена. Выполните tunvoy status и tunvoy check.'))
        else:
            print(c.tr(f'[OK] Tunvoy {release.version} installed. Run tunvoy to open the new menu.',
                       f'[OK] Tunvoy {release.version} установлен. Чтобы открыть новое меню, выполните tunvoy.'))
    except (OSError, c.Error, KeyboardInterrupt):
        cli.screen.problem(c.tr('Update interrupted. Reopen Tunvoy and check the installation.',
                                'Обновление прервано. Снова откройте Tunvoy и проверьте установку.'))
    return cli.EXIT_MENU


def apply(release, source, managed, local, wait):
    from . import cli
    screen = cli.screen
    screen.start(c.tr('Install update', 'Установка обновления'))
    screen.note(release.url, '1;36')
    screen.note(f'SHA-256  {release.digest}')
    screen.note(c.tr('GitHub provides both the release and its checksum. This is not a publisher signature.',
                     'GitHub предоставляет и файл, и контрольную сумму. Подпись издателя не проверяется.'), '33')
    if managed:
        screen.note(c.tr('The VPN will restart. Keep a second LAN session and a local console available.',
                         'VPN перезапустится. Сохраните второй сеанс в локальной сети и доступ к консоли.'), '1;33')
    if release.product == 'Mihomo':
        screen.note(c.tr('This changes the system RPM. A Tunvoy backup cannot undo a package update.',
                         'Изменится системный RPM-пакет. Резервная копия Tunvoy не отменит его обновление.'), '1;33')
    if local:
        screen.note(c.tr('Read ', 'Файл для чтения  ') + str(profiles._home_for(profiles._owner()) / release.name))
    action = c.tr('Read the local file', 'Прочитать локальный файл') if local else c.tr('Download', 'Скачать файл')
    package = f'{release.product} {release.version}'
    if not cli.confirm(c.tr(f'{action}, verify and start installation of {package} as root?',
                            f'{action}, проверить и запустить установку {package} от root?')):
        return
    with tempfile.TemporaryDirectory(prefix='tunvoy-release-', dir='/var/tmp') as folder:
        with c.lock():
            verify = guard(managed)
            verify()
            inst.local_access()
            if managed and configured(True) != source:
                raise c.Error(c.tr(
                    'The update source changed. Check again.',
                    'Источник обновлений изменился. Повторите проверку.'))
            repo, _, data = latest(release.product, source, managed, verify)
            if rel.asset(release.product, repo, data) != release:
                raise c.Error(c.tr(
                    'The release changed. Check again before installing.',
                    'Выпуск изменился. Перед установкой повторите проверку.'))
            if rel.version(release.product, rel.local_version(release.product)) >= rel.version(release.product, release.version):
                raise c.Error(c.tr(
                    'The selected version is no longer an upgrade.',
                    'Уже установлена эта или более новая версия.'))
            print(c.tr('Verifying the local file...', 'Проверяем локальный файл...') if local
                  else c.tr('Downloading and verifying...', 'Скачиваем и проверяем...'), flush=True)
            path = rel.stage(release, folder, local, managed, verify)
            verify()
            inst.local_access()
            if release.product == 'Mihomo':
                update_rpm(path, release, managed, verify, wait)
                screen.hold = screen.active
                return
        screen.hold = screen.active
        return update_zip(path, release)


def review(release, source, managed, wait):
    from . import cli
    screen = cli.screen
    screen.start(f'{release.product} {release.version}')
    screen.note(release.url, '1;36')
    unit = c.tr('MiB', 'МиБ')
    screen.note(f'{release.size / rel.MIB:.2f} {unit}   {release.name}')
    screen.note(c.tr('For manual download, save this exact file in your home folder.',
                     'При скачивании вручную сохраните именно этот файл в домашней папке.'))
    screen.note(c.tr('Both options verify the latest GitHub release before installation.',
                     'В обоих случаях перед установкой Tunvoy проверит последний выпуск на GitHub.'), '2')
    print()
    screen.option('1', c.tr('Download and install', 'Скачать и установить'))
    screen.option('2', c.tr('Install from home folder', 'Установить из домашней папки'))
    screen.option('0', c.tr('Back', 'Назад'))
    local = cli.pick([False, True])
    if local is not None:
        return apply(release, source, managed, local, wait)


def menu(wait):
    from . import cli
    from .first_run import full_value
    screen = cli.screen
    managed = inst.mode() == 'managed'
    ready(managed)
    source = configured(managed)
    while True:
        title = c.tr('Updates', 'Обновления')
        screen.start(title)
        if not screen.active:
            print('\n' + title)
        screen.field('Tunvoy', VERSION)
        label = c.tr('Source', 'Источник')
        full_value(screen, label, 'GitHub Releases' if source else c.tr(
            'No release channel', 'Нет канала обновлений'), '2')
        try:
            screen.field('Mihomo', rel.local_version('Mihomo'))
        except c.Error:
            screen.field('Mihomo', c.tr('Unavailable', 'Недоступно'), '33')
        full_value(screen, label, rel.MIHOMO, '2')
        print()
        screen.note(c.tr('No background checks. Choose 1 to contact GitHub.',
                         'Фоновой проверки нет. Нажмите 1, чтобы проверить обновления на GitHub.'))
        if managed:
            screen.note(c.tr('GitHub requests use the verified VPN.', 'Запросы к GitHub идут через проверенный VPN.'), '2')
        else:
            screen.note(c.tr('Before VPN setup, GitHub sees your direct IP.',
                             'До настройки VPN GitHub видит ваш реальный IP.'), '1;33')
        print()
        screen.option('1', c.tr('Check for updates', 'Проверить обновления'))
        screen.option('0', c.tr('Back', 'Назад'))
        if cli.pick([1]) is None:
            return
        release = check(managed, source)
        if release:
            result = review(release, source, managed, wait)
            if result is cli.EXIT_MENU:
                return result
        if screen.hold:
            screen.pause()
