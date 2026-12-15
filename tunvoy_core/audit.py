import platform
import pwd
import sys
from pathlib import Path
from . import VERSION, common as c, host, network


def found(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def inventory():
    print(c.tr(f'Tunvoy {VERSION} | audit | read-only', f'Tunvoy {VERSION} | аудит | только чтение'))
    distro = host.distro()
    if distro == 'unknown':
        distro = c.tr('unknown', 'дистрибутив неизвестен')
    print(f'{c.label(distro)} | {c.label(platform.machine())} | Python {sys.version.split()[0]}')
    init = 'OpenRC' if c.OPENRC else 'systemd' if Path('/run/systemd/system').is_dir() else 'unknown'
    print(c.tr('Init:', 'Система инициализации:'), c.tr('unknown', 'неизвестна') if init == 'unknown' else init)
    warnings = []

    def probe(name, fn):
        try:
            print(f'[INFO] {name}  {fn()}')
        except (c.Error, ValueError, OSError, KeyError, TypeError, IndexError) as exc:
            warnings.append(name)
            message = str(exc) if isinstance(exc, c.Error) else type(exc).__name__
            print(f'[FAIL] {name}  {message}')

    for name, flag in (('openvpn','--version'), ('mihomo','-v'), ('nft','--version'), ('curl','-V')):
        probe(name, lambda: '.'.join(map(str, host.version(name, flag))))

    def features():
        host.tools()
        from . import dns
        return c.tr('DNS via ', 'DNS через ') + dns.backend()

    def uplink():
        data = network.detect()
        if network.private(data['lan']):
            return c.tr('private subnet', 'частная подсеть')
        return c.tr('public subnet without a LAN exception', 'публичная подсеть без исключения для локальной сети')

    def ssh():
        if not network.ssh_session():
            return c.tr('no session detected', 'сеанс не обнаружен')
        network.check_ssh(network.detect())
        return c.tr('direct LAN route verified', 'прямой маршрут по локальной сети проверен')

    def ipv6():
        path = Path('/sys/module/ipv6/parameters/disable')
        if path.is_file() and path.read_text().strip() == '1':
            return c.tr('disabled in the kernel', 'отключён в ядре')
        return c.tr('kernel setting not confirmed as disabled', 'не удалось подтвердить отключение в ядре')

    probe(c.tr('Dependencies and TUN', 'Зависимости и TUN'), features)
    probe('IPv4', uplink)
    probe('SSH', ssh)
    probe('IPv6', ipv6)
    paths = [c.ROOT, c.LIB, c.BIN, c.STATE, c.PENDING, c.REMOVING, c.RUN,
             Path(c.SOCKET).parent, Path('/run/tunvoy-rpf.json'), Path('/sys/class/net') / c.TUN,
             Path('/var/log/tunvoy'), Path('/var/backups/tunvoy'), *(c.UNIT_DIR / u for u in c.UNITS)]
    print(c.tr('Tunvoy files and account:', 'Файлы и учётная запись Tunvoy:'))
    for path in paths:
        if found(path):
            print(' ', path, c.tr('[symlink]', '[символическая ссылка]') if path.is_symlink() else '')
    try:
        pwd.getpwnam(c.USER)
    except KeyError:
        pass
    else:
        print(c.tr('  account', '  учётная запись'), c.USER)
    if found(c.ROOT) and not c.ROOT.is_symlink():
        for folder, pattern in ((c.PROFILES, '*.ovpn'), (c.BACKUPS, '*')):
            if not folder.parent.is_symlink() and not folder.is_symlink() and folder.is_dir():
                print(f'  {folder} ({sum(1 for _ in folder.glob(pattern))})')
    if init == 'systemd':
        def service(unit):
            state = c.run('systemctl', 'show', '--property=LoadState,ActiveState,UnitFileState',
                          unit, check=False)
            if state.returncode and not state.stdout:
                raise c.Error(c.tr('unknown', 'состояние неизвестно'))
            return c.label(' '.join(state.stdout.split()))

        for unit in c.UNITS:
            probe(unit, lambda: service(unit))

    def nft():
        tables = c.run('nft', 'list', 'tables').stdout.splitlines()
        if any(line.split()[:3] == ['table', 'inet', c.TABLE] for line in tables):
            return c.tr('present', 'есть')
        return c.tr('absent', 'отсутствует')

    def policy():
        rules = len(network.policy_rules())
        routes = len(network.policy_routes())
        return c.tr(f'{rules} rules, {routes} routes', f'правил: {rules}, маршрутов: {routes}')

    probe(c.tr('Tunvoy firewall table', 'Таблица межсетевого экрана Tunvoy'), nft)
    probe(c.tr(f'Routing table {c.ROUTE_TABLE}', f'Таблица маршрутизации {c.ROUTE_TABLE}'), policy)
    print(c.tr('Audit complete. Failed checks:', 'Аудит завершён. Не пройдено проверок:'), len(warnings))
    return int(bool(warnings))
