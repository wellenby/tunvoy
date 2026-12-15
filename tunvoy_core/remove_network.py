import json
import os
import re
import stat
from functools import wraps
from pathlib import Path
from . import common as c, dns, network


RPF = Path('/run/tunvoy-rpf.json')
PROC = Path('/proc')
LINKS = Path('/sys/class/net')


def _checked(fn):
    @wraps(fn)
    def safe(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (OSError, KeyError, ValueError, TypeError, IndexError, AttributeError, RecursionError):
            raise c.Error(c.tr('Network removal could not be verified. Check local network state and permissions.',
                               'Удаление сетевых настроек не подтверждено. Проверьте сеть и права доступа.')) from None
    return safe


def _access(settings, uid):
    if type(uid) is not int or not 0 < uid < 4294967295:
        raise c.Error(c.tr('The proxy UID is invalid.', 'Неверный UID прокси.'))
    saved = settings['network']
    dev, lan, _ = network.validate_network(saved)
    defaults = network.ip_json('route', 'show', 'table', 'main', 'default')
    current = network.detect() if any(r.get('dev') != c.TUN for r in defaults) else saved
    if current['interface'] != dev or current['lan'] != lan:
        raise c.Error(c.tr('The uplink or LAN has changed. Check the original network before removal.',
                           'Внешняя или локальная сеть изменилась. Проверьте исходную сеть до удаления.'))
    network.check_ssh(current)
    return current


def _handle():
    records = json.loads(c.run('nft', '-j', '-a', 'list', 'tables').stdout)['nftables']
    if not isinstance(records, list):
        raise c.Error(c.tr('Invalid nftables table listing.', 'Некорректный список таблиц nftables.'))
    handle = None
    for entry in records:
        if 'metainfo' in entry:
            continue
        table = entry['table']
        if table['family'] != 'inet':
            continue
        if table['name'] == c.TABLE:
            if 'handle' not in table:
                listing = json.loads(c.run('nft', '-j', '-a', 'list', 'table', 'inet', c.TABLE).stdout)['nftables']
                detailed = [row['table'] for row in listing if 'table' in row]
                if len(detailed) != 1 or detailed[0]['name'] != c.TABLE or detailed[0]['family'] != 'inet':
                    raise c.Error(c.tr('The firewall table changed during verification.',
                                       'Таблица межсетевого экрана изменилась во время проверки.'))
                table = detailed[0]
            number = table.get('handle')
            if handle is not None or type(number) is not int or number < 1:
                raise c.Error(c.tr('Cannot identify the Tunvoy firewall table by handle.',
                                   'Не удалось определить таблицу межсетевого экрана Tunvoy по идентификатору.'))
            handle = number
    return handle


def _guard(guard, *, optional=False):
    handle = _handle()
    if handle is None:
        if optional:
            return None
        raise c.Error(c.tr('The Tunvoy guard is missing. Check the firewall before removal.',
                           'Нет защиты Tunvoy. Перед удалением проверьте межсетевой экран.'))
    if not isinstance(guard, str) or not guard:
        raise c.Error(c.tr('Missing trusted Tunvoy firewall configuration.',
                           'Нет доверенной конфигурации межсетевого экрана Tunvoy.'))
    network.verify_guard(expected_text=guard)
    if _handle() != handle:
        raise c.Error(c.tr('The firewall changed during verification.',
                           'Межсетевой экран изменился во время проверки.'))
    return handle


def _policy(current, uid):
    table = c.ROUTE_TABLE
    data = c.run('ip', '-4', '-N', 'rule', 'show').stdout
    if not data.strip() or any(not re.match(r'^\s*[0-9]+:\s+\S', row) for row in data.splitlines()):
        raise c.Error(c.tr('Cannot verify the IPv4 policy rules.',
                           'Не удалось проверить правила маршрутизации IPv4.'))
    rule = f'{table}: from all uidrange {uid}-{uid} lookup {table}'
    references = re.compile(rf'^\s*{table}:|\b(?:lookup|table|goto)\s+{table}\b|\buidrange\s+{uid}-{uid}\b')
    matches = [' '.join(line.split()) for line in data.splitlines() if references.search(line)]
    if matches not in ([], [rule]):
        raise c.Error(c.tr('Another policy rule references the Tunvoy UID, priority or table.',
                           'Другое правило маршрутизации использует UID, приоритет или таблицу Tunvoy.'))
    dev, lan, gateway = network.validate_network(current)
    found = set()
    for route in network.policy_routes():
        default = route['dst'] in ('default', '0.0.0.0/0')
        target = 'default' if default else lan
        if (not matches or target in found or route.get('dev') != dev or route.get('metric', 0) != 0
                or route.get('flags', []) not in ([], ['linkdown'])
                or route.get('type', 'unicast') not in ('unicast', 1, '1')
                or route.get('protocol', 'boot') not in ('boot', 3, '3')
                or set(route) - {'table', 'dst', 'dev', 'gateway', 'type', 'protocol', 'scope', 'flags', 'metric'}
                or (default and (route.get('gateway') != gateway or route.get('scope', 0) not in ('global', 0, '0')))
                or (not default and (route['dst'] != lan or 'gateway' in route
                                     or route.get('scope') not in ('link', 253, '253')))):
            raise c.Error(c.tr('The policy table contains a route that cannot be attributed to Tunvoy.',
                               'В таблице есть маршрут, принадлежность которого Tunvoy не подтверждена.'))
        found.add(target)
    return bool(matches), found


def _remove_policy(current, uid):
    dev, lan, gateway = network.validate_network(current)
    table = str(c.ROUTE_TABLE)
    rule, found = _policy(current, uid)
    if not rule:
        return
    for key, route in (('default', ('default', 'via', gateway, 'dev', dev, 'scope', 'global')),
                       (lan, (lan, 'dev', dev, 'scope', 'link'))):
        if key in found:
            if _policy(current, uid) != (True, found):
                raise c.Error(c.tr('Policy routes changed during removal.',
                                   'Маршруты в таблице изменились во время удаления.'))
            c.run('ip', '-4', 'route', 'del', 'table', table, *route, 'proto', 'boot')
            found.remove(key)
    if _policy(current, uid) != (True, set()):
        raise c.Error(c.tr('Policy rule or routes changed during removal.',
                           'Правило или маршруты изменились во время удаления.'))
    c.run('ip', '-4', 'rule', 'del', 'pref', table, 'uidrange', f'{uid}-{uid}', 'lookup', table)


def _rp_filter(dev, *, restore=False):
    try:
        info = RPF.lstat()
    except FileNotFoundError:
        return
    if not (stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 1024):
        raise c.Error(c.tr('Unsafe rp_filter state file.', 'Небезопасный файл состояния rp_filter.'))
    state = c.load_json(RPF)
    original = state.get('value')
    if (set(state) != {'interface', 'value'} or state['interface'] != dev or original not in ('0', '1', '2')):
        raise c.Error(c.tr('The saved rp_filter setting is not for this interface.',
                           'Сохранённое значение rp_filter относится к другому интерфейсу.'))
    path = PROC / 'sys/net/ipv4/conf' / dev / 'rp_filter'
    current = c.read_text(path, 32).strip()
    if current not in ('2', original):
        raise c.Error(c.tr('A different service changed rp_filter. Check the setting before continuing.',
                           'Другая служба изменила rp_filter. Проверьте параметр перед продолжением.'))
    if not restore:
        return
    if current != original:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if os.write(fd, (original + '\n').encode()) != 2:
                raise c.Error(c.tr('Incomplete rp_filter update.', 'Обновление rp_filter не завершено.'))
        finally:
            os.close(fd)
    if c.read_text(path, 32).strip() != original or not os.path.samestat(info, RPF.lstat()) or c.load_json(RPF) != state:
        raise c.Error(c.tr('Could not verify the restored rp_filter setting.',
                           'Не удалось проверить восстановленное значение rp_filter.'))
    RPF.unlink()


def _quiet(uid):
    if os.path.lexists(LINKS / c.TUN):
        raise c.Error(c.tr('The VPN interface is still present. The guard will not be released.',
                           'Интерфейс VPN всё ещё существует. Защита останется включённой.'))
    for directory in PROC.iterdir():
        if not directory.name.isdigit():
            continue
        try:
            lines = (directory / 'status').read_text(errors='replace').splitlines()
            ids = next((row.split()[1:] for row in lines if row.startswith('Uid:')), [])
            if not ids or not all(item.isdecimal() for item in ids):
                raise c.Error(c.tr('Cannot verify a process identity during network removal.',
                                   'Не удалось проверить владельца процесса во время удаления сетевых настроек.'))
            if str(uid) in ids:
                raise c.Error(c.tr('A process still uses the dedicated proxy UID.',
                                   'Процесс всё ещё использует выделенный UID прокси.'))
            if '0' in ids:
                with (directory / 'cmdline').open('rb') as stream:
                    args = stream.read(16384).split(b'\0')
                if any(pair in ((b'--config', os.fsencode(c.ACTIVE)), (os.fsencode(c.BIN), b'_connect'))
                       for pair in zip(args, args[1:])):
                    raise c.Error(c.tr('A managed VPN process is still running.',
                                       'Процесс VPN под управлением Tunvoy всё ещё работает.'))
        except (FileNotFoundError, ProcessLookupError):
            continue
    for protocol in ('tcp', 'tcp6', 'udp', 'udp6'):
        path = PROC / 'net' / protocol
        if protocol.endswith('6') and not path.exists():
            continue
        with path.open(encoding='ascii') as stream:
            if 'local_address' not in stream.readline():
                raise c.Error(c.tr('Cannot read the local socket table.',
                                   'Не удалось прочитать таблицу локальных сокетов.'))
            for row in stream:
                fields = row.split()
                if int(fields[1].split(':')[1], 16) == c.PORT and (protocol.startswith('udp') or fields[3] == '0A'):
                    raise c.Error(c.tr('The proxy port is still in use.', 'Порт прокси всё ещё занят.'))


def _dns(*, clear=False):
    if dns.backend() == 'openresolv':
        if clear:
            dns.clear('openresolv')
        if c.TUN + '.tunvoy' in c.run('resolvconf', '-i').stdout.split():
            raise c.Error(c.tr('A managed openresolv record remains.', 'Осталась запись openresolv от Tunvoy.'))


def _clean(settings, uid):
    current = _access(settings, uid)
    _quiet(uid)
    if _policy(current, uid) != (False, set()) or os.path.lexists(RPF):
        raise c.Error(c.tr('Tunvoy routing or rp_filter state remains.',
                           'Остались настройки маршрутизации Tunvoy или состояние rp_filter.'))
    _dns()


@_checked
def inspect(settings, uid, guard, *, resume=False):
    current = _access(settings, uid)
    handle = _guard(guard, optional=resume)
    if handle is None:
        verify_absent(settings, uid)
        return
    c.run('nft', '-c', 'delete', 'table', 'inet', 'handle', handle)
    _policy(current, uid)
    _rp_filter(current['interface'])
    dns.backend()


@_checked
def cleanup(settings, uid, guard, *, resume=False):
    current = _access(settings, uid)
    if _guard(guard, optional=resume) is None:
        verify_absent(settings, uid)
        return
    _quiet(uid)
    _policy(current, uid)
    _rp_filter(current['interface'])
    _dns(clear=True)
    _remove_policy(current, uid)
    _rp_filter(current['interface'], restore=True)
    _clean(settings, uid)
    _guard(guard)


@_checked
def verify_absent(settings, uid):
    _clean(settings, uid)
    if _handle() is not None:
        raise c.Error(c.tr('The Tunvoy firewall table is still present.',
                           'Осталась таблица межсетевого экрана Tunvoy.'))


@_checked
def release(settings, uid, guard):
    _clean(settings, uid)
    handle = _guard(guard, optional=True)
    if handle is not None:
        c.run('nft', 'delete', 'table', 'inet', 'handle', handle)
    verify_absent(settings, uid)
