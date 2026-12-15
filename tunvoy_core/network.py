import json
import os
import re
import socket
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from . import common as c


def ip_json(*args):
    try:
        items = json.loads(c.run('ip', '-j', '-4', *args).stdout)
    except ValueError:
        raise c.Error(c.tr('Invalid JSON from iproute2.', 'iproute2 вернул некорректный JSON.')) from None
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise c.Error(c.tr('Unexpected iproute2 output.', 'Неожиданный формат данных от iproute2.'))
    return items


def detect():
    routes = [r for r in ip_json('route', 'show', 'table', 'main', 'default')
              if r.get('dev') != c.TUN]
    if not routes:
        raise c.Error(c.tr('No IPv4 default route was found.', 'Маршрут IPv4 по умолчанию не найден.'))
    metric = min(r.get('metric', 0) for r in routes)
    best = [r for r in routes if r.get('metric', 0) == metric]
    if (len(best) != 1 or not best[0].get('gateway') or not best[0].get('dev')
            or 'multipath' in best[0] or 'nexthops' in best[0]):
        raise c.Error(c.tr('Set a single preferred IPv4 default route with a gateway.',
                           'Задайте один приоритетный маршрут IPv4 по умолчанию с указанием шлюза.'))
    r = best[0]
    dev = r['dev']
    gateway = IPv4Address(r['gateway'])
    addrs = []
    for item in ip_json('addr', 'show', 'dev', dev):
        entries = item.get('addr_info', [])
        if not isinstance(entries, list) or any(not isinstance(a, dict) for a in entries):
            raise c.Error(c.tr('Invalid interface address list from iproute2.',
                               'iproute2 вернул некорректный список адресов интерфейса.'))
        addrs.extend(a for a in entries if a.get('scope') == 'global' and a.get('family', 'inet') == 'inet')
    networks = {IPv4Network(f"{a['local']}/{a['prefixlen']}", strict=False)
                for a in addrs if a.get('local') != str(gateway)}
    matches = [net for net in networks if gateway in net]
    if len(matches) != 1:
        raise c.Error(c.tr('The gateway must be in exactly one directly connected IPv4 subnet.',
                           'Шлюз должен входить ровно в одну напрямую подключённую подсеть IPv4.'))
    data = {'interface': dev, 'lan': str(matches[0]), 'gateway': str(gateway)}
    validate_network(data)
    return data


def private(net):
    return any(IPv4Network(net).subnet_of(IPv4Network(block))
               for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def validate_network(data):
    try:
        dev = data['interface']
        if not isinstance(data['gateway'], str) or not isinstance(data['lan'], str):
            raise ValueError
        lan = IPv4Network(data['lan'])
        gw = IPv4Address(data['gateway'])
        if (not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', dev)
                or dev in {c.TUN, 'lo', 'all', 'default'} or gw not in lan
                or not 8 <= lan.prefixlen <= 31 or gw.is_multicast or gw.is_reserved
                or gw.is_loopback or gw.is_unspecified or gw.is_link_local
                or (lan.prefixlen < 31 and gw in {lan.network_address, lan.broadcast_address})):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise c.Error(c.tr('Invalid IPv4 network settings.', 'Неверные настройки сети IPv4.')) from None
    return dev, str(lan), str(gw)


SSH_COMMAND = 'sudo --preserve-env=SSH_CONNECTION /usr/local/bin/tunvoy --require-ssh'


class MissingSSH(c.Error):
    def __init__(self):
        super().__init__(c.tr('SSH_CONNECTION is missing. Reopen from the original SSH shell with ',
                              'Переменная SSH_CONNECTION отсутствует. Повторите запуск из исходного сеанса SSH командой ') + SSH_COMMAND)


def _detect_ssh():
    if any(key in os.environ for key in ('SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT')):
        return True
    pid = os.getppid()
    for _ in range(32):
        if pid < 2:
            break
        try:
            proc = Path('/proc')/str(pid)
            if (proc/'comm').read_text().strip().startswith(('sshd', 'dropbear')):
                return True
            pid = int((proc/'stat').read_text().rsplit(')', 1)[1].split()[1])
        except (ValueError, OSError, IndexError):
            break
    return False


SSH_AT_LAUNCH = _detect_ssh()


def ssh_session():
    return SSH_AT_LAUNCH or _detect_ssh()


def check_ssh(data):
    if not ssh_session():
        return
    value = os.getenv('SSH_CONNECTION', '')
    if not value.strip():
        raise MissingSSH()
    try:
        remote, port, local, service = value.split()
        peer = IPv4Address(remote)
        server = IPv4Address(local)
        if any(not re.fullmatch(r'[0-9]{1,5}', p) or not 1 <= int(p) <= 65535
               for p in (port, service)):
            raise ValueError
    except (ValueError, TypeError):
        raise c.Error(c.tr('Invalid SSH_CONNECTION. Use a new direct IPv4 SSH session or the local console.',
                           'Неверное значение SSH_CONNECTION. Откройте новый прямой сеанс SSH по IPv4 или используйте локальную консоль.')) from None
    net = IPv4Network(data['lan'])
    if (not private(net) or peer not in net or server not in net or peer == server
            or (net.prefixlen < 31 and {peer, server} & {net.network_address, net.broadcast_address})
            or int(port) in (53, 853)):
        raise c.Error(c.tr('SSH requires a direct IPv4 connection on the same private LAN. Use the local console.',
                           'Для SSH нужно прямое подключение по IPv4 в одной частной сети. Используйте локальную консоль.'))
    try:
        route = ip_json('route', 'get', str(peer), 'from', str(server))
    except c.Error:
        raise c.Error(c.tr('Cannot check the SSH reply route. Check the LAN or use the local console.',
                           'Не удалось проверить обратный маршрут SSH. Проверьте локальную сеть или используйте локальную консоль.')) from None
    if (len(route) != 1 or route[0].get('dev') != data['interface']
            or any(key in route[0] for key in ('gateway', 'via', 'multipath', 'nexthops'))
            or route[0].get('type', 'unicast') != 'unicast'):
        raise c.Error(c.tr('No direct LAN reply route for SSH. Check your network or use the local console.',
                           'Нет прямого обратного маршрута SSH через локальную сеть. Проверьте сеть или используйте локальную консоль.'))


def check_free(uid=None):
    if (Path('/sys/class/net') / c.TUN).exists():
        raise c.Error(c.tr('The VPN interface is already in use.', 'Интерфейс VPN уже используется.'))
    for proto in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            with socket.socket(socket.AF_INET, proto) as sock:
                sock.bind(('127.0.0.1', c.PORT))
        except OSError:
            raise c.Error(c.tr(f'Cannot bind to 127.0.0.1:{c.PORT}.',
                               f'Не удалось занять порт на 127.0.0.1:{c.PORT}.')) from None
    tables = c.run('nft', 'list', 'tables').stdout.splitlines()
    if any(line.split()[:3] == ['table', 'inet', c.TABLE] for line in tables):
        raise c.Error(c.tr('The Tunvoy firewall table is already in use. Run tunvoy audit.',
                           'Таблица межсетевого экрана Tunvoy уже используется. Выполните tunvoy audit.'))
    if check_policy(uid):
        raise c.Error(c.tr('The proxy routing rule is already in use.',
                           'Правило маршрутизации прокси уже используется.'))


def dns_list(cfg):
    try:
        items = cfg['dns']['default-nameserver']
        if (not isinstance(items, list) or not 1 <= len(items) <= 8
                or any(not isinstance(x, str) for x in items)):
            raise ValueError
        secure = items[0].startswith('https://')
        for item in items:
            value = item.removeprefix('https://').removesuffix('/dns-query') if secure else item
            ip = IPv4Address(value)
            if (item != (f'https://{ip}/dns-query' if secure else str(ip))
                    or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local
                    or ip.is_reserved or ip in IPv4Network('0.0.0.0/8')):
                raise ValueError
    except (KeyError, TypeError, ValueError):
        raise c.Error(c.tr('Use 1 to 8 IPv4 DNS servers, all HTTPS URLs or all plain addresses.',
                           'Укажите от 1 до 8 DNS-серверов IPv4 в одном формате. Используйте только ссылки HTTPS или только IP-адреса.')) from None
    return list(dict.fromkeys(items))


def _dhcp(dev, lan):
    dest = '255.255.255.255' if private(lan) else f'{{ {lan}, 255.255.255.255 }}'
    return f'oifname "{dev}" ip daddr {dest} udp sport 68 udp dport 67 accept'


def rules(data, uid, endpoints, dns):
    dev, lan, _ = validate_network(data)
    return _render(dev, lan, uid, (ip for ip, _ in endpoints), dns)


def _render(dev, lan, uid, addresses, dns):
    if type(uid) is not int or not 0 < uid < 4294967295:
        raise c.Error(c.tr('A dedicated unprivileged UID is required.', 'Нужен отдельный UID без привилегий.'))
    try:
        ips = sorted({str(IPv4Address(a)) for a in addresses})
        nameservers = dns_list({'dns': {'default-nameserver': list(dns)}})
        secure = nameservers[0].startswith('https://')
        servers = sorted(ip.removeprefix('https://').removesuffix('/dns-query') for ip in nameservers)
    except (ValueError, TypeError):
        raise c.Error(c.tr('Invalid firewall endpoints or DNS addresses.',
                           'Неверные адреса серверов в правилах межсетевого экрана или адреса DNS.')) from None
    if not ips or any(not IPv4Address(x).is_global or IPv4Address(x).is_multicast for x in ips):
        raise c.Error(c.tr('A public Proton IPv4 endpoint is required.', 'Нужен публичный IPv4-адрес сервера Proton.'))
    if set(servers).intersection(ips):
        raise c.Error(c.tr('A bootstrap DNS server is also a blocked VPN endpoint.',
                           'Адрес DNS-сервера для начального подключения совпадает с адресом заблокированного VPN-сервера.'))
    if any(IPv4Address(x) in IPv4Network(lan) for x in ips):
        raise c.Error(c.tr('A Proton endpoint is inside the LAN subnet.',
                           'Адрес сервера Proton входит в подсеть локальной сети.'))

    transport = 'tcp dport 443' if secure else 'meta l4proto { tcp, udp } th dport 53'
    commands = [
        f'add table inet {c.TABLE}',
        f'flush table inet {c.TABLE}',
        f'add chain inet {c.TABLE} output {{ type filter hook output priority filter; policy drop; }}',
        f'oifname "lo" meta l4proto {{ tcp, udp }} th dport {c.PORT} meta skuid != 0 reject',
        'oifname "lo" accept',
        f'oifname "{c.TUN}" meta skuid {uid} drop',
        f'oifname "{c.TUN}" meta nfproto ipv4 accept',
        f'oifname "{dev}" ip daddr {{ {", ".join(ips)} }} drop',
        f'oifname "{dev}" ip daddr {{ {", ".join(servers)} }} meta skuid {uid} {transport} accept',
        f'oifname "{dev}" meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} drop',
        f'oifname "{dev}" meta nfproto ipv4 meta skuid {uid} accept',
        _dhcp(dev, lan),
        f'oifname "{dev}" ip daddr {lan} ' + ('accept' if private(lan) else 'drop'),
    ]
    return '\n'.join(
        commands[:3] +
        [f'add rule inet {c.TABLE} output {rule}' for rule in commands[3:]]
    ) + '\n'


_LITERAL_SET = re.compile(r'\{\s*([A-Za-z0-9_./-]+(?:\s*,\s*[A-Za-z0-9_./-]+)*)\s*\}')


def _normalise_rule(line):
    line = ' '.join(line.split())

    def canonical_set(match):
        members = [part.strip() for part in match.group(1).split(',')]
        if len(members) == 1:
            return members[0]
        return '{ ' + ', '.join(sorted(members)) + ' }'

    return _LITERAL_SET.sub(canonical_set, line)


def _expected_rule_lines(text):
    prefix = f'add rule inet {c.TABLE} output '
    try:
        lines = text.splitlines()
        if len(lines) != 13:
            raise ValueError
        rule = [line.removeprefix(prefix) for line in lines[3:]]
        iface = re.fullmatch(r'oifname "([A-Za-z0-9_][A-Za-z0-9_.-]{0,14})" ip daddr ([0-9./]+) (?:accept|drop)', rule[9])
        uid = re.fullmatch(rf'oifname "{c.TUN}" meta skuid ([0-9]{{1,10}}) drop', rule[2])
        ips = re.search(r'ip daddr \{ ([0-9., ]+) \} drop$', rule[4])
        dns = re.search(r'ip daddr \{ ([0-9., ]+) \} meta skuid ', rule[5])
        if not (iface and uid and ips and dns):
            raise ValueError
        dev, lan = iface.groups()
        if dev in (c.TUN, 'lo', 'all', 'default') or not 8 <= IPv4Network(lan).prefixlen <= 31:
            raise ValueError
        servers = dns[1].split(', ')
        if rule[5].endswith(' tcp dport 443 accept'):
            servers = [f'https://{ip}/dns-query' for ip in servers]
        new = _render(dev, lan, int(uid[1]), ips[1].split(', '), servers)
        if text != new:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise c.Error(c.tr('Unrecognized firewall configuration. Check the managed guard file.',
                           'Неизвестная конфигурация межсетевого экрана. Проверьте файл правил защиты Tunvoy.')) from None
    return [_normalise_rule(line) for line in rule]


def _live_rule_lines(text):
    lines = [' '.join(raw.split()) for raw in text.splitlines() if raw.strip()]
    if (len(lines) != 15 or lines[0] != f'table inet {c.TABLE} {{' or lines[1] != 'chain output {'
            or not re.fullmatch(r'type filter hook output priority (?:filter|0); policy drop;', lines[2])
            or lines[-2:] != ['}', '}']):
        raise c.Error(c.tr('Cannot read the active nftables output chain.',
                           'Не удалось прочитать активную цепочку output в nftables.'))
    return [_normalise_rule(line.rstrip(';')) for line in lines[3:-2]]


def create_commands(text):
    _expected_rule_lines(text)
    prefix = f'add table inet {c.TABLE}\nflush table inet {c.TABLE}\n'
    if not text.startswith(prefix):
        raise c.Error(c.tr('Unexpected firewall table declaration.',
                           'Неожиданное объявление таблицы межсетевого экрана.'))
    return f'create table inet {c.TABLE}\n' + text[len(prefix):]


def create_guard(text):
    commands = create_commands(text)
    c.run('nft', '-c', '-f', '-', input_text=commands)
    c.run('nft', '-f', '-', input_text=commands)
    verify_guard(expected_text=text)


def apply(path=None):
    path = path or c.GUARD
    c.run('nft', '-c', '-f', path)
    text = c.read_text(path)
    _expected_rule_lines(text)
    c.run('nft', '-f', path)
    verify_guard(expected_text=text)


def verify_guard(expected_text=None):
    try:
        data = json.loads(c.run('nft', '-j', 'list', 'table', 'inet', c.TABLE).stdout)
        objects = [next(iter(x)) for x in data.get('nftables', [])
                   if isinstance(x, dict) and 'metainfo' not in x]
        tables = [x['table'] for x in data['nftables'] if 'table' in x]
        chains = [x['chain'] for x in data['nftables'] if 'chain' in x]
        live_rules = [x['rule'] for x in data['nftables'] if 'rule' in x]
        if (objects.count('table') != 1 or objects.count('chain') != 1 or
                objects.count('rule') != 10 or len(objects) != 12):
            raise ValueError
        table = tables[0]
        output = chains[0]
        if table.get('family') != 'inet' or table.get('name') != c.TABLE or table.get('flags'):
            raise ValueError
        if (output.get('family') != 'inet' or output.get('table') != c.TABLE or
                output.get('name') != 'output' or output.get('type') != 'filter' or
                output.get('hook') != 'output' or output.get('policy') != 'drop' or output.get('prio') != 0):
            raise ValueError
        if any(r.get('family') != 'inet' or r.get('table') != c.TABLE or
               r.get('chain') != 'output' or not isinstance(r.get('expr'), list)
               for r in live_rules):
            raise ValueError
        if expected_text is None:
            expected = _expected_rule_lines(c.read_text(c.GUARD))
        else:
            expected = _expected_rule_lines(expected_text)
        actual_text = c.run('nft', '-s', 'list', 'chain', 'inet', c.TABLE, 'output').stdout
        actual = _live_rule_lines(actual_text)
        if actual != expected:
            raise ValueError
    except (c.Error, ValueError, KeyError, StopIteration, TypeError, IndexError, AttributeError):
        raise c.Error(c.tr('Cannot verify the kill switch. Do not rely on this connection.',
                           'Не удалось проверить блокировку трафика вне VPN. Не полагайтесь на это соединение.')) from None


def policy_rules(uid=None):
    lines = c.run('ip', '-4', '-N', 'rule', 'show').stdout.splitlines()
    selector = re.compile(rf'^\s*{c.ROUTE_TABLE}:|\b(?:lookup|table|goto)\s+{c.ROUTE_TABLE}\b')
    matches = []
    for line in lines:
        span = re.search(r'\buidrange\s+([0-9]+)-([0-9]+)\b', line)
        if selector.search(line) or (span and uid is not None and int(span[1]) <= uid <= int(span[2])):
            matches.append(line.strip())
    return matches


def policy_routes():
    return [route for route in ip_json('-N', 'route', 'show', 'table', 'all')
            if str(route.get('table')) == str(c.ROUTE_TABLE)]


def check_policy(uid, network=None, *, strict=False):
    same = policy_rules(uid)
    limit = c.ROUTE_TABLE
    if same and (not uid or len(same) != 1 or not re.fullmatch(
            rf'{limit}:\s+from all uidrange {uid}-{uid} lookup {limit}', same[0])):
        raise c.Error(c.tr('The routing rule priority or table is already in use.',
                           'Приоритет правила маршрутизации или таблица уже используются.'))
    destinations = set()
    for route in policy_routes():
        target = 'default' if route.get('dst') == '0.0.0.0/0' else route.get('dst')
        default = target == 'default'
        if (not network or not same or route.get('dev') != network['interface']
                or target not in ('default', network['lan']) or target in destinations
                or set(route) - {'table', 'dst', 'dev', 'gateway', 'type', 'protocol', 'scope', 'flags', 'metric'}
                or route.get('metric', 0) != 0 or route.get('flags', []) not in ([], ['linkdown'])
                or route.get('type', 'unicast') not in ('unicast', 1, '1')
                or route.get('protocol', 'boot') not in ('boot', 3, '3')
                or (default and (route.get('scope', 0) not in ('global', 0, '0')
                                 or ((strict or 'gateway' in route) and route.get('gateway') != network['gateway'])))
                or (not default and ('gateway' in route or
                                     route.get('scope', None if strict else 'link') not in ('link', 253, '253')))):
            raise c.Error(c.tr('The routing table is already in use.', 'Таблица маршрутизации уже используется.'))
        destinations.add(target)
    return bool(same)


def uplink():
    from . import installer

    cfg = c.load_json(c.SETTINGS)
    current = detect()
    if current['interface'] != cfg['network']['interface'] or current['lan'] != cfg['network']['lan']:
        raise c.Error(c.tr('The LAN or interface changed. Check network settings from a local console.',
                           'Локальная сеть или интерфейс изменились. Проверьте настройки сети из локальной консоли.'))
    dev, lan, gw = validate_network(current)
    uid = installer.proxy_account(False).pw_uid
    same = check_policy(uid, current, strict=True)
    path = Path('/proc/sys/net/ipv4/conf') / dev / 'rp_filter'
    if not path.is_file():
        raise c.Error(c.tr('The interface has no rp_filter setting.', 'У интерфейса отсутствует параметр rp_filter.'))
    saved = Path('/run/tunvoy-rpf.json')
    if not saved.exists():
        original = path.read_text().strip()
        if original not in ('0','1','2'):
            raise c.Error(c.tr('Unknown rp_filter mode.', 'Неизвестный режим rp_filter.'))
        c.write_json(saved, {'interface': dev, 'value': original})
    if c.load_json(saved)['interface'] != dev:
        raise c.Error(c.tr('The interface changed. Check rp_filter before continuing.',
                           'Интерфейс изменился. Проверьте rp_filter перед продолжением.'))
    path.write_text('2\n')
    if not same:
        c.run('ip', '-4', 'rule', 'add', 'pref', c.ROUTE_TABLE, 'uidrange', f'{uid}-{uid}', 'lookup', c.ROUTE_TABLE)
    action = 'replace' if same else 'add'
    c.run('ip', '-4', 'route', action, 'table', c.ROUTE_TABLE, lan, 'dev', dev, 'scope', 'link')
    c.run('ip', '-4', 'route', action, 'table', c.ROUTE_TABLE, 'default', 'via', gw, 'dev', dev)
    if not check_policy(uid, current, strict=True):
        raise c.Error(c.tr('The Mihomo routing policy is missing.', 'Отсутствует правило маршрутизации для Mihomo.'))
    actual = ip_json('route', 'get', '1.1.1.1', 'uid', str(uid))
    if len(actual) != 1 or actual[0].get('dev') != dev or actual[0].get('gateway') != gw:
        raise c.Error(c.tr('The Mihomo route uses an unexpected interface.',
                           'Маршрут Mihomo проходит через неожиданный интерфейс.'))


def tunnel_route():
    try:
        for dst in ('1.1.1.1', '208.67.222.222'):
            data = ip_json('route', 'get', dst)
            if not data or data[0].get('dev') != c.TUN:
                return False
        return True
    except (c.Error, ValueError, IndexError):
        return False
