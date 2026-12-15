from ipaddress import IPv4Address
from pathlib import Path
import re
from . import common as c, host, network


def backend():
    if host.which('resolvectl') and Path('/run/systemd/resolve').is_dir():
        host.executable('resolvectl')
        c.run('resolvectl', '--no-pager', 'status', timeout=8)
        local = _resolv_conf()
        if local and set(local) <= {'127.0.0.53', '127.0.0.54'}:
            return 'resolved'
        raise c.Error(c.tr('Configure /etc/resolv.conf to use only the systemd-resolved stub resolver.',
                           'Настройте /etc/resolv.conf для работы только через локальный DNS-резолвер systemd-resolved.'))
    if host.which('resolvconf'):
        reply = c.run(host.executable('resolvconf'), '--version', check=False)
        if 'openresolv' in (reply.stdout + reply.stderr).lower():
            return 'openresolv'
    raise c.Error(c.tr('Enable the systemd-resolved stub resolver or configure openresolv.',
                       'Включите локальный DNS-резолвер systemd-resolved или настройте openresolv.'))


def _nameservers(text):
    return [parts[1] for line in text.splitlines() if len(parts := line.split()) >= 2 and parts[0] == 'nameserver']


def _resolv_conf():
    return _nameservers(Path('/etc/resolv.conf').read_text(encoding='utf-8'))


def _address(ip):
    try:
        addr = IPv4Address(ip)
        if (addr.packed[0] == 0 or addr.is_loopback or addr.is_multicast or
                addr.is_reserved or addr.is_link_local):
            raise ValueError
    except (ValueError, TypeError):
        raise c.Error(c.tr('The VPN supplied an invalid DNS server.',
                           'VPN передал некорректный адрес DNS-сервера.')) from None
    return str(addr)


def _link_values(field):
    output = c.run('resolvectl', '--no-pager', field, c.TUN, timeout=6).stdout.strip()
    prefix = rf'Link [0-9]+ \({re.escape(c.TUN)}\):'
    values = re.sub('^' + prefix, '', output).split()
    if not values or any(':' in value for value in values):
        raise c.Error(c.tr('Cannot verify the VPN resolver configuration.',
                           'Не удалось проверить настройки DNS для VPN.'))
    return values


def verify_route():
    if backend() == 'resolved':
        if '~.' not in _link_values('domain'):
            raise c.Error(c.tr('The VPN has no default DNS routing domain.',
                               'Для VPN не задан домен маршрутизации DNS по умолчанию.'))
        servers = [value.removesuffix('%' + c.TUN) for value in _link_values('dns')]
    else:
        text = c.run('resolvconf', '-l', c.TUN + '.tunvoy', timeout=6).stdout
        servers = _nameservers(text)
        active = _resolv_conf()
        if not active or not set(active).issubset(servers):
            raise c.Error(c.tr('The active resolver configuration includes non-VPN servers.',
                               'Активная конфигурация DNS включает серверы вне VPN.'))
    if not 1 <= len(servers) <= 8:
        raise c.Error(c.tr('Cannot verify the VPN DNS servers.', 'Не удалось проверить DNS-серверы VPN.'))
    for address in dict.fromkeys(map(_address, servers)):
        routes = network.ip_json('route', 'get', address)
        if len(routes) != 1 or routes[0].get('dev') != c.TUN:
            raise c.Error(c.tr('A VPN DNS server is routed outside the tunnel.',
                               'Маршрут к одному из DNS-серверов VPN проходит вне туннеля.'))


def servers(env):
    addresses = []
    for key, value in env.items():
        if not re.fullmatch(r'foreign_option_[0-9]+', key):
            continue
        parts = value.split()
        if parts[:2] != ['dhcp-option', 'DNS']:
            continue
        if len(parts) != 3:
            raise c.Error(c.tr('The VPN supplied an invalid DNS server.',
                               'VPN передал некорректный адрес DNS-сервера.'))
        addresses.append(_address(parts[-1]))
    if not 1 <= len(addresses) <= 8:
        raise c.Error(c.tr('The VPN must supply between 1 and 8 IPv4 DNS servers.',
                           'VPN должен передать от 1 до 8 IPv4-адресов DNS-серверов.'))
    return list(dict.fromkeys(addresses))


def clear(kind):
    if kind == 'resolved':
        if (Path('/sys/class/net') / c.TUN).exists():
            c.run('resolvectl', 'revert', c.TUN)
    else:
        c.run('resolvconf', '-f', '-d', c.TUN + '.tunvoy')


def hook(env):
    action = env.get('script_type')
    if action not in ('up', 'down') or env.get('dev') != c.TUN:
        raise c.Error(c.tr('The DNS hook requires a VPN up or down event on the managed interface.',
                           'Обработчик DNS ожидает событие up или down на интерфейсе VPN под управлением Tunvoy.'))
    kind = backend()
    if action == 'down':
        clear(kind)
        return
    ips = servers(env)
    try:
        if kind == 'resolved':
            c.run('resolvectl', 'dns', c.TUN, *ips)
            c.run('resolvectl', 'domain', c.TUN, '~.')
            c.run('resolvectl', 'default-route', c.TUN, 'yes')
        else:
            c.run('resolvconf', '-x', '-a', c.TUN + '.tunvoy',
                  input_text=''.join('nameserver ' + ip + '\n' for ip in ips))
    except (OSError, c.Error):
        clear(kind)
        raise
