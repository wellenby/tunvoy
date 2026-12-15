import hashlib
from ipaddress import IPv4Address
import json
import os
import signal
import subprocess
import time
from . import common as c, network, mihomo, profiles, host, dns, eventlog, nodes


NODE_KEY = os.urandom(16)
GEO_ENDPOINTS = ('https://ipwho.is/', 'https://get.geojs.io/v1/ip/geo.json', 'https://api.ipapi.is/')
GEO_LIMIT = 32768


def _geo_field(value):
    if value is None:
        return ''
    if not isinstance(value, str) or len(value) > 120 or not value.isprintable():
        raise ValueError
    value = ' '.join(value.split())
    if value.casefold() in ('', '-', 'unknown', 'n/a', 'null', 'none', 'not available'):
        return ''
    if not any(ch.isalpha() for ch in value) or any(
            not (ch.isalnum() or ch in " .,'\u2019-\u2013&()+/") for ch in value):
        raise ValueError
    return value


def _geo_object(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError
    return values


def _invalid_constant(_):
    raise ValueError


def _geo_result(url, output):
    body, _, code = output.rpartition('\n')
    if code != '200' or len(body.encode()) > GEO_LIMIT or '\ufffd' in body:
        raise ValueError
    data = json.loads(body, object_pairs_hook=_geo_object, parse_constant=_invalid_constant)
    if (not isinstance(data, dict) or 'error' in data or 'error_code' in data
            or data.get('success', url != GEO_ENDPOINTS[0]) is not True
            or data.get('is_bogon', False) is not False or not isinstance(data.get('ip'), str)):
        raise ValueError
    address = IPv4Address(data['ip'])
    if not address.is_global or address.is_multicast:
        raise ValueError
    if url == GEO_ENDPOINTS[0]:
        info = data.get('connection', {})
        if not isinstance(info, dict):
            raise ValueError
        network_name = _geo_field(info.get('isp')) or _geo_field(info.get('org'))
    elif url == GEO_ENDPOINTS[1]:
        network_name = _geo_field(data.get('organization_name'))
    else:
        network_name = _geo_field(data.get('company'))
    fields = {key: _geo_field(data.get(key)) for key in ('country', 'region', 'city')}
    if not fields['country'] and not fields['city']:
        raise ValueError
    return dict(fields, source=url.split('/')[2], ip=str(address), isp=network_name)


def _geo_verify(verify):
    try:
        if verify() is True:
            return
    except (c.Error, OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        pass
    raise c.Error(c.tr('IP lookup stopped. Verify the VPN, kill switch and DNS before trying again.',
                       'Проверка IP-адреса остановлена. Проверьте VPN, блокировку трафика вне VPN и DNS перед повторной попыткой.'))


def geo_lookup(verify):
    for url in GEO_ENDPOINTS:
        _geo_verify(verify)
        try:
            result = c.run('curl', '-q', '-4fsS', '--noproxy', '*', '--proto', '=https',
                           '--interface', 'if!' + c.TUN, '--max-filesize', str(GEO_LIMIT),
                           '--connect-timeout', '4', '--max-time', '10', '--write-out', '\n%{response_code}',
                           url, timeout=12, check=False)
        except (c.Error, OSError):
            result = None
        _geo_verify(verify)
        if result is not None and result.returncode == 45:
            raise c.Error(c.tr('IP lookup stopped. The VPN interface is unavailable.',
                               'Проверка IP-адреса остановлена. Интерфейс VPN недоступен.'))
        if result is None or result.returncode:
            continue
        try:
            return _geo_result(url, result.stdout)
        except (ValueError, RecursionError):
            continue
    raise c.Error(c.tr('No IP lookup service returned a valid location. Try again later.',
                       'Ни один сервис не вернул корректные данные о местоположении по IP-адресу. Повторите попытку позже.'))


def verify_guard(expected=None):
    try:
        network.verify_guard(expected_text=expected)
    except (c.Error, OSError):
        eventlog.record('guard')
        if expected is None or os.path.lexists(c.REMOVING) or os.path.lexists(c.PENDING):
            raise
        c.require_file_mode(c.GUARD, 0o600)
        if c.read_text(c.GUARD) != expected:
            raise
        batch = network.create_commands(expected)
        tables = c.run('nft', 'list', 'tables').stdout
        if any(line.split()[:3] == ['table', 'inet', c.TABLE] for line in tables.splitlines()):
            raise
        c.run('nft', '-f', '-', input_text=batch)
        network.verify_guard(expected_text=expected)
        eventlog.record('guard_recovered')


def status(state, profile='', node='', public_ip=None):
    identity = hashlib.blake2s(node.encode(), key=NODE_KEY, digest_size=8).hexdigest() if node else ''
    c.write_json(c.STATUS, {'state': state, 'profile': profile, 'node': identity,
                            'ipv4': public_ip, 'pid': os.getpid(), 'checked_at': time.time()})


def public_ip(expected=None):
    if not network.tunnel_route():
        return None
    for url in ('https://ip.me', 'https://api.ipify.org'):
        verify_guard(expected)
        try:
            dns.verify_route()
        except (c.Error, OSError, ValueError):
            return None
        if not network.tunnel_route():
            return None
        try:
            p = c.run('curl', '-q', '-4fsS', '--noproxy', '*', '--proto', '=https', '--interface', 'if!'+c.TUN,
                      '--max-filesize', '128', '--connect-timeout', '4', '--max-time', '6', url, timeout=8, check=False)
            if not p.returncode:
                ip = IPv4Address(p.stdout.strip())
                if ip.is_global and not ip.is_multicast and network.tunnel_route():
                    return str(ip)
        except (ValueError, c.Error):
            pass
    return None


def stop_process(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)


def selected_node_is(node, key=None):
    try:
        if key is not None:
            return mihomo.live_identity() == key
        group = mihomo.api('/group/Tunvoy')
        members = group.get('all')
        return group.get('now') == node and isinstance(members, list) and node in members
    except c.Error:
        return False


def attempt(node, name, expected=None, key=None):
    verify_guard(expected)
    mihomo.select_node(node, key)
    status('connecting', name, node)
    if (c.RUN / 'connection.json').is_symlink() or os.path.exists('/sys/class/net/' + c.TUN):
        raise c.Error(c.tr('VPN interface in use or unsafe status file.',
                           'Интерфейс VPN занят или файл состояния небезопасен.'))
    p = subprocess.Popen([host.executable('openvpn'), '--config', str(c.ACTIVE)], env=c.ENV,
                         cwd=c.OVPN, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    connected = False
    try:
        deadline = time.monotonic() + 35
        while p.poll() is None and time.monotonic() < deadline:
            ip = public_ip(expected) if network.tunnel_route() else None
            if ip and p.poll() is None:
                if not selected_node_is(node, key):
                    return False
                verify_guard(expected)
                if p.poll() is not None or not network.tunnel_route():
                    return False
                status('connected', name, node, ip)
                connected = True
                eventlog.record('connected')
                failures = 0
                next_check = time.monotonic() + 30
                next_guard = time.monotonic() + 5
                while p.poll() is None and network.tunnel_route():
                    if time.monotonic() >= next_guard:
                        verify_guard(expected)
                        next_guard = time.monotonic() + 5
                    if time.monotonic() >= next_check:
                        if not selected_node_is(node, key):
                            break
                        ip = public_ip(expected)
                        if p.poll() is not None or not network.tunnel_route():
                            break
                        if ip and failures:
                            eventlog.record('restored')
                        elif not ip:
                            eventlog.record('degraded')
                        failures = 0 if ip else failures + 1
                        status('connected' if ip else 'degraded', name, node, ip)
                        if failures >= 3:
                            break
                        next_check = time.monotonic() + 30
                    time.sleep(1)
                return True
            time.sleep(1)
        return False
    finally:
        try:
            stop_process(p)
        finally:
            if connected:
                eventlog.record('lost')
            try:
                status('disconnected', name, node)
            finally:
                if dns.backend() == 'openresolv':
                    dns.clear('openresolv')


def terminate(_sig, _frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(0)


def candidates(preferred, expected):
    tried = None
    if preferred:
        verify_guard(expected)
        sources = mihomo.providers()
        group = mihomo.wait_group(sources)
        for node, info in group.items():
            if mihomo.identity(sources, node, info) == preferred:
                tried = node
                yield node, preferred
                break
    verify_guard(expected)
    eventlog.record('probe')
    try:
        ranked = mihomo.rank()
    except c.Error:
        eventlog.record('no_nodes')
        raise
    for node, _ in ranked:
        if node != tried:
            yield node, None


def main():
    signal.signal(signal.SIGTERM, terminate)
    eventlog.record('starting')
    if dns.backend() == 'openresolv':
        dns.clear('openresolv')
    c.require_file_mode(c.SETTINGS, 0o600)
    config = nodes.validate(c.load_json(c.SETTINGS))
    name = c.profile_name(config['selected'])
    from . import installer
    account = installer.proxy_account(False)
    c.require_file_mode(c.AUTH, 0o600)
    c.require_file_mode(c.MIHOMO, 0o640, account.pw_gid)
    c.require_file_mode(c.ACTIVE, 0o600)
    c.require_file_mode(c.GUARD, 0o600)
    installer.validate_auth(c.read_text(c.AUTH, 4096))
    proxy = c.load_json(c.MIHOMO)
    servers = network.dns_list(proxy)
    if proxy != mihomo.build(proxy['proxy-providers'], servers):
        raise c.Error(c.tr('The proxy configuration does not match the managed settings.',
                           'Конфигурация прокси не совпадает с настройками Tunvoy.'))
    profile = profiles.get(name)
    expected = network.rules(config['network'], account.pw_uid, profile.endpoints, servers)
    if c.read_text(c.GUARD) != expected:
        raise c.Error(c.tr('The kill switch does not match the selected profile.',
                           'Правила блокировки трафика вне VPN не соответствуют выбранному профилю.'))
    if c.read_text(c.ACTIVE) != profiles.active_text(profile):
        raise c.Error(c.tr('The active profile does not match the selection. Run tunvoy repair.',
                           'Активный профиль не совпадает с выбранным. Выполните tunvoy repair.'))
    while True:
        status('connecting', name)
        try:
            for node, key in candidates(config.get(nodes.PREFERENCE), expected):
                eventlog.record('attempt')
                try:
                    if not attempt(node, name, expected, key):
                        eventlog.record('failed')
                except c.Error:
                    verify_guard(expected)
                    eventlog.record('failed')
        except (c.Error, OSError):
            pass
        status('disconnected', name)
        eventlog.record('retry')
        time.sleep(15)
