from contextlib import closing
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address, IPv6Address
import hashlib
import json
import pwd
import re
import socket
import struct
import time
import unicodedata
from urllib.parse import urlencode, urlsplit, quote
from . import common as c
from .network import dns_list

PROBE_URLS = ('https://www.gstatic.com/generate_204', 'https://cp.cloudflare.com/generate_204')
PROBE_TIMEOUT_MS = 8000
NODE_TYPES = {
    'http', 'socks5', 'shadowsocks', 'shadowsocksr', 'snell',
    'vmess', 'vless', 'trojan', 'anytls', 'mieru', 'sudoku', 'hysteria', 'hysteria2',
    'tuic', 'shadowquic', 'wireguard', 'easytier', 'tailscale', 'ssh', 'masque',
    'trusttunnel', 'zerotier', 'openvpn', 'gostrelay',
}
RESERVED = {'direct', 'compatible', 'reject', 'reject-drop', 'rejectdrop', 'pass', 'dns', 'rematch', 'global', 'tunvoy'}
PEER_FORMAT = struct.Struct('=iII')
PROVIDER_NAME = re.compile(r'subscription-[1-9][0-9]{0,3}\Z')


def _subscription_host(authority):
    match = re.fullmatch(r'(\[[0-9a-fA-F:.]+\]|[^:\[\]@%]+)(?::([0-9]+))?', authority)
    if not match:
        raise ValueError
    name, port = match.groups()
    if port and not 1 <= int(port) <= 65535:
        raise ValueError
    if name.startswith('['):
        IPv6Address(name[1:-1])
        return
    host = name.removesuffix('.').encode('idna').decode('ascii')
    if not host or len(host) > 253:
        raise ValueError
    if re.fullmatch(r'[0-9.]+', host):
        IPv4Address(host)
        return
    for label in host.split('.'):
        if not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label):
            raise ValueError


def validate_url(url):
    try:
        if (not isinstance(url, str) or not 1 <= len(url) <= 8192 or not url.startswith('https://')
                or not url.isprintable() or any(ch in url for ch in ' #\\"<>^`{|}')
                or re.search(r'%(?![0-9a-fA-F]{2})', url)):
            raise ValueError
        parts = urlsplit(url)
        if not parts.netloc or len(parts.netloc) > 260:
            raise ValueError
        _subscription_host(parts.netloc)
    except (ValueError, TypeError):
        raise c.Error(c.tr(
            'Enter a valid HTTPS subscription URL without embedded credentials.',
            'Введите корректную HTTPS-ссылку на подписку без логина и пароля в адресе.')) from None
    return url


def overrides():
    expr = ['(select(.server == "max.balanced3") | .type) = "reject"']
    for scope in ('', '."xhttp-opts"."download-settings"'):
        reality = f'{scope}."reality-opts"'
        fp = f'{scope}."client-fingerprint"'
        has = f'{reality}."public-key" != null'
        kem = f'{reality}."support-x25519mlkem768"'
        expr.append(f'(select({has} and {kem} == null) | {kem}) = true')
        mismatch = ' and '.join(f'{fp} != "{name}"' for name in ('chrome', 'firefox', 'safari'))
        expr.append(f'(select({has} and {kem} == true and {mismatch}) | {fp}) = "chrome"')
    return expr


def provider(name, url):
    if not isinstance(name, str) or not PROVIDER_NAME.fullmatch(name):
        raise c.Error(c.tr('Invalid subscription name.', 'Некорректное имя подписки.'))
    return {'type': 'http', 'url': validate_url(url), 'path': f'./providers/{name}.yaml',
            'interval': 3600, 'proxy': 'DIRECT', 'size-limit': 8*1024*1024,
            'override': {'additional-prefix': f'[{name.split("-")[-1]}] ', 'override-expr': overrides()}}


def build(providers, dns):
    if not isinstance(providers, dict) or not 1 <= len(providers) <= 32:
        raise c.Error(c.tr('Configure between 1 and 32 HTTPS subscriptions.', 'Добавьте от 1 до 32 HTTPS-подписок.'))
    result = {}
    for name, original in providers.items():
        if not isinstance(original, dict) or original.get('type') != 'http' or not isinstance(name, str) or not PROVIDER_NAME.fullmatch(name):
            raise c.Error(c.tr(
                'Unsupported subscription format. Import an HTTPS subscription in Tunvoy.',
                'Формат подписки не поддерживается. Импортируйте HTTPS-подписку в Tunvoy.'))
        item = provider(name, original.get('url', ''))
        if original.get('proxy', 'DIRECT') not in ('DIRECT', 'Tunvoy'):
            raise c.Error(c.tr(
                'Unsupported subscription update route.',
                'Маршрут обновления подписок не поддерживается.'))
        item['proxy'] = original.get('proxy', 'DIRECT')
        if isinstance(original.get('header'), dict):
            item['header'] = original['header']
        if isinstance(original.get('override'), dict):
            item['override'] = original['override']
        if original.get('path', item['path']) != item['path']:
            raise c.Error(c.tr(
                'Use the default subscription cache paths.',
                'Используйте стандартные пути к кешу подписок.'))
        result[name] = item
    config = {'socks-port': c.PORT, 'allow-lan': False, 'bind-address': '127.0.0.1',
              'ipv6': False, 'mode': 'rule', 'log-level': 'silent', 'unified-delay': False,
              'external-controller-unix': c.SOCKET, 'profile': {'store-selected': False},
              'dns': {'enable': True, 'ipv6': False, 'default-nameserver': dns,
                      'nameserver': dns, 'proxy-server-nameserver': dns},
              'proxy-providers': result,
              'proxy-groups': [{'name': 'Tunvoy', 'type': 'select', 'use': list(result),
                                'exclude-type': 'Direct|Compatible|Reject|RejectDrop|Pass|Dns',
                                'empty-fallback': 'REJECT', 'url': PROBE_URLS[0], 'expected-status': 204}],
              'rules': ['MATCH,Tunvoy']}
    dns_list(config)
    return config


class UnixHTTP(HTTPConnection):
    def __init__(self, timeout):
        super().__init__('localhost', timeout=timeout)

    def connect(self):
        try:
            uid = pwd.getpwnam(c.USER).pw_uid
        except KeyError:
            raise c.Error(c.tr('The proxy account is missing.', 'Учётная запись прокси не найдена.')) from None
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(c.SOCKET)
            credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_FORMAT.size)
            pid, peer, _ = PEER_FORMAT.unpack(credentials)
            if pid <= 1 or uid <= 0 or peer != uid:
                raise c.Error(c.tr(
                    'Unexpected Mihomo controller identity.',
                    'Не удалось подтвердить принадлежность контроллера Mihomo.'))
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def api(path, method='GET', payload=None, timeout=4):
    try:
        with closing(UnixHTTP(timeout)) as conn:
            conn.request(method, path, None if payload is None else json.dumps(payload), {'Content-Type': 'application/json'})
            resp = conn.getresponse()
            if resp.status == 504 and path.startswith('/group/Tunvoy/delay?'):
                return {}
            if resp.status not in (200, 204):
                raise c.Error(c.tr(f'Mihomo API: HTTP {resp.status}', f'API Mihomo: HTTP {resp.status}'))
            if resp.status == 204:
                return {}
            data = resp.read(16*1024*1024 + 1)
            if len(data) > 16*1024*1024:
                raise c.Error(c.tr('Mihomo response is too large.', 'Ответ Mihomo слишком большой.'))
            result = json.loads(data)
            if not isinstance(result, dict):
                raise c.Error(c.tr('Unexpected Mihomo response.', 'Неожиданный ответ Mihomo.'))
            return result
    except (OSError, HTTPException, ValueError, RecursionError) as e:
        raise c.Error(c.tr(f'Mihomo API: {type(e).__name__}', f'API Mihomo: {type(e).__name__}')) from None


def _group(providers):
    return _group_nodes(providers, api('/group/Tunvoy'), api)


def _group_nodes(providers, group, read):
    members = group.get('all')
    if not isinstance(members, list) or not members:
        return {}
    if len(members) > 1024:
        raise c.Error(c.tr('Too many nodes. The limit is 1024.', 'Слишком много узлов. Допускается до 1024.'))
    if any(not isinstance(n, str) or not n.strip() or len(n) > 1024
           or n.strip().casefold() in RESERVED or re.search(r'[\x00-\x1f\x7f-\x9f\ud800-\udfff]', n)
           for n in members):
        return {}
    names = set(members)
    if len(names) != len(members):
        return {}
    info = read('/providers/proxies').get('providers')
    if not isinstance(info, dict):
        return {}
    nodes = {}
    for provider_name in providers:
        provider_info = info.get(provider_name)
        if not provider_info:
            continue
        if not isinstance(provider_info, dict):
            return {}
        proxies = provider_info.get('proxies') or []
        if not isinstance(proxies, list):
            return {}
        for item in proxies:
            if not isinstance(item, dict) or not isinstance(item.get('name'), str):
                return {}
            name = item['name']
            if name not in names:
                continue
            kind = item.get('type')
            if (name in nodes or not isinstance(kind, str) or kind.casefold() not in NODE_TYPES
                    or item.get('provider-name', provider_name) != provider_name):
                return {}
            nodes[name] = (provider_name, kind, item)
    if nodes.keys() != names:
        return {}
    return nodes


def _display_name(node, provider):
    prefix = f'[{provider.split("-")[-1]}] '
    label = unicodedata.normalize('NFKC', node.removeprefix(prefix)).replace('\ufe0f', '')
    if not label.isprintable():
        return c.tr('Name hidden', 'Имя скрыто')
    label = ' '.join(label.split())
    label = re.sub(r' +/ +|: +', ' | ', label)
    if (not label or label.casefold() in RESERVED
            or any(not (ch.isalnum() or ch in ' .,_-+[]()#|*~\u00b7\u2022' or unicodedata.category(ch) in ('So', 'Pd'))
                   for ch in label)
            or re.search(r'[^\W\d_]\.\w|\w\.[^\W\d_]|\d+\.\d+\.\d+|\d{9,}', label)
            or re.search(r'[A-Za-z0-9_]{24,}|[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}', label)
            or re.search(r'[A-Za-z0-9_-]{32,}', label)
            or re.search(r'(?i)\b(?:token|pass(?:word|wd)?|secret|api[-_ ]?key|bearer|auth|uuid)\b', label)):
        return c.tr('Name hidden', 'Имя скрыто')
    return label if len(label) <= 64 else label[:61].rstrip() + '...'


def providers():
    values = c.load_json(c.MIHOMO).get('proxy-providers')
    if (not isinstance(values, dict) or not 1 <= len(values) <= 32
            or not all(isinstance(p, str) and PROVIDER_NAME.fullmatch(p)
                       and isinstance(item, dict) for p, item in values.items())):
        raise c.Error(c.tr('Invalid subscription settings.', 'Некорректные настройки подписок.'))
    return values


def identity(sources, node, info):
    source, kind, _ = info
    url = validate_url(sources[source].get('url'))
    data = json.dumps([source, url, kind.casefold(), node], separators=(',', ':'))
    return hashlib.sha256(data.encode('ascii')).hexdigest()


def _live():
    deadline = time.monotonic() + 1

    def read(path):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise c.Error(c.tr('Proxy selection unavailable.', 'Выбор прокси недоступен.'))
        return api(path, timeout=min(remaining, 0.4))

    try:
        sources = providers()
        group = read('/group/Tunvoy')
        node = group.get('now')
        if not isinstance(node, str) or not node:
            return None
        nodes = _group_nodes(sources, group, read)
        if node not in nodes:
            return None
        current = read('/group/Tunvoy')
        if current.get('now') != node or current.get('all') != group.get('all'):
            return None
        return sources, node, nodes[node]
    except (c.Error, OSError):
        return None


def live_node() -> tuple[str, str] | None:
    current = _live()
    if current:
        _, node, (provider, _, _) = current
        return _display_name(node, provider), provider
    return None


def live_identity():
    current = _live()
    return identity(*current) if current else None


def select_node(node, key=None):
    sources = providers()
    group = _group(sources)
    if node not in group or (key is not None and identity(sources, node, group[node]) != key):
        raise c.Error(c.tr('The selected proxy is no longer available.', 'Выбранный прокси больше недоступен.'))
    api('/proxies/Tunvoy', method='PUT', payload={'name': node})
    current = api('/group/Tunvoy')
    actual = _group_nodes(sources, current, api)
    if current.get('now') != node or node not in actual or actual[node][:2] != group[node][:2]:
        raise c.Error(c.tr('Mihomo did not confirm the requested proxy.', 'Mihomo не подтвердил выбор прокси.'))


def _passed(item, url):
    record = item.get('extra')
    return (isinstance(record, dict) and isinstance(record.get(url), dict)
            and record[url].get('alive') is True)


def wait_group(sources, deadline_seconds=35):
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        try:
            nodes = _group(sources)
        except c.Error:
            nodes = {}
        if nodes:
            return nodes
        time.sleep(1)
    raise c.Error(c.tr(
        'Mihomo could not verify the proxy group. Check the subscriptions, cache and DNS.',
        'Mihomo не смог проверить группу прокси. Проверьте подписки, кеш и DNS.'))


def measure(sources, nodes):
    if not nodes:
        raise c.Error(c.tr('Mihomo has no verified proxy nodes.', 'У Mihomo нет проверенных прокси-узлов.'))
    responded = False
    for url in PROBE_URLS:
        try:
            q = urlencode({'url': url, 'timeout': PROBE_TIMEOUT_MS, 'expected': 204})
            times = api(f'/group/Tunvoy/delay?{q}', timeout=PROBE_TIMEOUT_MS/1000+5)
            responded = True
        except c.Error:
            times = {}
        current = _group(sources)
        if not current:
            raise c.Error(c.tr(
                'Mihomo could not verify the proxy list after testing.',
                'После теста Mihomo не смог проверить список прокси.'))
        result = {name: times[name] for name, info in current.items()
                  if name in nodes and nodes[name][:2] == info[:2] and _passed(info[2], url)
                  and type(times.get(name)) is int and 0 < times[name] < 65535}
        if result:
            return current, result
        nodes = current
    if not responded:
        raise c.Error(c.tr(
            'Mihomo did not return test results. Try again or choose without testing.',
            'Mihomo не вернул результаты. Попробуйте ещё раз или выберите узел без теста.'))
    return nodes, {}


def rank(deadline_seconds=35):
    sources = providers()
    _, result = measure(sources, wait_group(sources, deadline_seconds))
    if not result:
        raise c.Error(c.tr('No nodes passed the HTTP 204 check.', 'Ни один узел не прошёл проверку HTTP 204.'))
    return sorted(result.items(), key=lambda x: x[1])


def refresh(name):
    if not isinstance(name, str) or not PROVIDER_NAME.fullmatch(name):
        raise c.Error(c.tr('Invalid subscription name.', 'Некорректное имя подписки.'))
    api('/providers/proxies/' + quote(name, safe=''), method='PUT', timeout=60)
