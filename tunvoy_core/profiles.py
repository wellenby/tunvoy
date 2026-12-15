import base64
from contextlib import contextmanager, ExitStack, suppress
from dataclasses import dataclass, field
import hashlib
import json
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import pwd
import re
import shlex
import signal
import ssl
import stat
import subprocess

from . import common as c

TCP = {'tcp', 'tcp-client', 'tcp4', 'tcp4-client'}
MANAGED = {'dev', 'dev-type', 'auth-user-pass', 'auth-nocache',
           'socks-proxy', 'disable-dco', 'script-security', 'dns-updown',
           'connect-retry', 'connect-retry-max', 'server-poll-timeout',
           'redirect-gateway', 'redirect-private', 'resolv-retry', 'persist-key',
           'persist-tun', 'connect-timeout', 'ping', 'ping-restart', 'verb'}
FLAGS = {'client', 'nobind', 'remote-random', 'pull'}
VALUE = {'cipher': {'AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'},
         'auth': {'SHA256', 'SHA384', 'SHA512', 'SHA1'},
         'remote-cert-tls': {'server'}, 'tls-version-min': {'1.2', '1.3'},
         'key-direction': {'0', '1'}}
NUMERIC = {'tun-mtu': (576, 9000), 'mssfix': (0, 9000),
           'reneg-sec': (0, 86400)}
BLOCKS = {'ca', 'tls-crypt', 'tls-auth', 'tls-crypt-v2'}
PROFILE_LIMIT = 512 * 1024
FOLDER_LIMIT = 128
FOLDER_NAME = 'profiles'
APP_DIRECTORY = 'Tunvoy'
DIRECTORY_FLAGS = os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
CLIENT_KEY_SIZE = 256
WRAPPED_KEY_MIN = CLIENT_KEY_SIZE + 32 + 2
WRAPPED_KEY_MAX = 1024
NON_VPN_RANGES = (IPv4Network('192.0.0.0/24'), IPv4Network('192.88.99.0/24'))
DNS_HOOKS = {
    '/etc/openvpn/update-resolv-conf',
    '/etc/openvpn/scripts/update-systemd-resolved',
    '/etc/openvpn/update-systemd-resolved',
    '/usr/bin/update-systemd-resolved',
    '/usr/libexec/openvpn/dns-updown',
}


@dataclass(frozen=True)
class Profile:
    text: str = field(repr=False)
    endpoints: tuple[tuple[str, int], ...]
    ca_fingerprints: frozenset[bytes] = field(repr=False)


def require_same_ca(candidate, trusted):
    if (not isinstance(candidate, Profile) or not isinstance(trusted, Profile)
            or not trusted.ca_fingerprints or candidate.ca_fingerprints != trusted.ca_fingerprints):
        raise c.Error(c.tr(
            'The profile CA certificates differ from the selected profile. Check the original Proton downloads.',
            'Сертификаты CA не совпадают с сертификатами выбранного профиля. Проверьте исходные файлы Proton VPN.'))


def _ca_fingerprints(ca):
    certificates = set()
    body = None
    try:
        for line in ca.splitlines():
            if not line.strip():
                continue
            if body is None:
                if line != '-----BEGIN CERTIFICATE-----':
                    raise ValueError
                body = []
            elif line == '-----END CERTIFICATE-----':
                encoded = ''.join(body).encode('ascii')
                der = base64.b64decode(encoded, validate=True)
                if not der or base64.b64encode(der) != encoded:
                    raise ValueError
                certificates.add(der)
                body = None
            else:
                body.append(line.strip())
        if body is not None or not certificates:
            raise ValueError
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=ca)
        if not certificates.issubset(ctx.get_ca_certs(binary_form=True)):
            raise ValueError
    except (ValueError, ssl.SSLError):
        raise c.Error(c.tr(
            'The CA block must contain only valid PEM-encoded CA certificates.',
            'В блоке ca допустимы только действительные CA-сертификаты в формате PEM.')) from None
    return frozenset(hashlib.sha256(der).digest() for der in certificates)


def validate_client_key(key):
    lines = key.strip().splitlines()
    if (len(lines) < 3 or lines[0] != '-----BEGIN OpenVPN tls-crypt-v2 client key-----'
            or lines[-1] != '-----END OpenVPN tls-crypt-v2 client key-----'):
        raise c.Error(c.tr('Invalid tls-crypt-v2 client key.', 'Некорректный клиентский ключ tls-crypt-v2.'))
    payload = ''.join(line.strip() for line in lines[1:-1])
    try:
        decoded = base64.b64decode(payload, validate=True)
    except ValueError:
        raise c.Error(c.tr(
            'Invalid tls-crypt-v2 client key encoding.',
            'Некорректная кодировка клиентского ключа tls-crypt-v2.')) from None
    wrapped_size = len(decoded) - CLIENT_KEY_SIZE
    if (not WRAPPED_KEY_MIN <= wrapped_size <= WRAPPED_KEY_MAX
            or int.from_bytes(decoded[-2:], 'big') != wrapped_size):
        raise c.Error(c.tr(
            'Invalid tls-crypt-v2 wrapped key length.',
            'Некорректная длина зашифрованной части ключа tls-crypt-v2.'))


def validate_blocks(text):
    ca = text.split('<ca>\n', 1)[1].split('</ca>', 1)[0]
    fingerprints = _ca_fingerprints(ca)
    if '<tls-crypt-v2>' in text:
        key = text.split('<tls-crypt-v2>\n', 1)[1].split('</tls-crypt-v2>', 1)[0]
        validate_client_key(key)
    else:
        tag = 'tls-auth' if '<tls-auth>' in text else 'tls-crypt'
        key = text.split(f'<{tag}>\n', 1)[1].split(f'</{tag}>', 1)[0]
        lines = [line.strip() for line in key.splitlines()
                 if line.strip() and not line.lstrip().startswith(('#', ';'))]
        if (len(lines) < 3 or lines[0] != '-----BEGIN OpenVPN Static key V1-----'
                or lines[-1] != '-----END OpenVPN Static key V1-----'
                or not re.fullmatch(r'[0-9a-fA-F]{512}', ''.join(lines[1:-1]))):
            raise c.Error(c.tr('Invalid static TLS key.', 'Некорректный статический ключ TLS.'))
    return fingerprints


def allowed_directive(name, values):
    if name in FLAGS:
        return not values
    if name in VALUE:
        return len(values) == 1 and values[0] in VALUE[name]
    if name in NUMERIC:
        lower, upper = NUMERIC[name]
        return (len(values) == 1 and re.fullmatch(r'[0-9]{1,6}', values[0]) is not None
                and lower <= int(values[0]) <= upper)
    if name == 'setenv':
        return values == ['CLIENT_CERT', '0']
    if name == 'data-ciphers':
        return len(values) == 1 and len(values[0]) <= 127 and set(values[0].split(':')) <= VALUE['cipher']
    if name == 'verify-x509-name':
        return (len(values) in (1, 2) and re.fullmatch(r'[A-Za-z0-9._*-]{1,253}', values[0]) is not None
                and (len(values) == 1 or values[1] in {'name', 'name-prefix', 'subject'}))
    return False


def parse(text):
    if (not isinstance(text, str) or len(text) > PROFILE_LIMIT
            or len(text.encode('utf-8', errors='replace')) > PROFILE_LIMIT
            or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]', text)):
        raise c.Error(c.tr(
            'The profile exceeds 512 KiB or contains control characters.',
            'Профиль больше 512 КиБ или содержит управляющие символы.'))
    out, endpoints, blocks = [], [], set()
    global_tcp = implicit_protocol = False
    inline = None
    content = False
    seen = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if inline:
            if line == f'</{inline}>':
                if not content:
                    raise c.Error(c.tr('Empty inline block.', 'Пустой встроенный блок.'))
                content = False
                out.append(line)
                inline = None
            elif '<' in line or '>' in line:
                raise c.Error(c.tr('Invalid inline block.', 'Некорректный встроенный блок.'))
            else:
                if len(raw.encode('utf-8')) > 240:
                    raise c.Error(c.tr(
                        'Inline data exceeds 240 bytes per line.',
                        'Строка во встроенном блоке превышает 240 байт.'))
                content |= bool(line and not line.startswith(('#', ';')))
                out.append(raw)
            continue
        if not line or line.startswith(('#', ';')):
            continue
        if len(line) > 4096:
            raise c.Error(c.tr(f'Line {number} is too long.', f'Строка {number} слишком длинная.'))
        if line.startswith('<'):
            tag = line[1:-1] if line.endswith('>') else ''
            if tag not in BLOCKS or tag in blocks:
                raise c.Error(c.tr(
                    'Unsupported or duplicate inline block.',
                    'Встроенный блок не поддерживается или указан дважды.'))
            blocks.add(tag)
            inline = tag
            out.append(f'<{tag}>')
            continue
        try:
            parts = shlex.split(line, comments=True)
        except ValueError:
            raise c.Error(c.tr(
                f'Invalid quoting on line {number}.',
                f'Проверьте кавычки в строке {number}.')) from None
        if not parts:
            continue
        d, *v = parts
        if d.startswith('--'):
            d = d[2:]
        if d == 'proto':
            if len(v) != 1 or v[0] not in TCP:
                raise c.Error(c.tr('Choose a Proton IPv4 TCP profile.', 'Выберите профиль Proton VPN с IPv4 и TCP.'))
            global_tcp = True
            continue
        if d == 'remote':
            if len(v) not in (2, 3) or (len(v) == 3 and v[2] not in TCP):
                raise c.Error(c.tr(
                    'A remote entry requires an IPv4 address, a port and an optional TCP protocol.',
                    'Для remote укажите IPv4-адрес и порт. При необходимости добавьте протокол TCP.'))
            try:
                if not re.fullmatch(r'[0-9]{1,5}', v[1]):
                    raise ValueError
                addr = IPv4Address(v[0])
                port = int(v[1])
                if (not addr.is_global or addr.is_multicast or any(addr in subnet for subnet in NON_VPN_RANGES)
                        or not 1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                raise c.Error(c.tr(
                    'Use a public IPv4 address and a port from 1 to 65535 for each remote.',
                    'В каждой строке remote укажите публичный IPv4-адрес и порт от 1 до 65535.')) from None
            pair = (str(addr), port)
            if pair not in endpoints:
                endpoints.append(pair)
                out.append(f'remote {addr} {port}')
            if len(endpoints) > 512:
                raise c.Error(c.tr(
                    'A profile can contain up to 512 distinct endpoints.',
                    'В профиле допустимо до 512 уникальных пар адреса и порта.'))
            if len(v) == 2:
                implicit_protocol = True
            continue
        if d in {'up', 'down'} and len(v) == 1 and v[0] in DNS_HOOKS:
            continue
        if d in {'down-pre', 'up-restart'} and not v:
            continue
        if d in MANAGED:
            continue
        if d in seen:
            raise c.Error(c.tr(f'Duplicate directive on line {number}.', f'Повторная директива в строке {number}.'))
        if not allowed_directive(d, v):
            raise c.Error(c.tr(
                f'Unsupported directive or value on line {number}. Use the original Proton TCP profile.',
                f'В строке {number} указана неподдерживаемая директива или значение. Используйте исходный TCP-профиль Proton VPN.'))
        seen.add(d)
        normalized = ' '.join([d, *v])
        if len(normalized) > 240:
            raise c.Error(c.tr(
                'An OpenVPN directive exceeds 240 characters.',
                'Директива OpenVPN превышает 240 символов.'))
        out.append(normalized)
    if inline or not endpoints or 'ca' not in blocks or not {'client', 'remote-cert-tls'} <= seen:
        raise c.Error(c.tr(
            'Check client, remote, CA, remote-cert-tls server and all closing tags.',
            'Проверьте client, remote, блок ca, remote-cert-tls server и все закрывающие теги.'))
    if implicit_protocol and not global_tcp:
        raise c.Error(c.tr(
            'Specify TCP globally or for every remote entry.',
            'Укажите TCP для всего профиля или в каждой строке remote.'))
    if len(blocks & {'tls-crypt', 'tls-auth', 'tls-crypt-v2'}) != 1:
        raise c.Error(c.tr(
            'The profile must include exactly one inline TLS key.',
            'В профиле должен быть ровно один встроенный ключ TLS.'))
    out.append('proto tcp4-client')
    normalized = '\n'.join(out) + '\n'
    if len(normalized.encode('utf-8')) > PROFILE_LIMIT:
        raise c.Error(c.tr(
            'The normalized profile exceeds 512 KiB.',
            'После обработки размер профиля превышает 512 КиБ.'))
    return Profile(normalized, tuple(endpoints), validate_blocks(normalized))


def active_text(profile):
    return profile.text + f'''dev {c.TUN}
dev-type tun
disable-dco
socks-proxy 127.0.0.1 {c.PORT}
auth-user-pass {c.AUTH}
auth-nocache
connect-retry 1 2
connect-retry-max 1
server-poll-timeout 8
resolv-retry 5
redirect-gateway def1 local
pull-filter ignore "route "
pull-filter ignore "route-metric"
pull-filter ignore "block-ipv6"
pull-filter ignore "block-outside-dns"
pull-filter ignore "redirect-gateway"
pull-filter ignore "redirect-private"
pull-filter ignore "route-ipv6"
pull-filter ignore "ifconfig-ipv6"
script-security 2
up "{c.BIN} _dns"
down "{c.BIN} _dns"
down-pre
up-restart
verb 3
'''


def get(name):
    return parse(c.read_text(c.PROFILES / c.profile_name(name), PROFILE_LIMIT))


def names():
    if not c.PROFILES.is_dir():
        return []
    return sorted(p.name for p in c.PROFILES.iterdir()
                  if c.NAME.fullmatch(p.name) and not p.is_symlink() and p.is_file())


def _owner():
    raw = os.environ.get('SUDO_UID', str(os.getuid()))
    if not re.fullmatch('[0-9]{1,10}', raw) or int(raw) >= 2**32 - 1:
        raise c.Error(c.tr(
            'Invalid sudo user ID. Reopen Tunvoy with sudo.',
            'Некорректный идентификатор пользователя sudo. Снова запустите Tunvoy через sudo.'))
    try:
        return pwd.getpwuid(int(raw))
    except (KeyError, OverflowError):
        raise c.Error(c.tr(
            'Cannot find the account that started Tunvoy.',
            'Не удалось определить пользователя, запустившего Tunvoy.')) from None


def _home_for(owner):
    home = Path(owner.pw_dir)
    if home.anchor != '/' or not home.name or '..' in home.parts or not str(home).isprintable():
        raise c.Error(c.tr(
            'The user account needs an absolute home directory.',
            'Для учётной записи нужен абсолютный путь к домашней папке.'))
    return home


def _folder_for(owner):
    return _home_for(owner) / APP_DIRECTORY / FOLDER_NAME


def default_folder():
    return _folder_for(_owner())


@contextmanager
def _directory(path):
    if path.anchor != '/' or '..' in path.parts or not path.name or not str(path).isprintable():
        raise c.Error(c.tr(
            'Enter an absolute folder path without parent references.',
            'Укажите абсолютный путь к папке без переходов через «..».'))
    fd = os.open('/', os.O_PATH | DIRECTORY_FLAGS)
    try:
        for component in path.parts[1:]:
            child = os.open(component, os.O_PATH | DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _create_folder(home, owner, name=FOLDER_NAME):
    if owner.pw_uid == os.geteuid():
        os.mkdir(name, 0o700, dir_fd=home)
        return
    try:
        subprocess.run(
            ['/usr/bin/python3', '-I', '-B', '-S', '-c',
             'import os, sys\nos.mkdir(sys.argv[1], 0o700, dir_fd=int(sys.argv[2]))',
             name, str(home)],
            pass_fds=(home,), user=owner.pw_uid, group=owner.pw_gid, extra_groups=(),
            umask=0o077, cwd='/', env=c.ENV, check=True, timeout=10,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.SubprocessError:
        raise c.Error(c.tr(
            'Could not create the profile folder as the original user. Check home directory permissions.',
            'Не удалось создать папку профилей от имени пользователя. Проверьте права доступа к домашней папке.')) from None


@contextmanager
def _target(owner, *, create=False):
    with _directory(_home_for(owner)) as home, ExitStack() as opened:
        folder = home
        for name in (APP_DIRECTORY, FOLDER_NAME):
            info = os.fstat(folder)
            if info.st_uid != owner.pw_uid or info.st_mode & 0o022:
                raise c.Error(c.tr(
                    'Check the home and Tunvoy directory owners and remove group or public write access.',
                    'Проверьте владельца домашней папки и папки Tunvoy. Запретите запись для группы и остальных пользователей.'))
            try:
                child = os.open(name, os.O_PATH | DIRECTORY_FLAGS, dir_fd=folder)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                _create_folder(folder, owner, name)
                child = os.open(name, os.O_PATH | DIRECTORY_FLAGS, dir_fd=folder)
            opened.callback(os.close, child)
            info = os.fstat(child)
            if info.st_uid != owner.pw_uid or info.st_mode & 0o022 or info.st_mode & 0o700 != 0o700:
                raise c.Error(c.tr(
                    'Use real folders owned by your account. Check permissions on ~/Tunvoy and ~/Tunvoy/profiles.',
                    'Используйте собственные папки без символьных ссылок. Проверьте права на ~/Tunvoy и ~/Tunvoy/profiles.'))
            folder = child
        yield folder


def ensure_folder():
    owner = _owner()
    try:
        with _target(owner, create=True):
            return _folder_for(owner)
    except OSError:
        raise c.Error(c.tr(
            'Cannot access the profile folder. Check the home directory, permissions and symbolic links.',
            'Не удалось открыть папку профилей. Проверьте домашнюю папку, права доступа и символьные ссылки.')) from None


def import_name(filename):
    if not isinstance(filename, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_. ()-]*\.ovpn', filename, re.I | re.ASCII):
        raise c.Error(c.tr(
            'Use .ovpn filenames starting with a letter or digit. Use ASCII letters, numbers, spaces, parentheses, dots, underscores or hyphens.',
            'Имя файла .ovpn должно начинаться с латинской буквы или цифры. Допустимы также пробелы, круглые скобки, точки, дефисы и знаки подчёркивания.'))
    stem = filename[:-5]
    if any(char in stem for char in ' ()'):
        stem = re.sub(r'[ ()-]+', '-', stem.lower()).rstrip('-')
    if len(stem) > 96:
        raise c.Error(c.tr(
            'Shorten the profile filename to 96 characters before the .ovpn extension.',
            'Сократите имя файла до 96 символов без учёта расширения .ovpn.'))
    return c.profile_name(stem + '.ovpn')


def _read_entry(directory, filename, *, raw=False):
    fd = os.open(filename, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise c.Error(c.tr(
                'Use a regular file without symbolic links or extra hard links.',
                'Нужен обычный файл без символьных и дополнительных жёстких ссылок.'))
        if info.st_mode & 0o022:
            folder = os.fstat(directory)
            if (info.st_mode & 0o002 or folder.st_mode & 0o777 != 0o700
                    or folder.st_uid != info.st_uid or info.st_uid != _owner().pw_uid):
                raise c.Error(c.tr(
                    'Remove group and public write access with chmod 600 on the original file.',
                    'Ограничьте доступ к исходному файлу командой chmod 600.'))
        if info.st_size > PROFILE_LIMIT:
            raise c.Error(c.tr(
                'Each profile must be at most 512 KiB.',
                'Размер каждого профиля не должен превышать 512 КиБ.'))
        with open(f'/proc/self/fd/{fd}', 'rb') as stream:
            data = stream.read(PROFILE_LIMIT + 1)
        if os.fstat(fd).st_ctime_ns != info.st_ctime_ns or len(data) != info.st_size:
            raise c.Error(c.tr(
                'The profile changed during import. Wait for the copy to finish and try again.',
                'Профиль изменился во время импорта. Дождитесь окончания копирования и повторите попытку.'))
    finally:
        os.close(fd)
    try:
        profile = parse(data.decode('utf-8-sig'))
        return (profile, data) if raw else profile
    except UnicodeError:
        raise c.Error(c.tr(
            'Expected a UTF-8 OpenVPN profile.',
            'Нужен профиль OpenVPN в кодировке UTF-8.')) from None


def _scan(directory, *, raw=False):
    batch = {}
    seen = set()
    info = os.fstat(directory)
    if info.st_mode & 0o022:
        raise c.Error(c.tr(
            'Remove group and public write access with chmod 700 on the profile folder.',
            'Ограничьте доступ к папке профилей командой chmod 700.'))
    scan = os.open('.', os.O_RDONLY | DIRECTORY_FLAGS, dir_fd=directory)
    try:
        with os.scandir(scan) as entries:
            for entry in entries:
                if not entry.name.lower().endswith('.ovpn'):
                    continue
                if len(batch) >= FOLDER_LIMIT:
                    raise c.Error(c.tr(
                        'Import up to 128 profiles at a time.',
                        'За один раз можно импортировать до 128 профилей.'))
                name = import_name(entry.name)
                if name.casefold() in seen:
                    raise c.Error(c.tr(
                        f'Two filenames resolve to {name}. Rename one and try again.',
                        f'Два файла получат имя {name}. Переименуйте один из них и повторите попытку.'))
                seen.add(name.casefold())
                batch[name] = entry.name
    finally:
        os.close(scan)
    result = {}
    first = None
    for name in sorted(batch, key=str.casefold):
        try:
            if raw:
                profile, data = _read_entry(directory, batch[name], raw=True)
                result[name] = (profile, data, batch[name])
            else:
                profile = result[name] = _read_entry(directory, batch[name])
            if first is not None:
                require_same_ca(profile, first)
            first = profile
        except c.Error as error:
            raise c.Error(f'{name}: {error}') from None
    if os.fstat(directory).st_ctime_ns != info.st_ctime_ns:
        raise c.Error(c.tr(
            'The profile folder changed during import. Wait for the copy to finish and try again.',
            'Папка профилей изменилась во время импорта. Дождитесь окончания копирования и повторите попытку.'))
    return result


def _worker(output, owner, operation):
    code = 1
    try:
        os.closerange(3, output)
        os.closerange(output + 1, os.sysconf('SC_OPEN_MAX'))
        os.chdir('/')
        os.umask(0o077)
        os.setgroups([])
        os.setresgid(owner.pw_gid, owner.pw_gid, owner.pw_gid)
        os.setresuid(owner.pw_uid, owner.pw_uid, owner.pw_uid)
        if os.getresuid() != (owner.pw_uid,) * 3 or os.getresgid() != (owner.pw_gid,) * 3:
            raise OSError
        with os.fdopen(output, 'wb') as stream:
            try:
                for row in operation():
                    stream.write(json.dumps(row, ensure_ascii=False).encode('utf-8') + b'\n')
                code = 0
            except c.Error as error:
                stream.write(json.dumps(str(error)).encode('utf-8') + b'\n')
                code = 2
    except BaseException:
        code = 1
    finally:
        os._exit(code)


def _as_owner(owner, operation):
    if owner.pw_uid == os.geteuid():
        return list(operation())
    if os.geteuid() != 0 or not owner.pw_uid:
        raise c.Error(c.tr(
            'Run from the original user account.',
            'Запустите Tunvoy от имени исходного пользователя.'))
    read, write = os.pipe2(os.O_CLOEXEC)
    with os.fdopen(read, 'rb') as stream:
        try:
            pid = os.fork()
            if pid == 0:
                _worker(write, owner, operation)
        finally:
            os.close(write)
        rows = []
        try:
            while True:
                line = stream.readline(2 * PROFILE_LIMIT + 512)
                if not line:
                    break
                if len(rows) > FOLDER_LIMIT or not line.endswith(b'\n'):
                    raise c.Error(c.tr(
                        'Invalid profile helper response.',
                        'Не удалось проверить ответ модуля чтения профилей.'))
                rows.append(json.loads(line))
        except BaseException:
            with suppress(ProcessLookupError):
                os.kill(pid, signal.SIGINT)
            raise
        finally:
            status = os.waitpid(pid, 0)[1]
    if status == 0 and len(rows) <= FOLDER_LIMIT:
        return rows
    if os.waitstatus_to_exitcode(status) == 2 and rows and isinstance(rows[-1], str):
        raise c.Error(c.label(rows[-1]))
    raise c.Error(c.tr(
        'Cannot access profiles as the original user. Check paths, permissions and symbolic links.',
        'Не удалось открыть профили от имени пользователя. Проверьте пути, права доступа и символьные ссылки.'))


def read_folder(path):
    def read():
        with _directory(Path(path)) as directory:
            return _scan(directory)

    try:
        owner = _owner()
        if owner.pw_uid == os.geteuid():
            return read()
        rows = _as_owner(owner, lambda: ((name, item.text) for name, item in read().items()))
        result = {}
        seen = set()
        for key, text in rows:
            name = c.profile_name(key)
            if name.casefold() in seen:
                raise c.Error(c.tr(
                    'Duplicate profile from the profile reader.',
                    'При чтении обнаружен повторяющийся профиль.'))
            seen.add(name.casefold())
            item = parse(text)
            if result:
                require_same_ca(item, next(iter(result.values())))
            result[name] = item
        return result
    except (OSError, TypeError, ValueError, RecursionError):
        raise c.Error(c.tr(
            'Cannot read the profile folder. Check the path, permissions and symbolic links.',
            'Не удалось прочитать папку профилей. Проверьте путь, права доступа и символьные ссылки.')) from None


@dataclass(frozen=True)
class CopyPlan:
    source: Path
    target: Path
    add: tuple[str, ...]
    same: tuple[str, ...]
    _digest: str = field(repr=False)


def _source_path(text, owner):
    if not isinstance(text, str) or not text.isprintable() or not text.strip():
        raise c.Error(c.tr(
            'Enter an absolute path or a path starting with ~/.',
            'Укажите полный путь к папке или начните его с ~/'))
    if text == '~' or text.startswith('~/'):
        text = str(_home_for(owner)) + text[1:]
    path = Path(text)
    if path.anchor != '/' or not path.name or '..' in path.parts:
        raise c.Error(c.tr(
            'Use an absolute folder path or ~/ without parent references.',
            'Укажите абсолютный путь или путь от ~/ без переходов через «..».'))
    return path


def _signature(directory, entries):
    if directory is None:
        return None
    info = os.fstat(directory)
    return [info.st_dev, info.st_ino, [[name, original, hashlib.sha256(raw).hexdigest()]
                                      for name, (_, raw, original) in entries.items()]]


def _review_copy(owner, source):
    with _directory(source) as folder, _target(owner) as target:
        incoming = _scan(folder, raw=True)
        if not incoming:
            raise c.Error(c.tr(
                'No .ovpn files were found in the selected folder.',
                'В выбранной папке нет файлов .ovpn.'))
        present = {} if target is None else _scan(target, raw=True)
        if present:
            require_same_ca(next(iter(incoming.values()))[0], next(iter(present.values()))[0])
        existing = {key.casefold(): item for key, (item, _, _) in present.items()}
        add, same = [], []
        for key, (profile, _, _) in incoming.items():
            other = existing.get(key.casefold())
            if other is None:
                add.append(key)
            elif profile == other:
                same.append(key)
            else:
                raise c.Error(c.tr(
                    f'{key} conflicts with a different profile in the destination. Rename one and try again.',
                    f'В целевой папке уже есть другой профиль с именем {key}. Переименуйте один из них и повторите попытку.'))
        if len(present) + len(add) > FOLDER_LIMIT:
            raise c.Error(c.tr(
                'The destination would contain more than 128 profiles.',
                'После копирования в папке будет больше 128 профилей.'))
        snapshot = [_signature(folder, incoming), _signature(target, present)]
        digest = hashlib.sha256(json.dumps(snapshot).encode()).hexdigest()
        plan = CopyPlan(source, _folder_for(owner), tuple(add), tuple(same), digest)
        return plan, snapshot, incoming, present


def copy_plan(text):
    owner = _owner()
    source = _source_path(text, owner)

    def review():
        plan = _review_copy(owner, source)[0]
        return [(plan.add, plan.same, plan._digest)]

    try:
        (row,) = _as_owner(owner, review)
        add, same, digest = row
        return CopyPlan(source, _folder_for(owner), tuple(c.profile_name(k) for k in add),
                        tuple(c.profile_name(k) for k in same), digest)
    except (OSError, TypeError, ValueError, RecursionError):
        raise c.Error(c.tr(
            'Cannot inspect the folders. Check access, ownership and symbolic links.',
            'Не удалось проверить папки. Проверьте владельца, права доступа и символьные ссылки.')) from None


def _publish(directory, key, data, staged):
    fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory)
    staged[key] = fd
    with os.fdopen(fd, 'wb', closefd=False) as stream:
        os.fchmod(fd, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(fd)
    os.link(f'/proc/self/fd/{fd}', key, dst_dir_fd=directory, follow_symlinks=True)


def _commit_copy(owner, expected):
    reviewed, snapshot, incoming, present = _review_copy(owner, expected.source)
    if expected != reviewed:
        raise c.Error(c.tr(
            'The source or destination changed. Review the copy again.',
            'Исходная или целевая папка изменилась. Ещё раз проверьте список файлов.'))
    if not expected.add:
        return []
    with _target(owner, create=True) as directory:
        current = _scan(directory, raw=True)
        if (current or snapshot[1] is not None) and _signature(directory, current) != snapshot[1]:
            raise c.Error(c.tr(
                'The destination changed. Review the copy again.',
                'Целевая папка изменилась. Ещё раз проверьте список файлов.'))
        staged = {}
        sync = os.open('.', os.O_RDONLY | DIRECTORY_FLAGS, dir_fd=directory)
        try:
            for key in expected.add:
                _publish(directory, key, incoming[key][1], staged)
            os.fsync(sync)
            with _target(owner) as target, _directory(expected.source) as source:
                if (target is None or not os.path.samestat(os.fstat(directory), os.fstat(target))
                        or _signature(source, _scan(source, raw=True)) != snapshot[0]):
                    raise c.Error(c.tr(
                        'A profile folder changed during the copy. Review the files and retry.',
                        'Одна из папок изменилась во время копирования. Проверьте файлы и повторите попытку.'))
                final = _scan(target, raw=True)
                if (set(final) != set(present).union(staged)
                        or any(final[key] != value for key, value in present.items())
                        or any(final[key][1:] != (incoming[key][1], key) for key in staged)):
                    raise c.Error(c.tr(
                        'The destination changed during the copy. Review the files and retry.',
                        'Целевая папка изменилась во время копирования. Проверьте файлы и повторите попытку.'))
        except BaseException:
            for key, fd in staged.items():
                with suppress(OSError):
                    info = os.stat(key, dir_fd=directory, follow_symlinks=False)
                    if os.path.samestat(os.fstat(fd), info):
                        os.unlink(key, dir_fd=directory)
            with suppress(OSError):
                os.fsync(sync)
            raise
        finally:
            os.close(sync)
            for fd in staged.values():
                os.close(fd)
    return []


def copy_from(plan):
    owner = _owner()
    if (not isinstance(plan, CopyPlan) or plan.target != _folder_for(owner)
            or not isinstance(plan.source, Path) or _source_path(str(plan.source), owner) != plan.source):
        raise c.Error(c.tr('Invalid profile copy plan.', 'Некорректный список профилей для копирования.'))
    try:
        _as_owner(owner, lambda: _commit_copy(owner, plan))
    except (OSError, TypeError, ValueError, RecursionError):
        raise c.Error(c.tr(
            'Copy failed. Check permissions, free space and filesystem support for private temporary files.',
            'Не удалось скопировать файлы. Проверьте права доступа, свободное место и поддержку безымянных временных файлов.')) from None
    return plan.target
