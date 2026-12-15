from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
import resource
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit
import zipfile

from . import VERSION, common as c, host, profiles


CHANNEL = (1497904621, 'f7781eb6d9901ecd4c99c9d481705ed3a1bdcc118dde4eb4aef4caeeb126a0fb')
MIHOMO = 'MetaCubeX/mihomo'
API = 'https://api.github.com/repos/'
ASSET_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com',
               'github-releases.githubusercontent.com'}
MIB = 1024 * 1024
PART = r'(?:0|[1-9][0-9]{0,5})'
RELEASE_FILES = frozenset({
    '__main__.py', 'install.py', 'tunvoy', 'build_release.py',
    'SHA256SUMS', '.gitattributes', '.gitignore', 'LICENSE',
})
RELEASE_MEMBER = re.compile(r'(?:tunvoy_core/[a-z_][a-z0-9_]*\.py|[a-zA-Z0-9][a-zA-Z0-9_-]*\.md)')


@dataclass(frozen=True)
class Release:
    product: str
    repo: str
    version: str
    tag: str
    name: str
    url: str
    size: int
    digest: str


def repository(value):
    if not isinstance(value, str) or len(value) > 256 or not value.isascii() or not value.isprintable():
        raise c.Error(c.tr('Invalid GitHub repository.', 'Некорректный адрес репозитория GitHub.'))
    value = value.strip().removeprefix('https://github.com/').removesuffix('/').removesuffix('.git')
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_.-]{1,100}', value):
        raise c.Error(c.tr(
            'GitHub returned an invalid repository name.',
            'GitHub вернул некорректное имя репозитория.'))
    if '..' in value or value.endswith(('.', '.git')) or '--' in value.split('/')[0]:
        raise c.Error(c.tr('Invalid GitHub repository name.', 'Некорректное имя репозитория GitHub.'))
    return value


def version(product, value):
    count = {'Tunvoy': 2, 'Mihomo': 3}[product]
    if not isinstance(value, str) or not re.fullmatch('[.]'.join([PART] * count), value):
        raise c.Error(c.tr('Expected a stable numeric release version.', 'Нужен числовой номер стабильной версии.'))
    return tuple(int(part) for part in value.split('.'))


def local_version(product):
    if product == 'Tunvoy':
        return VERSION
    return '.'.join(map(str, host.version('mihomo', '-v')))


def release_info(product, repo, data):
    if product not in ('Tunvoy', 'Mihomo') or not isinstance(data, dict):
        raise c.Error(c.tr('Invalid release information.', 'Некорректные сведения о выпуске.'))
    if repository(repo) != repo or (product == 'Mihomo' and repo != MIHOMO):
        raise c.Error(c.tr('Unexpected release repository.', 'Указан неожиданный репозиторий выпуска.'))
    tag = data.get('tag_name')
    if not isinstance(tag, str) or data.get('draft') is not False or data.get('prerelease') is not False:
        raise c.Error(c.tr('No stable release found.', 'Стабильная версия не найдена.'))
    value = tag.removeprefix('v')
    version(product, value)
    base = f'https://github.com/{repo}/releases/'
    if data.get('html_url') not in (base + 'tag/' + tag, base + tag):
        raise c.Error(c.tr(
            'The release address does not match the repository.',
            'Адрес выпуска не соответствует репозиторию.'))
    return value, tag


def asset(product, repo, data):
    value, tag = release_info(product, repo, data)
    if product == 'Tunvoy':
        names = {f'tunvoy-{value}.zip'}
        limit = 4 * MIB
    else:
        cpu = {'x86_64': 'amd64-v1', 'aarch64': 'arm64'}.get(platform.machine())
        if not cpu:
            raise c.Error(c.tr(
                'Install Mihomo manually on this architecture.',
                'На этой архитектуре установите Mihomo вручную.'))
        names = {f'mihomo-linux-{cpu}-{v}.rpm' for v in (value, 'v' + value)}
        limit = 64 * MIB
    assets = data.get('assets')
    if not isinstance(assets, list):
        raise c.Error(c.tr('Missing list of release files.', 'Список файлов выпуска отсутствует.'))
    matches = [a for a in assets if isinstance(a, dict) and isinstance(a.get('name'), str) and a['name'] in names]
    if len(matches) != 1:
        raise c.Error(c.tr(
            'No unique installer for this platform. Check the release assets.',
            'Не удалось однозначно выбрать установщик для этой платформы. Проверьте файлы выпуска.'))
    item = matches[0]
    name = item['name']
    url = f'https://github.com/{repo}/releases/download/{tag}/{name}'
    size, digest = item.get('size'), item.get('digest')
    if (item.get('state') != 'uploaded' or item.get('browser_download_url') != url
            or type(size) is not int or not 0 < size <= limit
            or not isinstance(digest, str) or not re.fullmatch('sha256:[0-9a-f]{64}', digest)):
        raise c.Error(c.tr(
            'Missing or invalid GitHub file size, download URL or SHA-256 digest.',
            'Проверьте размер файла, адрес скачивания и контрольную сумму SHA-256 на GitHub.'))
    return Release(product, repo, value, tag, name, url, size, digest[7:])


def validate_url(url, hosts):
    if (not isinstance(url, str) or not 1 <= len(url) <= 8192 or not url.isascii()
            or not url.isprintable() or any(ch in url for ch in (' ', '"', chr(92), '#'))):
        raise c.Error(c.tr('Invalid GitHub download address.', 'Некорректный адрес скачивания с GitHub.'))
    try:
        parts = urlsplit(url)
    except ValueError:
        raise c.Error(c.tr('Invalid GitHub download address.', 'Некорректный адрес скачивания с GitHub.')) from None
    if parts.scheme != 'https' or parts.netloc not in hosts or not parts.path.startswith('/'):
        raise c.Error(c.tr('Unexpected GitHub download host.', 'GitHub указал неожиданный сервер для скачивания.'))


def transfer(url, limit, managed, seconds):
    try:
        account = pwd.getpwnam('nobody')
    except KeyError:
        raise c.Error(c.tr(
            'Downloads need an unprivileged nobody account.',
            'Для скачивания нужна непривилегированная учётная запись nobody.')) from None
    if not account.pw_uid or not account.pw_gid:
        raise c.Error(c.tr(
            'Downloads need an unprivileged nobody account.',
            'Для скачивания нужна непривилегированная учётная запись nobody.'))
    command = [host.executable('curl'), '-q', '-4', '--silent', '--globoff', '--noproxy', '*',
               '--proto', '=https', '--connect-timeout', '8', '--max-time', str(seconds),
               '--max-filesize', str(limit), '--user-agent', 'Tunvoy/' + VERSION,
               '--write-out', '%{stderr}%{response_code} %{redirect_url}']
    if managed:
        command.extend(['--interface', 'if!' + c.TUN])
    command.extend(['--config', '-'])

    def cap_file():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run(command, input=f'url = "{url}"\n'.encode('ascii'),
                                    cwd='/', timeout=seconds + 5, preexec_fn=cap_file,
                                    env={**c.ENV, 'HOME': '/'}, user=account.pw_uid, group=account.pw_gid,
                                    extra_groups=[], stdout=output, stderr=subprocess.PIPE)
        except (OSError, subprocess.SubprocessError):
            raise c.Error(c.tr(
                'GitHub request failed. Check the network and retry.',
                'Запрос к GitHub не удался. Проверьте подключение к сети и повторите попытку.')) from None
        if result.returncode or os.fstat(output.fileno()).st_size > limit:
            raise c.Error(c.tr(
                'GitHub transfer failed or exceeded its limit. Check connectivity and retry.',
                'Ошибка передачи данных с GitHub или превышен лимит. Проверьте подключение и повторите попытку.'))
        output.seek(0)
        code, _, redirect = result.stderr.decode('ascii', 'replace').partition(' ')
        return code, redirect, output.read(limit + 1)


def request(url, limit, managed, verify, *, download=False):
    for attempt in range(3):
        hosts = ASSET_HOSTS if attempt else {'github.com' if download else 'api.github.com'}
        validate_url(url, hosts)
        verify()
        status, redirect, content = transfer(url, limit, managed, 150 if download else 20)
        verify()
        if status == '200' and not redirect and 0 < len(content) <= limit:
            return content
        if download and status in {'301', '302', '303', '307', '308'} and redirect:
            url = redirect
            continue
        if status in ('403', '429'):
            raise c.Error(c.tr(
                'GitHub denied or rate-limited the request. Try again later.',
                'GitHub отклонил запрос или ограничил их частоту. Повторите попытку позже.'))
        if status == '404':
            raise c.Error(c.tr(
                'Repository or published release not found. Check the public GitHub page.',
                'Репозиторий или опубликованный выпуск не найден. Проверьте страницу проекта на GitHub.'))
        raise c.Error(c.tr(
            'Unexpected GitHub response. Check the repository and try again.',
            'Неожиданный ответ GitHub. Проверьте репозиторий и повторите попытку.'))
    raise c.Error(c.tr('Too many redirects from GitHub.', 'Слишком много перенаправлений с GitHub.'))


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError
    return result


def metadata(repo, managed, verify, *, identity=False):
    if identity and type(repo) is int and 0 < repo < 2**63:
        url = f'https://api.github.com/repositories/{repo}'
    else:
        url = API + repository(repo) + ('' if identity else '/releases/latest')
    raw = request(url, 2 * MIB, managed, verify)
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        if not isinstance(data, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise c.Error(c.tr('Invalid GitHub response.', 'Некорректный ответ GitHub.')) from None
    return data


def identify(repo, managed, verify, pinned):
    if (type(repo) is not int or not 0 < repo < 2**63
            or not isinstance(pinned, str) or not re.fullmatch('[0-9a-f]{64}', pinned)):
        raise c.Error(c.tr('Invalid release channel.', 'Некорректный канал обновлений.'))
    data = metadata(repo, managed, verify, identity=True)
    name = data.get('full_name')
    owner = data.get('owner')
    account = owner.get('id') if isinstance(owner, dict) else None
    if (not isinstance(name, str) or repository(name) != name or name.lower() == MIHOMO.lower()
            or data.get('private') is not False or data.get('disabled') is True
            or data.get('archived') is True):
        raise c.Error(c.tr(
            'GitHub did not confirm an active public repository.',
            'GitHub не подтвердил действующий публичный репозиторий.'))
    if (type(data.get('id')) is not int or data['id'] != repo
            or type(account) is not int or not 0 < account < 2**63
            or hashlib.sha256(str(account).encode('ascii')).hexdigest() != pinned):
        raise c.Error(c.tr(
            'Repository identity changed. Installation stopped.',
            'Репозиторий или его владелец изменился. Установка остановлена.'))
    return name, repo


def local_data(release):
    owner = profiles._owner()
    home = profiles._home_for(owner)
    with profiles._directory(home) as folder:
        fd = os.open(release.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
    with os.fdopen(fd, 'rb') as src:
        st = os.fstat(fd)
        if (st.st_uid not in (0, owner.pw_uid) or not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1 or st.st_size != release.size):
            raise c.Error(c.tr(
                'Unexpected installer owner, size or file type.',
                'Владелец, размер или тип файла установщика не совпадает с ожидаемым.'))
        return src.read(release.size + 1)


def validate_zip(raw, expected):
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if not 5 <= len(entries) <= 128 or len(entries) != len(set(archive.namelist())):
                raise ValueError
            files = {}
            for entry in entries:
                name = entry.filename
                if (entry.orig_filename != name or (name not in RELEASE_FILES and not RELEASE_MEMBER.fullmatch(name))
                        or not stat.S_ISREG(entry.external_attr >> 16)
                        or entry.flag_bits & 1 or entry.compress_type != zipfile.ZIP_STORED
                        or not 0 < entry.file_size == entry.compress_size <= MIB):
                    raise ValueError
                files[name] = archive.read(entry)
            manifest = files.pop('SHA256SUMS')
            check = ''.join(f'{hashlib.sha256(files[k]).hexdigest()}  {k}\n' for k in sorted(files))
            if check.encode('ascii') != manifest or 'tunvoy' not in files:
                raise ValueError
            for key in ('__main__.py', 'install.py', 'tunvoy_core/__init__.py'):
                if f"VERSION = '{expected}'".encode() not in files[key].splitlines():
                    raise ValueError
    except (ValueError, KeyError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError):
        raise c.Error(c.tr(
            'Unexpected Tunvoy ZIP contents, version or checksums.',
            'Проверьте содержимое ZIP-архива Tunvoy, версию и контрольные суммы.')) from None


def stage(release, folder, offline, managed, verify):
    raw = local_data(release) if offline else request(release.url, release.size, managed, verify, download=True)
    if len(raw) != release.size or hashlib.sha256(raw).hexdigest() != release.digest:
        raise c.Error(c.tr(
            'Installer size or SHA-256 mismatch. Installation stopped.',
            'Не совпадает размер установщика или контрольная сумма SHA-256. Установка остановлена.'))
    if release.product == 'Tunvoy':
        validate_zip(raw, release.version)
    path = Path(folder) / release.name
    with path.open('xb') as dest:
        os.fchmod(dest.fileno(), 0o600)
        dest.write(raw)
        dest.flush()
        os.fsync(dest.fileno())
    return path
