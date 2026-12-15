import os
import re
import shutil
import sys
from pathlib import Path
from . import common as c


def which(name):
    return shutil.which(name, path=c.ENV['PATH'])


def executable(name):
    path = which(name)
    if not path or not re.fullmatch(r'/(?:usr/(?:local/)?)?s?bin/' + re.escape(name), path):
        raise c.Error(c.tr(f'Install {name} in a system executable directory.',
                           f'Установите {name} в системный каталог исполняемых файлов.'))
    candidate = Path(path)
    resolved = candidate.resolve(strict=True)
    for item in dict.fromkeys((resolved, *candidate.parents, *resolved.parents)):
        st = item.stat()
        if st.st_uid or st.st_mode & 0o022:
            raise c.Error(c.tr(f'Unsafe executable path for {name}.',
                               f'Небезопасный путь к исполняемому файлу {name}.'))
    if not resolved.is_file():
        raise c.Error(c.tr(f'The executable for {name} must be a regular file.',
                           f'Исполняемый файл {name} должен быть обычным файлом.'))
    return path


def distro():
    try:
        from platform import freedesktop_os_release
        return freedesktop_os_release()['ID']
    except (OSError, KeyError):
        return 'unknown'


def required():
    base = ['openvpn', 'nft', 'curl', 'ip', 'useradd', 'mihomo']
    if c.OPENRC:
        return base + ['rc-service', 'rc-update', 'openrc-run', 'supervise-daemon', 'checkpath']
    return base + ['systemctl', 'systemd-analyze']


def package_command(missing, os_id):
    families = [
        (('fedora', 'rhel', 'centos', 'rocky', 'almalinux'), ('dnf', 'install'), 'iproute', 'shadow-utils'),
        (('debian', 'ubuntu', 'linuxmint', 'pop', 'raspbian'), ('apt-get', '--no-remove', 'install'), 'iproute2', 'passwd'),
        (('arch', 'manjaro', 'endeavouros'), ('pacman', '-S', '--needed'), 'iproute2', 'shadow'),
        (('opensuse-leap', 'opensuse-tumbleweed', 'sles'), ('zypper', 'install'), 'iproute2', 'shadow'),
        (('alpine',), ('apk', 'add', '--interactive'), 'iproute2', 'shadow'),
    ]
    for names, command, ip_pkg, shadow in families:
        if os_id in names:
            packages = {'openvpn': 'openvpn', 'nft': 'nftables', 'curl': 'curl',
                        'ip': ip_pkg, 'useradd': shadow}
            result = sorted({packages[x] for x in missing if x in packages})
            return [*command, *result] if result else []
    return []


def missing_tools():
    missing = [exe for exe in required() if not which(exe)]
    if 'ip' not in missing and 'iproute2' not in c.run(executable('ip'), '-V', check=False).stdout:
        missing.append('ip')
    return missing


def version(name, option):
    result = c.run(executable(name), option, timeout=10, check=False)
    if result.returncode and not (name == 'openvpn' and result.returncode == 1
                                  and result.stdout.startswith('OpenVPN ')):
        raise c.Error(c.tr(f'Cannot run {name}. Check the package version and CPU architecture.',
                           f'Не удалось запустить {name}. Проверьте версию пакета и архитектуру процессора.'))
    match = re.search(r'(?<![0-9])(\d+)\.(\d+)\.(\d+)', result.stdout)
    if not match:
        raise c.Error(c.tr(f'Cannot identify the {name} version. Check the package and CPU architecture.',
                           f'Не удалось определить версию {name}. Проверьте пакет и архитектуру процессора.'))
    return tuple(map(int, match.groups()))


def tools(install_missing=False):
    from . import dns
    if not sys.platform.startswith('linux') or not Path('/usr/bin/python3').is_file():
        raise c.Error(c.tr('Linux with /usr/bin/python3 is required.', 'Требуется Linux с /usr/bin/python3.'))
    if not c.OPENRC and not Path('/run/systemd/system').is_dir():
        raise c.Error(c.tr('Start systemd or OpenRC to manage the services.',
                           'Запустите systemd или OpenRC для управления службами.'))
    missing = missing_tools()
    command = package_command(missing, distro())
    if command and install_missing:
        if not sys.stdin.isatty():
            raise c.Error(c.tr('Installing dependencies requires an interactive terminal.',
                               'Для установки зависимостей требуется интерактивный терминал.'))
        print(c.tr('Installing packages with', 'Установка пакетов командой'), ' '.join(command), flush=True)
        c.run(executable(command[0]), *command[1:], timeout=900, capture=False)
        return tools()
    if missing:
        msg = c.tr('Missing or incompatible tools: ', 'Отсутствуют или несовместимы утилиты: ') + ', '.join(missing)
        if command:
            msg += c.tr('. Suggested command: ', '. Рекомендуемая команда: ') + ' '.join(command)
        if 'mihomo' in missing:
            msg += c.tr('. Install a verified build of Mihomo for your CPU architecture.',
                        '. Установите проверенную сборку Mihomo для вашей архитектуры процессора.')
        raise c.Error(msg)
    for name in required():
        executable(name)
    c.run('/usr/bin/python3', '-I', '-c', 'import sys; sys.exit(sys.version_info < (3,10))')
    vpn = version('openvpn', '--version')
    if vpn[:2] not in {(2, 6), (2, 7)}:
        raise c.Error(c.tr('Use OpenVPN 2.6.x or 2.7.x.', 'Используйте OpenVPN 2.6.x или 2.7.x.'))
    if vpn < ((2, 7, 10) if vpn[1] == 7 else (2, 6, 23)):
        print(c.tr('[WARN] Check for OpenVPN security updates and backported fixes from your distribution.',
                   '[WARN] Проверьте, доступны ли в вашем дистрибутиве обновления безопасности и исправления для вашей версии OpenVPN.'))
    if version('mihomo', '-v') < (1, 19, 34):
        raise c.Error(c.tr('Mihomo 1.19.34 or later is required.', 'Требуется Mihomo 1.19.34 или новее.'))
    if 'https' not in c.run('curl', '-V').stdout.split():
        raise c.Error(c.tr('Install curl with HTTPS support.', 'Установите curl с поддержкой HTTPS.'))
    if not Path('/dev/net/tun').is_char_device():
        raise c.Error(c.tr('The TUN character device /dev/net/tun is missing.',
                           'Символьное устройство TUN /dev/net/tun отсутствует.'))
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    os.close(fd)
    dns.backend()
    return executable('mihomo')
