import contextlib
import fcntl
import getpass
import warnings
import json
import os
import re
import stat
import subprocess
import sys
import termios
import tempfile
import time
from pathlib import Path

ROOT = Path('/etc/tunvoy')
OVPN = ROOT / 'openvpn'
PROFILES = OVPN / 'profiles'
AUTH = OVPN / 'auth'
ACTIVE = OVPN / 'active.conf'
SETTINGS = ROOT / 'manager.json'
MIHOMO = ROOT / 'mihomo.yaml'
GUARD = ROOT / 'guard.nft'
BACKUPS = ROOT / 'backups'
PENDING = ROOT / 'transaction.json'
LIB = Path('/usr/local/libexec/tunvoy')
BIN = Path('/usr/local/bin/tunvoy')
STATE = Path('/var/lib/tunvoy-proxy')
RUN = Path('/run/tunvoy')
STATUS = RUN / 'connection.json'
SOCKET = '/run/tunvoy-proxy/controller.sock'
USER = 'tunvoy-proxy'
TABLE = 'tunvoy'
ROUTE_TABLE = 12085
PORT = 10808
DEFAULT_DNS = 'https://1.1.1.1/dns-query'
TUN = 'protonvpn'
OPENRC = not Path('/run/systemd/system').is_dir() and Path('/run/openrc').is_dir()
UNITS = tuple('tunvoy-' + name + ('' if OPENRC else '.service') for name in ('guard', 'proxy', 'vpn'))
UNIT_DIR = Path('/etc/init.d' if OPENRC else '/etc/systemd/system')
LOCK = Path('/run/tunvoy.lock')
REMOVING = Path('/var/lib/.tunvoy-uninstall.json')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'HOME': '/root'}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\.ovpn\Z', re.ASCII)

_language = 'en'


def language():
    return _language


def set_language(code):
    global _language
    if code not in ('en', 'ru'):
        raise ValueError(tr('Unsupported language.', 'Этот язык не поддерживается.'))
    _language = code


def tr(english, russian):
    return russian if _language == 'ru' else english


class Error(RuntimeError):
    pass


def run(*args, timeout=20, check=True, capture=True, input_text=None):
    try:
        p = subprocess.run([str(a) for a in args], env=ENV, text=True,
                           errors='replace', capture_output=capture,
                           input=input_text, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        command = Path(str(args[0])).name
        raise Error(tr(f'{command}: {type(e).__name__}',
                       f'Ошибка команды {command} ({type(e).__name__}).')) from None
    if check and p.returncode:
        command = Path(str(args[0])).name
        raise Error(tr(f'{command}: exit status {p.returncode}.',
                       f'Команда {command} завершилась с кодом {p.returncode}.'))
    return p


def system(*args, **kwargs):
    if OPENRC:
        from .services import rc
        return rc(*args, **kwargs)
    return run('systemctl', *args, **kwargs)


def require_file_mode(path, mode, gid=0):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != 0
            or st.st_gid != gid or stat.S_IMODE(st.st_mode) != mode):
        raise Error(tr('Unsafe file owner, permissions or link count.',
                       'Проверьте владельца файла, права доступа и число жёстких ссылок.'))


def read_text(path, max_bytes=4*1024*1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise Error(tr('Expected a regular file with no extra links.',
                           'Нужен обычный файл без дополнительных жёстких ссылок.'))
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes or b'\x00' in data:
        raise Error(tr('File too large or contains a NUL byte.',
                       'Файл слишком большой или содержит нулевой байт.'))
    try:
        return data.decode('utf-8-sig')
    except UnicodeError:
        raise Error(tr('Expected UTF-8 text.', 'Нужен текст в кодировке UTF-8.')) from None


def ensure_dir(path, mode=0o700, gid=0):
    if path.is_symlink():
        raise Error(tr(f'Directory cannot be a symlink: {path}',
                       f'Нельзя использовать символьную ссылку вместо папки {path}.'))
    path.mkdir(parents=True, exist_ok=True)
    s = path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise Error(tr(f'Unsafe directory: {path}', f'Проверьте владельца и права доступа к папке {path}.'))
    os.chown(path, 0, gid)
    os.chmod(path, mode)


def atomic(path, text, mode=0o600, gid=0):
    s = path.parent.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise Error(tr(f'Unsafe parent directory: {path.parent}',
                       f'Проверьте владельца и права доступа к родительской папке {path.parent}.'))
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.lstat().st_nlink != 1)):
        raise Error(tr(f'Unsafe file or link: {path}', f'Небезопасный файл или ссылка {path}.'))
    fd, tmp = tempfile.mkstemp(prefix='.tunvoy-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def write_json(path, obj, **kw):
    atomic(path, json.dumps(obj, ensure_ascii=False, indent=2) + '\n', **kw)


def load_json(path):
    try:
        value = json.loads(read_text(path))
    except (ValueError, OSError, RecursionError):
        raise Error(tr(f'Cannot read JSON from {path.name}', f'Не удалось прочитать JSON из файла {path.name}.')) from None
    if not isinstance(value, dict):
        raise Error(tr(f'Expected a JSON object in {path.name}', f'В файле {path.name} должен быть объект JSON.'))
    return value


class InputError(Error):
    pass


def checked_line(value, limit):
    if not isinstance(value, str) or (value and not value.isprintable()):
        raise InputError(tr('Use a single line without control characters.',
                            'Введите одну строку без управляющих символов.'))
    if len(value) > limit or len(value.encode('utf-8')) > limit:
        raise InputError(tr(f'Input is too long. Use up to {limit} bytes.',
                            f'Слишком длинная строка. Максимальный размер в байтах — {limit}.'))
    return value


def read_input(prompt, *, limit=4096):
    try:
        if sys.stdin is sys.__stdin__ and sys.stdin.isatty():
            print(prompt, end='', flush=True)
            line = sys.stdin.readline()
            if not line:
                raise EOFError
            if not line.endswith('\n'):
                raise InputError(tr('Incomplete input. Finish the line with Enter.',
                                    'Ввод не завершён. Нажмите Enter в конце строки.'))
            return checked_line(line[:-1], min(limit, 4094))
        return checked_line(input(prompt), limit)
    except UnicodeError:
        raise InputError(tr('Enter valid UTF-8 text.', 'Введите текст в кодировке UTF-8.')) from None


def secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            return checked_line(getpass.getpass(prompt), 4094)
        except (getpass.GetPassWarning, termios.error):
            raise Error(tr('Use a terminal that can hide your input.',
                           'Используйте терминал с поддержкой скрытого ввода.')) from None
        except UnicodeError:
            raise InputError(tr('Enter valid UTF-8 text.', 'Введите текст в кодировке UTF-8.')) from None


def profile_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise Error(tr(
            'Use a .ovpn filename starting with a letter or digit. Only ASCII letters, digits, dots, hyphens and underscores are allowed.',
            'Имя файла .ovpn должно начинаться с буквы или цифры. Допустимы латинские буквы A–Z и a–z, цифры 0–9, точки, дефисы и подчёркивания.'))
    return name


def label(s):
    return ''.join(c if c.isprintable() else '?' for c in str(s))[:160]


@contextlib.contextmanager
def lock(*, removal=False):
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise Error(tr('Unsafe lock file.', 'Небезопасный файл блокировки.'))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error(tr('Another Tunvoy operation is in progress.',
                           'В Tunvoy уже выполняется другая операция.')) from None
        if not removal and (REMOVING.exists() or REMOVING.is_symlink()):
            raise Error(tr('Uninstall is unfinished. Run tunvoy uninstall to continue.',
                           'Удаление прервано. Для продолжения выполните tunvoy uninstall.'))
        yield
    finally:
        os.close(fd)


def current_process(data, profile, pid, max_age=55):
    timestamp = data.get('checked_at')
    now = time.time()
    return (
        data.get('profile') == profile
        and type(data.get('pid')) is int
        and data['pid'] > 1
        and str(data['pid']) == pid
        and type(timestamp) in (int, float)
        and now - max_age <= timestamp <= now
    )


def fresh_connection(data, profile, pid):
    return data.get('state') == 'connected' and current_process(data, profile, pid)


def _read_preference(folder, uid):
    try:
        before = os.stat('language', dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return None, None
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != uid
            or before.st_size != 3 or stat.S_IMODE(before.st_mode) & ~0o044 != 0o600):
        raise Error(tr('Unsafe or invalid ~/Tunvoy/language file.', 'Проверьте файл ~/Tunvoy/language и его права доступа.'))
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    fd = os.open('language', flags, dir_fd=folder)
    with os.fdopen(fd, 'rb', buffering=0) as source:
        if not os.path.samestat(before, os.fstat(fd)):
            raise OSError
        value = source.read(4)
        after = os.fstat(fd)
        if before.st_ctime_ns != after.st_ctime_ns or after.st_nlink != 1:
            raise OSError
    if value not in (b'en\n', b'ru\n'):
        raise Error(tr('Invalid language in ~/Tunvoy/language.', 'Некорректный язык в ~/Tunvoy/language.'))
    return value[:2].decode('ascii'), (after.st_dev, after.st_ino, after.st_ctime_ns)


def _write_preference(folder, uid, previous, code):
    temp = '.language-' + os.urandom(16).hex()
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        os.fchmod(fd, 0o600)
        if os.write(fd, (code + '\n').encode('ascii')) != 3:
            raise OSError
        os.fsync(fd)
        if not os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=folder, follow_symlinks=False)):
            raise OSError
        if previous is None:
            os.link(temp, 'language', src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
            os.unlink(temp, dir_fd=folder)
        else:
            if _read_preference(folder, uid)[1] != previous:
                raise OSError
            os.replace(temp, 'language', src_dir_fd=folder, dst_dir_fd=folder)
        os.fsync(folder)
    finally:
        try:
            with contextlib.suppress(FileNotFoundError):
                if os.path.samestat(os.fstat(fd), os.stat(temp, dir_fd=folder, follow_symlinks=False)):
                    os.unlink(temp, dir_fd=folder)
        finally:
            os.close(fd)


def _language_preference(code=None):
    from . import profiles

    def access():
        try:
            with profiles._directory(profiles._home_for(owner)) as home, contextlib.ExitStack() as opened:
                info = os.fstat(home)
                if info.st_uid != owner.pw_uid or info.st_mode & 0o022:
                    raise OSError
                flags = os.O_RDONLY | profiles.DIRECTORY_FLAGS
                try:
                    folder = os.open(profiles.APP_DIRECTORY, flags, dir_fd=home)
                except FileNotFoundError:
                    if code is None:
                        return [None]
                    with contextlib.suppress(FileExistsError):
                        profiles._create_folder(home, owner, profiles.APP_DIRECTORY)
                    parent = os.open('.', flags, dir_fd=home)
                    opened.callback(os.close, parent)
                    os.fsync(parent)
                    folder = os.open(profiles.APP_DIRECTORY, flags, dir_fd=home)
                opened.callback(os.close, folder)
                info = os.fstat(folder)
                if info.st_uid != owner.pw_uid or info.st_mode & 0o022 or info.st_mode & 0o700 != 0o700:
                    raise OSError
                fcntl.flock(folder, fcntl.LOCK_NB | (fcntl.LOCK_SH if code is None else fcntl.LOCK_EX))
                saved, token = _read_preference(folder, owner.pw_uid)
                if code is not None and code != saved:
                    _write_preference(folder, owner.pw_uid, token, code)
                    if _read_preference(folder, owner.pw_uid)[0] != code:
                        raise OSError
                return [saved if code is None else code]
        except OSError:
            raise Error(tr('Cannot access ~/Tunvoy/language. Check permissions and symbolic links.',
                           'Нет доступа к ~/Tunvoy/language. Проверьте права доступа и символьные ссылки.')) from None

    try:
        owner = profiles._owner()
        value, = profiles._as_owner(owner, access)
        if value not in ('en', 'ru', None) or (code is not None and value != code):
            raise ValueError
        return value
    except (OSError, ValueError, TypeError, RecursionError):
        raise Error(tr('Could not verify the language preference.', 'Не удалось проверить настройку языка.')) from None


def load_language():
    return _language_preference()


def save_language(code):
    if code not in ('en', 'ru'):
        raise Error(tr('Choose English or Russian.', 'Выберите английский или русский язык.'))
    _language_preference(code)
