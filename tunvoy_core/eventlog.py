from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import stat
import time

from . import common as c

DIRECTORY = Path('/var/log/tunvoy')
LIMIT = 256 * 1024
EVENTS = {
    'enabled': 'Event logging enabled.',
    'starting': 'VPN supervisor started.',
    'retry': 'Connection failed. Retrying after a short delay.',
    'probe': 'Checking proxy nodes.',
    'no_nodes': 'Proxy check failed. Check your subscriptions and bootstrap DNS.',
    'attempt': 'Starting a VPN connection.',
    'failed': 'VPN attempt failed. Trying the next available proxy.',
    'connected': 'Tunnel verified by route and HTTPS checks.',
    'degraded': 'Tunnel health check failed.',
    'restored': 'Tunnel health check passed again.',
    'lost': 'Tunnel closed.',
    'guard': 'Kill switch verification failed.',
    'guard_recovered': 'Missing firewall table recreated and verified.',
    'dns': 'VPN DNS configuration failed.',
    'uplink': 'Proxy network setup failed.',
    'startup': 'VPN supervisor failed to start or stopped unexpectedly.',
    'refresh': 'Subscription refresh accepted.',
    'restart': 'Reconnecting the VPN and proxy.',
}
EVENTS_RU = {
    'enabled': 'Запись событий включена.',
    'starting': 'Служба управления VPN запущена.',
    'retry': 'Не удалось подключиться. Повторная попытка через несколько секунд.',
    'probe': 'Проверка прокси-узлов.',
    'no_nodes': 'Проверка прокси не пройдена. Проверьте подписки и начальный DNS.',
    'attempt': 'Подключение к VPN.',
    'failed': 'Не удалось подключиться к VPN. Пробуем следующий доступный прокси.',
    'connected': 'Туннель прошёл проверку маршрута и HTTPS.',
    'degraded': 'Туннель не прошёл проверку.',
    'restored': 'Туннель снова прошёл проверку.',
    'lost': 'Туннель закрыт.',
    'guard': 'Не удалось проверить защиту от утечек.',
    'guard_recovered': 'Отсутствующая таблица сетевого экрана восстановлена и проверена.',
    'dns': 'Не удалось настроить DNS для VPN.',
    'uplink': 'Не удалось настроить сеть для прокси.',
    'startup': 'Служба управления VPN не запустилась или неожиданно остановилась.',
    'refresh': 'Запрос на обновление подписок принят.',
    'restart': 'Повторное подключение VPN и прокси.',
}
STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')


def _directory(path, private=False):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or (private and stat.S_IMODE(info.st_mode) != 0o700)):
        raise c.Error(c.tr(
            'Unsafe logging directory. Check its owner and permissions.',
            'Проверьте владельца папки журнала и права доступа к ней.'))


def _file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise c.Error(c.tr(
            'Unsafe logging file. Expected a private file owned by root.',
            'Для журнала нужен файл, принадлежащий root и доступный только ему.'))
    return info


@contextmanager
def _lock(*, wait=True):
    _directory(c.ROOT)
    fd = os.open(c.ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        deadline = time.monotonic() + 1
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait or time.monotonic() >= deadline:
                    raise c.Error(c.tr(
                        'Event log busy. Try again.',
                        'Журнал событий занят. Повторите попытку.')) from None
                time.sleep(0.025)
        yield fd
    finally:
        os.close(fd)


def enabled():
    try:
        _directory(c.ROOT)
    except FileNotFoundError:
        return False
    marker = c.ROOT / 'logging'
    if _file(marker) is None:
        return False
    if c.read_text(marker, 3) != 'on\n':
        raise c.Error(c.tr(
            'Invalid logging setting. Turn logging off to reset it.',
            'Некорректная настройка журнала. Чтобы её сбросить, выключите запись.'))
    return True


def _paths():
    return DIRECTORY / 'events.log.1', DIRECTORY / 'events.log'


def _prepare():
    _directory(DIRECTORY.parent)
    try:
        DIRECTORY.mkdir(mode=0o700)
    except FileExistsError:
        pass
    _directory(DIRECTORY, private=True)
    for path in _paths():
        _file(path)


def _append(key):
    previous, current = _paths()
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    line = f'{now} {EVENTS[key]}\n'.encode('ascii')
    info = _file(current)
    if info and info.st_size + len(line) > LIMIT:
        os.replace(current, previous)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT
    fd = os.open(current, flags, 0o600)
    try:
        if os.write(fd, line) != len(line):
            raise c.Error(c.tr('Incomplete log write.', 'Запись в журнал выполнена не полностью.'))
    finally:
        os.close(fd)


def configure(active):
    if type(active) is not bool:
        raise c.Error(c.tr('Choose on or off.', 'Включите или выключите запись.'))
    with _lock() as fd:
        marker = c.ROOT / 'logging'
        if not active:
            if _file(marker) is not None:
                marker.unlink()
                os.fsync(fd)
            return
        _prepare()
        if enabled():
            return
        try:
            c.atomic(marker, 'on\n')
            _append('enabled')
        except (OSError, c.Error, KeyboardInterrupt):
            marker.unlink(missing_ok=True)
            os.fsync(fd)
            raise


def record(key):
    if not isinstance(key, str) or key not in EVENTS:
        return False
    try:
        if not enabled():
            return False
        with _lock(wait=False):
            if not enabled():
                return False
            _prepare()
            _append(key)
            return True
    except (c.Error, OSError):
        return False


def _existing():
    try:
        _directory(DIRECTORY.parent)
        _directory(DIRECTORY, private=True)
    except FileNotFoundError:
        return []
    return [path for path in _paths() if _file(path) is not None]


def recent():
    lines = []
    messages = {text: c.tr(text, EVENTS_RU[key]) for key, text in EVENTS.items()}
    with _lock():
        for path in _existing():
            for line in c.read_text(path, LIMIT).splitlines():
                stamp, _, message = line.partition(' ')
                if STAMP.fullmatch(stamp) and message in messages:
                    lines.append(f'{stamp} {messages[message]}')
    return lines[-120:]


def clear():
    with _lock():
        paths = _existing()
        if paths:
            fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                for path in paths:
                    path.unlink()
                os.fsync(fd)
            finally:
                os.close(fd)


def validate():
    with _lock():
        active = enabled()
        paths = _existing()
        if active:
            _directory(DIRECTORY, private=True)
        if any(path.lstat().st_size > LIMIT for path in paths):
            raise c.Error(c.tr(
                'Event log size exceeds the configured limit.',
                'Размер журнала событий превышает заданный предел.'))
