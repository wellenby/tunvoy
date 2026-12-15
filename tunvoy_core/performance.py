from ipaddress import IPv4Address
import os
import pwd
import re
import socket
from statistics import median
import subprocess
import sys
import time

from . import audit, common as c, host


SERVER = 'ams.speedtest.clouvider.net'
BASE = f'https://{SERVER}/backend/'
DOWNLOAD_MIB = 8
UPLOAD_MIB = 2
MIB = 1024 * 1024
METRICS = '%{response_code} %{time_starttransfer} %{time_total} %{size_download} %{size_upload}'


class _Interrupted(c.Error):
    pass


_INTERRUPTIONS = {
    18: ('Incomplete transfer', 'Передача не завершена'),
    52: ('No response from the test server', 'Тестовый сервер не ответил'),
    55: ('Failed to send data', 'Не удалось отправить данные'),
    56: ('Failed to receive data', 'Не удалось получить данные'),
    92: ('HTTP/2 stream error', 'Сбой потока HTTP/2'),
}


def _snapshot():
    from . import cli
    try:
        if not audit.found(c.PENDING) and not audit.found(c.REMOVING):
            record, healthy = cli.healthy_status()
            if healthy and re.fullmatch('[a-f0-9]{16}', record['node']):
                address = IPv4Address(record['ipv4'])
                if address.is_global and not address.is_multicast:
                    return (record['pid'], record['profile'], record['node'], address,
                            socket.if_nametoindex(c.TUN))
    except cli.ERRORS:
        pass
    raise c.Error(c.tr(
        'Speed test stopped. Verify the VPN, kill switch and DNS before trying again.',
        'Тест скорости остановлен. Проверьте VPN, защиту от утечек и DNS перед повторным запуском.'))


def _credentials():
    curl = host.executable('curl')
    version = re.match(r'curl (\d+)\.(\d+)\.(\d+)', c.run(curl, '-q', '-V').stdout)
    if not version or tuple(map(int, version.groups())) < (8, 4, 0):
        raise c.Error(c.tr(
            'The speed test needs curl 8.4 or newer to enforce download limits.',
            'Для ограничения объёма скачивания при тесте скорости нужен curl 8.4 или новее.'))
    try:
        user = pwd.getpwnam('nobody')
        if user.pw_uid > 0 and user.pw_gid > 0:
            return curl, user.pw_uid, user.pw_gid
    except KeyError:
        pass
    raise c.Error(c.tr(
        'The speed test requires an unprivileged nobody account.',
        'Для теста скорости нужна непривилегированная учётная запись nobody.'))


def _label(task):
    if task == 'Download':
        return c.tr('Download', 'Скачивание')
    if task == 'Upload':
        return c.tr('Upload', 'Отправка')
    return task


def _measure(task, credentials):
    curl, uid, gid = credentials
    down = DOWNLOAD_MIB * MIB if task == 'Download' else 0
    up = UPLOAD_MIB * MIB if task == 'Upload' else 0
    endpoint = f'garbage.php?ckSize={DOWNLOAD_MIB}' if down else 'empty.php'
    timeout = 30 if up or down else 8
    args = [curl, '-q', '-4fsS', '--proto', '=https', '--noproxy', '*',
            '--interface', 'if!' + c.TUN, '--connect-timeout', '5', '--max-time', str(timeout),
            '--max-filesize', str(down + 1 if down else 64), '--output', '/dev/null',
            '--header', 'Accept-Encoding: identity', '--write-out', METRICS]
    if up:
        args += ['--header', 'Expect:', '--header', 'Content-Type: application/octet-stream',
                 '--data-binary', '@-']
    try:
        result = subprocess.run([*args, BASE + endpoint], cwd='/', env={**c.ENV, 'HOME': '/'},
                                user=uid, group=gid, extra_groups=(), input=os.urandom(up),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 3)
    except (OSError, subprocess.SubprocessError):
        raise c.Error(c.tr(
            f'{task} failed. Could not complete the HTTPS request.',
            f'{_label(task)} — не удалось выполнить HTTPS-запрос.')) from None
    if result.returncode == 45:
        raise c.Error(c.tr(
            'Speed test stopped. Cannot bind to the VPN interface.',
            'Тест скорости остановлен. Не удалось использовать сетевой интерфейс VPN.'))
    if result.returncode == 28:
        raise c.Error(c.tr(
            f'{task} timed out. Try again later.',
            f'{_label(task)} — время ожидания истекло. Повторите попытку позже.'))
    if result.returncode in _INTERRUPTIONS:
        reason = c.tr(*_INTERRUPTIONS[result.returncode])
        raise _Interrupted(f'{_label(task)} — {reason} (curl {result.returncode}).')
    if result.returncode:
        raise c.Error(c.tr(
            f'{task} failed (curl error {result.returncode}). Try again later.',
            f'{_label(task)} — ошибка curl {result.returncode}. Повторите попытку позже.'))
    try:
        fields = re.fullmatch(rb'200 ([0-9]{1,2}\.[0-9]{1,9}) ([0-9]{1,2}\.[0-9]{1,9}) '
                              rb'([0-9]{1,10}) ([0-9]{1,10})', result.stdout)
        if not fields:
            raise ValueError
        first, total = float(fields[1]), float(fields[2])
        if (not 0 < first <= total <= timeout + 1 or int(fields[3]) != down or int(fields[4]) != up):
            raise ValueError
    except ValueError:
        raise c.Error(c.tr(
            f'{task} failed. The test server returned an unexpected response.',
            f'{_label(task)} — неожиданный ответ тестового сервера.')) from None
    return (up + down) * 8 / (total * 1_000_000) if up or down else first * 1000


def _check_session(session):
    if _snapshot() != session:
        raise c.Error(c.tr(
            'The VPN connection changed. Results discarded.',
            'VPN-подключение изменилось. Результаты отброшены.'))


def _checked_measure(task, credentials, session):
    try:
        return _measure(task, credentials)
    finally:
        _check_session(session)


def run():
    from . import cli
    cli.require_managed()
    screen = cli.screen
    session = _snapshot()
    credentials = _credentials()
    screen.note(c.tr('Test the current VPN connection to LibreSpeed in Amsterdam.',
                     'Тест текущего VPN-подключения через LibreSpeed в Амстердаме.'))
    screen.note(c.tr(f'{SERVER} will see your VPN exit IP.', f'{SERVER} увидит внешний IP-адрес VPN.'), '2')
    screen.note(c.tr(
        f'Three HTTPS probes, a {DOWNLOAD_MIB} MiB download and a {UPLOAD_MIB} MiB upload of random data.',
        f'Три HTTPS-запроса, скачивание {DOWNLOAD_MIB} МиБ и отправка {UPLOAD_MIB} МиБ случайных данных.'))
    extra = max(DOWNLOAD_MIB, UPLOAD_MIB)
    screen.note(c.tr(
        f'One automatic retry per test may add up to {extra} MiB. Network overhead is extra.',
        f'Один автоповтор за тест может добавить до {extra} МиБ. Служебный трафик учитывается отдельно.'))
    if not cli.confirm(c.tr('Run this test now?', 'Запустить тест сейчас?')):
        return
    results = []
    retried = None
    with c.lock():
        if _snapshot() != session:
            raise c.Error(c.tr(
                'The VPN connection changed. Start the speed test again.',
                'VPN-подключение изменилось. Запустите тест скорости заново.'))
        for step, task in enumerate(('HTTPS', 'HTTPS', 'HTTPS', 'Download', 'Upload'), 1):
            label = f'{step}/5  {_label(task)}'
            screen.note(label + '...', '2')
            sys.stdout.flush()
            try:
                value = _checked_measure(task, credentials, session)
            except _Interrupted as exc:
                if retried is not None:
                    raise
                retried = label
                screen.note(f'{exc} ' + c.tr('Retrying this step in 1 s.', 'Повтор этапа через 1 с.'), '1;33')
                sys.stdout.flush()
                time.sleep(1)
                _check_session(session)
                value = _checked_measure(task, credentials, session)
            results.append(value)
    screen.start(c.tr('VPN speed test', 'Тест скорости'))
    screen.field(c.tr('Test server', 'Сервер теста'), c.tr('Amsterdam', 'Амстердам'))
    speed_unit = c.tr('Mbit/s', 'Мбит/с')
    screen.field('HTTPS TTFB', f'{median(results[:3]):.1f} ' + c.tr('ms', 'мс'), '1;36')
    screen.field(_label('Download'), f'{results[3]:.2f} {speed_unit}', '1;32')
    screen.field(_label('Upload'), f'{results[4]:.2f} {speed_unit}', '1;32')
    if retried is not None:
        screen.field(c.tr('Retried step', 'Повтор этапа'), retried, '1;33')
    print()
    screen.note(c.tr('TTFB is the median time to the first byte over three new HTTPS connections.',
                     'TTFB — медианное время до первого байта по трём новым HTTPS-соединениям.'), '2')
    screen.note(c.tr('Rates include connection setup and reflect a single transfer in each direction.',
                     'Скорость измеряется по одной передаче в каждую сторону с учётом времени подключения.'), '2')
    screen.hold = screen.active
