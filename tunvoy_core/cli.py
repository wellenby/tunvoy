import argparse
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
import io
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import sys
import termios
import textwrap
import unicodedata

from . import VERSION, audit, common as c, connect, dns, eventlog, host, installer as inst
from . import proton
from . import first_run, mihomo, network, nodes, performance, profiles, removed_backup, services, uninstall, updates

EXIT_MENU = object()
RETURN_HOME = object()
GUIDE = 'Guided setup'
ERRORS = (c.Error, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, OverflowError, termios.error)


def localized_state(text):
    if c.language() == 'en':
        return text
    return {
        'Connected': 'Подключён', 'Connecting': 'Подключение', 'Not connected': 'Нет подключения',
        'Disconnected': 'Отключён', 'Degraded': 'Есть сбои', 'Unverified': 'Не проверен',
        'UNVERIFIED': 'НЕ ПРОВЕРЕНА', 'Verified': 'Проверена', 'Unavailable': 'Нет данных',
        'On': 'Вкл.', 'Off': 'Выкл.', 'Selected': 'Выбрано', 'Required': 'Требуется',
        'Ready': 'Готово', 'Choose from folder': 'Выбрать из папки', 'Update required': 'Нужно обновление',
        'NetShield and Accelerator': 'NetShield и ускорение',
    }.get(text, text)


class Screen:
    def __init__(self):
        self.active = False
        self.color = False
        self.hold = False
        self.title = ''
        self.problems = []
        self.width = 76
        self.height = 24
        self.unicode = False
        self.alternate = False
        self.scrolling = False
        self.palette = False

    @contextmanager
    def session(self, plain=False):
        self.problems.clear()
        term = os.environ.get('TERM', '').lower()
        if plain or not sys.stdin.isatty() or not sys.stdout.isatty() or term in ('', 'dumb', 'unknown'):
            yield
            return
        self.active = True
        self.color = not os.environ.get('NO_COLOR') and not term.endswith('-mono')
        self.unicode = (sys.stdout.encoding or '').lower().replace('-', '') == 'utf8'
        self.alternate = term.startswith(('xterm', 'screen', 'tmux', 'rxvt', 'alacritty', 'kitty', 'foot', 'wezterm'))
        self.palette = self.color and ('256color' in term or term.endswith('-direct'))
        try:
            if self.alternate:
                print('\033[?1049h', end='', flush=True)
            yield
        finally:
            self.active = self.color = self.hold = self.palette = False
            if not self.scrolling:
                print('\033[?1049l' if self.alternate else '\033[H\033[2J', end='', flush=True)
            self.alternate = self.scrolling = False

    def paint(self, text, code):
        if not self.color:
            return str(text)
        if self.palette:
            code = {
                'brand': '1;38;5;17;48;5;117', 'key': '1;38;5;117;48;5;236', 'rule': '38;5;240',
                '2': '38;5;248', '1;36': '1;38;5;117', '36': '38;5;117',
                '1;32': '1;38;5;79', '32': '38;5;79', '1;31': '1;38;5;210', '31': '38;5;210',
                '1;33': '1;38;5;222', '33': '38;5;222',
            }.get(code, code)
        else:
            code = {'brand': '1;7;36', 'key': '1;36', 'rule': '2'}.get(code, code)
        return f'\033[{code}m{text}\033[0m'

    @property
    def compact(self):
        return self.active and (self.width < 62 or self.height < 21)

    def rule(self):
        print('  ' + self.paint(('─' if self.unicode else '-') * (self.width - 4), 'rule'))

    def start(self, title):
        if not self.active:
            return
        self.title = title
        self.hold = False
        if self.scrolling and self.alternate:
            print('\033[?1049h', end='')
        self.scrolling = False
        self.resize()
        print('\033[H\033[2J', end='')
        self.heading()

    def resize(self):
        try:
            cols, rows = os.get_terminal_size(sys.stdout.fileno())
        except (OSError, ValueError):
            cols, rows = 80, 24
        self.width = min(78, max(24, cols or 80))
        self.height = rows or 24

    def heading(self):
        brand = ' Tunvoy '
        space = self.width - len(self.title) - len(brand) - len(VERSION) - 6
        if space >= 2:
            head = self.paint(brand, 'brand') + '  ' + self.paint(self.title, '1')
            print('  ' + head + ' ' * space + self.paint(VERSION, '2'))
        else:
            print('  ' + self.paint(self.title, '1;36'))
        if self.height >= 20 or self.title not in ('Overview', 'Главное меню'):
            self.rule()
        if self.height >= 23:
            print()
        sys.stdout.flush()

    def label_width(self, label):
        return max(len(label) + 1, 18 if c.language() == 'ru' else 16)

    def value_width(self, label):
        return self.width - self.label_width(label) - 3

    def connection(self, tunnel, guard):
        vpn_color = '1;32' if tunnel == 'Connected' else '1;33'
        guard_color = '1;32' if guard == 'Verified' else '1;31'
        tunnel, guard = localized_state(tunnel), localized_state(guard)
        dot = '● ' if self.unicode else ''
        left_label = 'VPN'.ljust(self.label_width('VPN'))
        right_label = c.tr('Kill switch   ', 'Защита от утечек   ')
        gap = ' ' * max(3, 21 - len(dot + tunnel))
        row = left_label + dot + tunnel + gap + right_label + dot + guard
        if self.active and len(row) <= self.width - 4:
            left = self.paint(left_label, '2') + self.paint(dot + tunnel, vpn_color)
            right = self.paint(right_label, '2') + self.paint(dot + guard, guard_color)
            print('  ' + left + gap + right)
            if self.height >= 25:
                print()
        else:
            self.field('VPN', tunnel, vpn_color)
            self.field(c.tr('Kill switch', 'Защита от утечек'), guard, guard_color)

    def field(self, label, value, code='1'):
        cells = self.value_width(label)
        text = str(value)
        if self.active:
            if cells < 8:
                self.note(label, '2')
                print('  ' + self.paint(self.clip(text, self.width - 4), code))
                return
            text = self.clip(text, cells)
        print('  ' + self.paint(label.ljust(self.label_width(label)), '2') + self.paint(text, code))

    def clip(self, text, cells):
        text = ''.join(ch if ch.isprintable() else '?' for ch in text)
        if not self.unicode and self.active:
            text = text.encode('ascii', 'replace').decode()
        used = 0
        for i, ch in enumerate(text):
            used += 2 if unicodedata.east_asian_width(ch) in 'WF' else 1
            if used > cells:
                return text[:max(0, i - 3)].rstrip() + '...'
        return text

    def option(self, key, label):
        title, bracket, state = label.partition('  [')
        if title == GUIDE:
            title = c.tr(GUIDE, 'Мастер настройки')
        label = title
        if bracket:
            state = state[:-1]
            tint = '32' if state in ('On', 'Ready', 'Selected') else '33' if state == 'Required' else '2'
            state = localized_state(state)
            if self.active:
                state = self.clip(state, max(6, self.width - len(title) - 12))
            label = title + '  ' + self.paint('[' + state + ']', tint)
        if title.startswith(('Uninstall', 'Remove ', 'Delete ', 'Clear ', 'Удалить ', 'Очистить ')):
            label = self.paint(label, '31')
        if self.active:
            print('  ' + self.paint(f'{key:^3}', 'key') + '  ' + label)
        else:
            print(f'  {key:>2}  {label}')

    def note(self, message, code=''):
        lines = textwrap.wrap(message, max(12, self.width - 4), break_on_hyphens=False) if self.active else [message]
        for line in lines:
            print('  ' + (self.paint(line, code) if code else line))

    def problem(self, message):
        safe = ''.join(ch if ch.isprintable() else ' ' for ch in str(message))
        safe = re.sub(r'(?i)\b[a-z][a-z0-9+.-]*://\S+', c.tr('[link hidden]', '[ссылка скрыта]'), safe)[:1024]
        if not self.problems or self.problems[-1] != safe:
            self.problems.append(safe)
            del self.problems[:-8]
        if self.active:
            self.note(c.tr('Error: ', 'Ошибка: ') + safe, '1;31')
            sys.stdout.flush()
        else:
            print(c.tr('Error: ', 'Ошибка: ') + safe, file=sys.stderr, flush=True)

    def show_problems(self):
        self.start(c.tr('Recent errors', 'Последние ошибки'))
        if not self.active:
            print(c.tr('\n  Recent errors', '\n  Последние ошибки'))
        lines = [c.tr(':: Latest first', ':: Сначала новые'), '']
        lines.extend(f'{i}. {item}' for i, item in enumerate(reversed(self.problems), 1))
        self.show(lines)

    def ask(self, prompt, *, limit=64):
        while True:
            try:
                return c.read_input(prompt, limit=limit)
            except c.InputError as error:
                self.problem(error)

    def pause(self):
        self.hold = False
        if not self.active:
            return
        prompt = self.paint(c.tr('\n  Press Enter to return ', '\n  Enter — вернуться '), '36')
        if self.scrolling and self.width >= 56:
            prompt = self.paint(c.tr('\n  Scroll up for earlier lines    ', '\n  Прокрутите вверх    '), '2') + self.paint(c.tr('Press Enter to return ', 'Enter — вернуться '), '36')
        try:
            fd = sys.stdin.fileno()
            saved = termios.tcgetattr(fd) if fd == 0 else None
        except (termios.error, OSError, ValueError):
            saved = None
        if saved is not None:
            quiet = saved.copy()
            quiet[3] &= ~(termios.ECHO | termios.ECHONL)
            try:
                termios.tcsetattr(fd, termios.TCSANOW, quiet)
            except (termios.error, OSError):
                saved = None
        try:
            while self.ask(prompt):
                prompt = self.paint(c.tr('  Press Enter to return ', '  Enter — вернуться '), '36')
        finally:
            if saved is not None:
                try:
                    termios.tcsetattr(fd, termios.TCSANOW, saved)
                except (termios.error, OSError):
                    self.problem(c.tr('Cannot restore terminal settings. Check the terminal before continuing.',
                                      'Не удалось восстановить параметры терминала. Проверьте их перед продолжением.'))
                print()

    def line(self, text):
        key = re.match(r'^( *[0-9]+)  ', text)
        if key:
            print(self.paint(key[1], '1;36') + text[key.end(1):].replace(
                c.tr('[selected]', '[выбран]'), self.paint(c.tr('[selected]', '[выбран]'), '32')).replace(c.tr('(invalid)', '(ошибка)'), self.paint(c.tr('(invalid)', '(ошибка)'), '31')))
        elif text.startswith(('[ OK ] ', '[FAIL] ')):
            passed = text.startswith('[ OK ]')
            mark = self.paint(' OK ' if passed else 'FAIL', '1;32' if passed else '1;31')
            print('  ' + mark + '  ' + (text[7:] if passed else self.paint(text[7:], '1;31')))
        elif text.startswith(':: '):
            print('  ' + self.paint(text[3:], '1;31' if text == c.tr(':: Failed checks', ':: Не пройдены') else '1;36'))
        else:
            print('  ' + text)

    def scrollback(self):
        if self.alternate and not self.scrolling:
            self.scrolling = True
            print('\033[?1049l', end='')
            print()
            self.heading()

    def listing(self, rows, intro=(), summary=''):
        self.resize()
        width = max(12, self.width - 4)

        def wrap(text):
            text = ''.join(ch if ch.isprintable() else '?' for ch in text)
            return textwrap.wrap(text, width, subsequent_indent='      ', replace_whitespace=False,
                                 break_on_hyphens=False) or ['']

        lines = []
        for text in (*intro, *rows):
            if summary and lines and text.startswith(':: '):
                lines.append('')
            lines.extend(wrap(text))
        footer = 4 + len(wrap(summary)) if summary else 4
        if len(lines) + footer + 3 >= self.height:
            self.scrollback()
        for line in lines:
            self.line(line)
        if summary:
            self.rule()
            count, sep, note = summary.partition('. ')
            color = '1;31' if any(row.startswith('[FAIL]') for row in rows) else '1;32'
            if len(summary) <= width:
                print('  ' + self.paint(count + sep, color) + self.paint(note, '2'))
            else:
                self.note(count + sep.rstrip(), color)
                self.note(note, '2')

    def show(self, rows, *, items=None, prompt='Choose a number (0 to go back): ', intro=(), summary=''):
        if prompt == 'Choose a number (0 to go back): ':
            prompt = c.tr(prompt, 'Введите номер (0 — назад): ')
        if not self.active:
            for row in (*intro, *rows):
                print(row)
            if summary:
                print(summary)
            return pick(items, prompt) if items is not None else None
        self.listing(rows, intro, summary)
        if not items:
            self.pause()
            return None
        print()
        question = prompt if self.width >= len(prompt) + 10 else c.tr('Number (0 back): ', 'Номер (0 — назад): ')
        while True:
            value = self.ask(self.paint('  ' + question, '36')).strip().lower()
            if value in ('0', '', 'q'):
                return None
            if value.isascii() and value.isdigit() and len(value) <= 6 and 1 <= int(value) <= len(items):
                return items[int(value)-1]
            if self.scrolling:
                self.note(c.tr(f'Choose a number from 1 to {len(items)}, or 0 to go back.',
                               f'Введите число от 1 до {len(items)} или 0 для возврата.'), '33')
            else:
                print('\033[1A\r\033[2K', end='')
                question = c.tr(f'Enter 1-{len(items)} or 0: ', f'Введите 1–{len(items)} или 0: ')

    def report(self, callback):
        if not self.active:
            return callback()
        print(self.paint(c.tr('  Checking...', '  Проверка...'), '2'), flush=True)
        with redirect_stdout(io.StringIO()) as output:
            result = callback(grouped=True) if callback is check else callback()
        self.start(self.title)
        rows = output.getvalue().splitlines()
        summary = ''
        if callback is check and rows:
            summary = rows.pop()
        self.show(rows, summary=summary)
        return result

    def invoke(self, label, callback):
        title = label.split('  [', 1)[0]
        if self.active and (title not in (GUIDE, 'Maintenance', 'Proton profiles, login and settings', 'Subscriptions and DNS',
                                               'Proton VPN settings', 'Обслуживание', 'Профили, вход и настройки Proton',
                                               'Подписки и DNS', 'Настройки Proton VPN')
                            and callback is not log_menu):
            self.start(title)
        result = callback()
        if self.hold:
            self.pause()
        return result


screen = Screen()


def initialize_language(code=None):
    if code is not None:
        c.set_language(code)
        return
    try:
        c.set_language(c.load_language() or 'en')
    except ERRORS as error:
        c.set_language('en')
        show_error(error)
        if sys.stdin.isatty() and sys.stdout.isatty():
            screen.ask('  Enter to continue / Enter — продолжить: ')


def select_language():
    title = 'Language / Язык'
    screen.start(title)
    if not screen.active:
        print('\n  ' + title)
    for index, (code, label) in enumerate((('en', 'English'), ('ru', 'Русский')), 1):
        screen.option(index, label + ('  [Selected]' if c.language() == code else ''))
    print()
    screen.note('Enter  Keep current / Оставить текущий', '2')
    screen.option('0', 'Cancel / Отмена')
    print()
    choices = {'1': 'en', '2': 'ru', 'en': 'en', 'ru': 'ru'}
    while True:
        raw = screen.ask(screen.paint('  1 / 2: ', '1;36'), limit=16)
        value = raw.strip().lower()
        if value in ('0', 'q'):
            return False
        if not raw:
            return True
        if value in choices:
            break
        screen.problem('Choose 1 or 2 / Выберите 1 или 2.')
    code = choices[value]
    c.set_language(code)
    try:
        c.save_language(code)
    except ERRORS as error:
        show_error(error)
        screen.note(c.tr('Language changed for this session only.', 'Язык изменён только для этого сеанса.'), '33')
        screen.pause()
    return True


def proxy_details(tunnel, guard):
    if tunnel != 'Connected' or guard != 'Verified':
        return 'Not connected' if tunnel == 'Disconnected' else 'Unverified', None
    if audit.found(c.PENDING) or audit.found(c.REMOVING):
        return 'Unverified', None
    try:
        selected = mihomo.live_node()
        if selected:
            label, provider = selected
            label = re.sub(r'[\U0001f1e6-\U0001f1ff]{2}',
                           lambda match: ' ' + ''.join(chr(ord(ch) - 0x1f1e6 + 65) for ch in match[0]) + ' ', label)
            return ' '.join(label.split()), provider
    except ERRORS:
        pass
    return 'Unavailable', None


def location():
    require_managed()
    snapshot = None

    def verify():
        nonlocal snapshot
        if audit.found(c.PENDING) or audit.found(c.REMOVING):
            return False
        try:
            record, healthy = healthy_status()
            if not healthy or not re.fullmatch('[a-f0-9]{16}', record.get('node', '')):
                return False
            current = record['pid'], record['profile'], record['node']
            if snapshot is None:
                snapshot = current
            return snapshot == current
        except ERRORS:
            return False

    if screen.active:
        screen.note(c.tr('Checking the VPN exit over HTTPS. Up to 10 seconds per service.',
                         'Проверяем внешний IP через VPN по HTTPS. До 10 секунд на каждый сервис.'))
        sys.stdout.flush()
    with c.lock():
        data = connect.geo_lookup(verify)
    if screen.active:
        screen.start(c.tr('IP and location', 'IP и местоположение'))
    for key, label in [('ip', c.tr('Public IPv4', 'Внешний IPv4')), ('country', c.tr('Country', 'Страна')), ('region', c.tr('Region', 'Регион')),
                       ('city', c.tr('City', 'Город')), ('isp', c.tr('Network', 'Сеть')), ('source', c.tr('Source', 'Источник'))]:
        screen.field(label, data.get(key) or c.tr('Unavailable', 'Нет данных'), '1;36' if key == 'ip' else '1')
    print()
    screen.note(c.tr('Location is approximate and refers to the VPN exit.',
                     'Указано примерное местоположение выходного сервера VPN.'), '2')
    screen.hold = screen.active


def require_managed():
    if inst.mode() != 'managed':
        raise c.Error(c.tr('Tunvoy is not installed. Run tunvoy doctor first.',
                           'Tunvoy не установлен. Сначала запустите tunvoy doctor.'))


def confirm(message):
    if screen.active:
        if not screen.compact:
            print()
        screen.note(message, '1;33')
        prompt = c.tr('  Type YES to continue, Enter to cancel: ', '  YES — продолжить, Enter — отмена: ') if screen.compact else c.tr('  Type YES to continue, or press Enter to cancel: ', '  Введите YES для продолжения или нажмите Enter для отмены: ')
        return screen.ask(screen.paint(prompt, '1;36')) == 'YES'
    print(message)
    return screen.ask(c.tr('Type YES to continue, or press Enter to cancel: ',
                           'Введите YES для продолжения или нажмите Enter для отмены: ')) == 'YES'


def confirm_network():
    print(c.tr('This will change host networking and may interrupt SSH.',
               'Изменятся сетевые настройки всей системы. Связь по SSH может прерваться.'))
    print(c.tr('Direct Internet access and non-loopback IPv6 will be blocked.',
               'Прямой доступ в интернет и внешний трафик IPv6 будут заблокированы.'))
    if not confirm(c.tr('Keep a local console available. Continue?',
                        'Сохраните доступ к локальной консоли. Продолжить?')):
        raise c.Error(c.tr('Cancelled. No changes made.', 'Отменено. Ничего не изменено.'))


def connection_record():
    data = c.load_json(c.STATUS)
    pid = c.system('show', '-p', 'MainPID', '--value', c.UNITS[2]).stdout.strip()
    return data, c.profile_name(c.load_json(c.SETTINGS)['selected']), pid


def configured_guard():
    inst.check_storage_paths()
    account = inst.proxy_account(False)
    for path in (c.AUTH, c.ACTIVE, c.SETTINGS, c.GUARD):
        c.require_file_mode(path, 0o600)
    c.require_file_mode(c.MIHOMO, 0o640, account.pw_gid)
    cfg = inst._settings(c.load_json(c.SETTINGS))
    proxy = c.load_json(c.MIHOMO)
    addresses = network.dns_list(proxy)
    if proxy != mihomo.build(proxy['proxy-providers'], addresses):
        raise c.Error(c.tr('The proxy configuration differs from the generated settings.',
                           'Настройки прокси отличаются от созданных Tunvoy.'))
    selected = profiles.get(cfg['selected'])
    if c.read_text(c.ACTIVE) != profiles.active_text(selected):
        raise c.Error(c.tr('The active VPN profile changed. Check the installation.',
                           'Активный профиль VPN изменился. Проверьте установку.'))
    expected = network.rules(cfg['network'], account.pw_uid, selected.endpoints, addresses)
    if c.read_text(c.GUARD) != expected:
        raise c.Error(c.tr('The firewall configuration changed. Run repair from a verified release.',
                           'Настройки межсетевого экрана изменились. Запустите repair из проверенной сборки.'))
    return expected


def verified_guard():
    network.verify_guard(expected_text=configured_guard())


def load_guard():
    if audit.found(c.REMOVING):
        raise c.Error(c.tr('Cannot reload the guard during removal.',
                           'Нельзя перезагрузить защиту во время удаления.'))
    expected = configured_guard()
    nft = host.executable('nft')
    c.run(nft, '-c', '-f', '-', input_text=expected)
    c.run(nft, '-f', '-', input_text=expected)
    network.verify_guard(expected_text=expected)


def healthy_status():
    data, selected, pid = connection_record()
    if not c.fresh_connection(data, selected, pid) or not network.tunnel_route():
        return data, False
    verified_guard()
    dns.verify_route()
    return data, True


def connection():
    try:
        verified_guard()
    except ERRORS:
        return 'Unverified', 'UNVERIFIED', {}
    try:
        data, selected, pid = connection_record()
        if c.fresh_connection(data, selected, pid) and network.tunnel_route():
            dns.verify_route()
            return 'Connected', 'Verified', data
        if pid == '0':
            return 'Disconnected', 'Verified', {}
        state = data.get('state')
        if (state in ('connecting', 'disconnected', 'degraded')
                and c.current_process(data, selected, pid, 90 if state == 'connecting' else 55)):
            return state.capitalize(), 'Verified', {}
    except ERRORS:
        pass
    return 'Unverified', 'Verified', {}


def logging_supported():
    module = c.LIB / 'tunvoy_core' / 'eventlog.py'
    if module.is_symlink() or not module.is_file():
        return False
    expected = ('output_log=/dev/null', 'error_log=/dev/null') if c.OPENRC else (
        'StandardOutput=null', 'StandardError=null',
    )
    for unit in c.UNITS[1:]:
        try:
            lines = c.read_text(c.UNIT_DIR / unit).splitlines()
        except (c.Error, OSError):
            return False
        for directive in expected:
            prefix = directive.partition('=')[0] + '='
            if [line.strip() for line in lines if line.strip().startswith(prefix)] != [directive]:
                return False
    return True


def logging_state():
    try:
        if not logging_supported():
            return 'Update required'
        return 'On' if eventlog.enabled() else 'Off'
    except (c.Error, OSError):
        return 'Unavailable'


def status(stream=None, private=False):
    def emit(text):
        print(text, file=stream)

    def field(english, russian, value):
        if private or c.language() == 'en':
            emit(f'  {english:<14}{value}')
        else:
            emit(f'  {russian:<19}{value}')

    def tr(english, russian):
        return english if private else c.tr(english, russian)

    if audit.found(c.REMOVING):
        emit(tr('Uninstall was interrupted. Run tunvoy uninstall to continue.',
                'Удаление прервано. Для продолжения выполните tunvoy uninstall.'))
        return
    mode = inst.mode()
    emit(f'Tunvoy {VERSION} | ' + tr(mode, inst._mode_label(mode)))
    if mode == 'clean' and inst.retained() and not audit.found(c.PENDING):
        emit(tr('  Manager installed. VPN setup has not started.',
                '  Менеджер установлен. Настройка VPN ещё не начата.'))
        if not private:
            emit(c.tr('  Profile folder  ', '  Папка профилей  ') + str(profiles.default_folder()))
            emit(c.tr('  Open the menu and choose 0 for guided setup.',
                      '  Откройте меню и выберите 0 для пошаговой настройки.'))
        return
    if mode == 'managed':
        tunnel, guard, info = connection()
        name = 'Configured' if private else c.profile_name(c.load_json(c.SETTINGS)['selected'])
        field('Profile', 'Профиль', name)
        field('VPN', 'VPN', tunnel if private else localized_state(tunnel))
        field('Kill switch', 'Защита от утечек', guard if private else localized_state(guard))
        if not private:
            shield, accelerator = proton.summary()
            suffix = c.tr(' (login setting)', ' (настройка входа)')
            field('NetShield', 'NetShield', shield + suffix)
            field('Accelerator', 'Ускорение', accelerator + suffix)
        if guard != 'Verified':
            emit(tr('  WARNING: Do not rely on this connection.',
                    '  ВНИМАНИЕ! Не полагайтесь на это соединение.'))
        interactive = stream is None and (screen.active or sys.stdout.isatty())
        if not private and interactive:
            node_name, provider = proxy_details(tunnel, guard)
            field('Mihomo node', 'Узел Mihomo', localized_state(node_name) if provider is None else node_name)
            if provider:
                field('Subscription', 'Подписка', provider)
        if info and not private:
            try:
                address = IPv4Address(info.get('ipv4'))
                if address.is_global and not address.is_multicast:
                    field('Public IPv4', 'Внешний IPv4', address)
            except (TypeError, ValueError):
                pass
            node = info.get('node')
            if not interactive and isinstance(node, str) and re.fullmatch('[a-f0-9]{16}', node):
                field('Proxy node ID', 'ID прокси-узла', node)
        proxy = c.load_json(c.MIHOMO)
        field('Subscriptions', 'Подписки', len(proxy.get('proxy-providers', {})))
        if not private:
            encrypted = network.dns_list(proxy)[0].startswith('https://')
            field('Bootstrap DNS', 'Начальный DNS',
                  'HTTPS' if encrypted else c.tr('Plaintext (outside VPN)', 'Без шифрования (вне VPN)'))
        logging = logging_state()
        field('Logging', 'Журнал событий', logging if private else localized_state(logging))
    unit_states = {
        'active': 'активна', 'inactive': 'неактивна', 'failed': 'ошибка',
        'activating': 'запускается', 'deactivating': 'останавливается', 'reloading': 'перезагружается',
        'unknown': 'неизвестно',
    }
    for unit in c.UNITS:
        try:
            result = c.system('is-active', unit, check=False)
            value = result.stdout.strip()
            if value not in unit_states:
                value = 'unknown'
        except c.Error:
            value = 'unknown'
        emit(f'  {unit}  ' + tr(value, unit_states[value]))
    if audit.found(c.PENDING):
        emit(tr('  An operation was interrupted. Run tunvoy recover.',
                '  Операция прервана. Выполните tunvoy recover.'))


def profile_rows():
    require_managed()
    current = c.load_json(c.SETTINGS)['selected']
    result = profiles.names()
    rows = []
    for i, name in enumerate(result, 1):
        active = c.tr('  [selected]', '  [выбран]') if name == current else ''
        try:
            count = len(profiles.get(name).endpoints)
            unit = 'адресов'
            if count % 100 not in (11, 12, 13, 14):
                if count % 10 == 1:
                    unit = 'адрес'
                elif count % 10 in (2, 3, 4):
                    unit = 'адреса'
            label = c.tr(f'{count} endpoint' + ('s' if count != 1 else ''), f'{count} {unit}')
            detail = f'  ({label})' if not screen.active or screen.width >= 61 else ''
        except (c.Error, OSError):
            detail = c.tr('  (invalid)', '  (ошибка)')
        rows.append(f'  {i:>2}  {name}{active}{detail}')
    if not result:
        rows.append(c.tr('No profiles yet. Import a .ovpn file or a folder.',
                         'Профилей пока нет. Импортируйте файл .ovpn или папку.'))
    return result, rows


def show_profiles():
    names, rows = profile_rows()
    screen.show(rows)
    return names


def pick(items, prompt='Choose a number (0 to go back): '):
    if not items:
        return None
    if prompt == 'Choose a number (0 to go back): ':
        prompt = c.tr(prompt, 'Выберите номер (0 — назад): ')
        if screen.active:
            if len(prompt) + 6 > screen.width:
                prompt = c.tr('Choose: ', 'Выбор: ')
            prompt = '  ' + prompt
    while True:
        value = screen.ask(prompt).strip()
        if value in ('0', ''):
            return None
        if value.isascii() and value.isdigit() and len(value) <= 6 and 1 <= int(value) <= len(items):
            return items[int(value) - 1]
        message = c.tr(f'Enter a number from 0 to {len(items)}.', f'Введите число от 0 до {len(items)}.')
        if screen.active:
            screen.problem(message)
        else:
            print(message)


def import_profile(src, name=None):
    require_managed()
    if not src.is_absolute():
        raise c.Error(c.tr('Enter the absolute path to a .ovpn file.', 'Укажите полный путь к файлу .ovpn.'))
    name = c.profile_name(name) if name else profiles.import_name(src.name)
    target = c.PROFILES / name
    if audit.found(target) or name.casefold() in {item.casefold() for item in profiles.names()}:
        raise c.Error(c.tr('A profile with this name already exists. Choose another name.',
                           'Профиль с таким именем уже есть. Выберите другое имя.'))
    profile = profiles.parse(c.read_text(src, 512 * 1024))
    profiles.require_same_ca(profile, profiles.get(c.load_json(c.SETTINGS)['selected']))
    inst.backup(extra=(target,))
    c.atomic(target, profile.text)
    print(c.tr(f'Imported {name}. The connection is unchanged.',
               f'Профиль {name} импортирован. Подключение не изменилось.'))


def import_directory(src, *, reviewed=None):
    require_managed()
    incoming = profiles.read_folder(src)
    if not incoming:
        raise c.Error(c.tr('No .ovpn files found in this folder.', 'В этой папке нет файлов .ovpn.'))
    if reviewed is not None and reviewed != incoming:
        raise c.Error(c.tr('The files changed. Scan the folder again.', 'Файлы изменились. Проверьте папку ещё раз.'))
    batch = {}
    seen = len(incoming)
    existing = {name.casefold(): name for name in profiles.names()}
    trusted = profiles.get(c.load_json(c.SETTINGS)['selected'])
    for name, profile in incoming.items():
        profiles.require_same_ca(profile, trusted)
        target = c.PROFILES / name
        if existing.get(name.casefold(), name) != name:
            raise c.Error(c.tr(f'{name} differs from an existing filename only in case. Rename it first.',
                               f'Имя {name} отличается от существующего только регистром. Переименуйте файл.'))
        if audit.found(target):
            if profiles.get(name) != profile:
                raise c.Error(c.tr(f'{name} already exists with different settings. No profiles imported.',
                                   f'Профиль {name} уже есть с другими настройками. Импорт отменён.'))
        else:
            batch[target] = profile.text
    if batch:
        def write_all():
            for path, text in batch.items():
                c.atomic(path, text)
        inst.transaction(write_all, extra=tuple(batch))
    added = len(batch)
    skipped = seen - added
    count = 'profile' if added == 1 else 'profiles'
    duplicate = 'duplicate' if skipped == 1 else 'duplicates'
    print(c.tr(f'Imported {added} {count}. Skipped {skipped} {duplicate}.',
               f'Добавлено профилей: {added}. Пропущено дубликатов: {skipped}.'))


def delete_profile(name):
    require_managed()
    name = c.profile_name(name)
    if c.load_json(c.SETTINGS)['selected'] == name:
        raise c.Error(c.tr('Select a different profile before deleting this one.',
                           'Перед удалением этого профиля выберите другой.'))
    if name not in profiles.names():
        raise c.Error(c.tr('Profile not found.', 'Профиль не найден.'))
    inst.backup()
    inst.remove_file(c.PROFILES / name)
    print(c.tr(f'Deleted {name}. A backup is available.',
               f'Профиль {name} удалён. Доступна резервная копия.'))


def check(stream=None, private=False, *, grouped=False):
    require_managed()
    results = []
    sections = {}

    def tr(english, russian):
        return english if private else c.tr(english, russian)

    failures_title = tr('Failed checks', 'Не пройдены')

    def probe(name, callback):
        try:
            callback()
            passed = True
        except ERRORS:
            passed = False
        results.append(passed)
        line = f'{"[ OK ]" if passed else "[FAIL]"} {name}'
        if grouped:
            sections.setdefault(section if passed else failures_title, []).append(line)
        else:
            print(line, file=stream)

    def equal(left, right):
        if left != right:
            raise c.Error(tr('Unexpected value.', 'Неожиданное значение.'))

    def all_profiles():
        trusted = profiles.get(cfg['selected'])
        for name in profiles.names():
            c.require_file_mode(c.PROFILES / name, 0o600)
            profiles.require_same_ca(profiles.get(name), trusted)

    def require_tunnel():
        equal(audit.found(c.PENDING) or audit.found(c.REMOVING), False)
        equal(healthy_status()[1], True)

    def protected_probe():
        require_tunnel()
        equal(bool(connect.public_ip()), True)

    def check_proxy():
        require_tunnel()
        inst.validate_mihomo(proxy, inst.tools(), account)

    def uid_route():
        routes = network.ip_json('route', 'get', '1.1.1.1', 'uid', str(account.pw_uid))
        if not routes or routes[0].get('dev') != cfg['network']['interface']:
            raise c.Error(tr('Unexpected proxy route.', 'Неожиданный маршрут прокси.'))

    def expected_guard():
        return network.rules(cfg['network'], account.pw_uid, profiles.get(cfg['selected']).endpoints,
                             network.dns_list(proxy))

    def expected_units():
        for unit, content in services.unit_texts(host.executable('mihomo')).items():
            equal(c.read_text(c.UNIT_DIR / unit), content)

    cfg = c.load_json(c.SETTINGS)
    proxy = c.load_json(c.MIHOMO)
    account = inst.proxy_account(False)
    section = tr('Network and VPN', 'Сеть и VPN')
    probe(tr('Interface and LAN access', 'Интерфейс и доступ к локальной сети'), inst.local_access)
    probe(tr('DNS backend', 'Системная служба DNS'), dns.backend)
    probe(tr('No interrupted operations', 'Нет прерванных операций'), lambda: equal(audit.found(c.PENDING), False))
    probe(tr('VPN process and recent tunnel check', 'Процесс VPN и последняя проверка туннеля'), require_tunnel)
    probe(tr('VPN DNS routing', 'Маршрутизация DNS через VPN'), dns.verify_route)
    probe(tr('HTTPS through the verified VPN', 'Доступ по HTTPS через проверенный VPN'), protected_probe)
    section = tr('Profiles and routing', 'Профили и маршрутизация')
    probe(tr('Mihomo configuration', 'Конфигурация Mihomo'),
          lambda: equal(proxy, mihomo.build(proxy['proxy-providers'], network.dns_list(proxy))))
    probe(tr('Proton TCP profiles', 'TCP-профили Proton VPN'), all_profiles)
    probe(tr('Selected profile', 'Выбранный профиль'),
          lambda: equal(c.read_text(c.ACTIVE), profiles.active_text(profiles.get(cfg['selected']))))
    probe(tr('Generated firewall rules', 'Созданные правила сетевого экрана'),
          lambda: equal(c.read_text(c.GUARD), expected_guard()))
    probe(tr('Firewall syntax and kernel support', 'Синтаксис правил и поддержка в ядре'),
          lambda: c.run('nft', '-c', '-f', c.GUARD))
    probe(tr('Live kill switch and active configuration', 'Защита от утечек и текущая конфигурация'), verified_guard)
    probe(tr('VPN routes', 'Маршруты VPN'), lambda: equal(network.tunnel_route(), True))
    probe(tr('Proxy route', 'Маршрут прокси'), uid_route)
    section = tr('Credentials and settings', 'Данные входа и настройки')
    probe(tr('OpenVPN credential permissions', 'Права доступа к данным входа OpenVPN'),
          lambda: c.require_file_mode(c.AUTH, 0o600))
    probe(tr('OpenVPN credential format', 'Формат данных входа OpenVPN'),
          lambda: inst.validate_auth(c.read_text(c.AUTH, 4096)))
    probe(tr('Mihomo permissions', 'Права доступа к файлу настроек Mihomo'),
          lambda: c.require_file_mode(c.MIHOMO, 0o640, account.pw_gid))
    probe(tr('Mihomo configuration test', 'Проверка конфигурации средствами Mihomo'), check_proxy)
    probe(tr('Logging settings', 'Настройки журнала событий'), eventlog.validate)
    section = tr('Services', 'Службы')
    probe(tr('Installed service definitions', 'Установленные файлы служб'), expected_units)
    probe(tr('Service syntax', 'Синтаксис файлов служб'), services.verify)
    for unit in c.UNITS:
        probe(unit, lambda: c.system('is-active', '--quiet', unit))
        probe(unit + tr(' enabled at boot', ' — автозапуск'),
              lambda: equal(c.system('is-enabled', unit).stdout.strip(), 'enabled'))
        if not c.OPENRC:
            probe(unit + tr(' loaded settings', ' — загруженные настройки'), lambda: services.check_loaded(unit))
    if grouped:
        failures = sections.pop(failures_title, [])
        if failures:
            sections[failures_title] = failures
        for title, lines in sections.items():
            print(':: ' + title, *lines, sep='\n', file=stream)
    score = f'{sum(results)}/{len(results)}'
    print(tr(f'{score} checks passed. VPN outage behavior was not tested.',
             f'{score} проверок пройдено. Поведение при обрыве VPN не проверялось.'), file=stream)
    return all(results)


def logs(command='show'):
    require_managed()
    if not logging_supported():
        raise c.Error(c.tr('Logging controls need the current services. Run ./tunvoy repair from this release.',
                           'Обновите службы для управления журналом. Выполните ./tunvoy repair из этого выпуска.'))
    if command in ('on', 'off'):
        mutate(lambda: eventlog.configure(command == 'on'), allow_pending=True)
        state = 'включена' if command == 'on' else 'выключена'
        print(c.tr(f'Event logging is {command}. No reconnect needed.',
                   f'Запись событий {state}. Переподключение не требуется.'))
        if command == 'off':
            print(c.tr('Saved events are kept until you clear them.',
                       'События сохранятся, пока вы не очистите журнал.'))
    elif command == 'clear':
        if not confirm(c.tr('Permanently clear saved Tunvoy events?', 'Безвозвратно удалить все события Tunvoy?')):
            return False
        mutate(eventlog.clear, allow_pending=True)
        print(c.tr('Saved events cleared.', 'Журнал событий очищен.'))
    elif command in ('show', 'status'):
        state = localized_state('On' if eventlog.enabled() else 'Off')
        print(c.tr('Event logging: ', 'Запись событий: ') + state)
        if command == 'show':
            lines = eventlog.recent()
            print('\n'.join(lines) if lines else c.tr('No saved events.', 'Нет сохранённых событий.'))
    else:
        raise c.Error(c.tr('Unknown log command.', 'Неизвестная команда журнала.'))
    return True


def export_report():
    require_managed()
    folder = c.ROOT / 'reports'
    c.ensure_dir(folder)
    output = io.StringIO()
    status(output, private=True)
    for name, flag in (('mihomo', '-v'), ('openvpn', '--version'), ('nft', '--version'), ('python3', '--version')):
        try:
            value = '.'.join(map(str, host.version(name, flag)))
        except (OSError, c.Error):
            value = 'unknown'
        print(f'{name} {value}', file=output)
    check(output, private=True)
    path = folder / datetime.now(timezone.utc).strftime('diagnostics-%Y%m%dT%H%M%S-%fZ.txt')
    c.atomic(path, output.getvalue())
    print(c.tr(f'Report saved to {path} (root only). Review it before sharing.',
               f'Отчёт сохранён в {path} и доступен только root. Проверьте его перед отправкой.'))


def reconnect(wait):
    require_managed()
    inst.local_access()
    if audit.found(c.PENDING):
        raise c.Error(c.tr('Run tunvoy recover first.', 'Сначала выполните tunvoy recover.'))
    name = c.profile_name(c.load_json(c.SETTINGS)['selected'])
    verified_guard()
    eventlog.record('restart')
    inst.stop_chain()
    inst.start_chain()
    inst.wait_connected(name, wait)


def recovery(wait, *, new_auth=False, replacement=None):
    inst.check_storage_paths()
    pending = c.load_json(c.PENDING)
    if replacement is not None and (pending.get('kind') != 'clean' or pending.get('saved') is not None):
        raise c.Error(c.tr('Subscription recovery is only available for a new installation.',
                           'Восстановление подписок доступно только при первой установке.'))
    if new_auth and pending.get('kind') != 'clean':
        raise c.Error(c.tr('--new-auth is only available during first installation recovery.',
                           'Параметр --new-auth доступен только при восстановлении первой установки.'))
    if pending.get('kind') == 'restore':
        inst.restore(pending['target'], wait)
        return
    if pending.get('kind') == 'managed':
        inst.restore(pending['backup'], wait)
        return
    if pending.get('kind') == 'clean':
        if inst.mode() == 'managed' and all(path.is_file() for path in (c.MIHOMO, c.ACTIVE, c.AUTH, c.GUARD)):
            if replacement is not None:
                inst.resume_clean(wait, replacement=replacement)
            else:
                inst.resume_clean(wait, new_auth=new_auth)
            return
        if new_auth or replacement is not None:
            raise c.Error(c.tr('Incomplete setup. Recover the interrupted operation before editing settings.',
                               'Настройка не завершена. Перед изменением параметров восстановите прерванную операцию.'))
        tables = c.run('nft', 'list', 'tables').stdout.splitlines()
        if not any(line.split()[:3] == ['table', 'inet', c.TABLE] for line in tables):
            if any(c.system('is-active', '--quiet', unit, check=False).returncode == 0 for unit in c.UNITS):
                raise c.Error(c.tr('Services are still running. Inspect this installation from a local console.',
                                   'Службы ещё работают. Проверьте установку с локальной консоли.'))
            manifest, entries = inst.manifest(pending['backup'])
            if manifest['kind'] != 'clean' or any(e['present'] for _, e, _ in entries):
                raise c.Error(c.tr('Unexpected backup contents. Review the installation locally.',
                                   'Неожиданное содержимое резервной копии. Проверьте установку с локальной консоли.'))
            for path, _, _ in entries:
                if manifest.get('standalone') and (path == c.BIN or path.parent == c.LIB / 'tunvoy_core'):
                    continue
                if path.is_file() and not path.is_symlink():
                    inst.remove_file(path)
            c.system('daemon-reload')
            inst.remove_file(c.PENDING)
            print(c.tr('Removed unfinished installation files. Reopen the menu for guided setup.',
                       'Файлы незавершённой установки удалены. Снова откройте меню для пошаговой настройки.'))
            return
    raise c.Error(c.tr('Recovery requires local review. Keep the kill switch and backups in place.',
                       'Для восстановления нужна проверка на месте. Оставьте защиту от утечек и резервные копии.'))


def mutate(callback, allow_pending=False):
    with c.lock():
        if audit.found(c.PENDING) and not allow_pending:
            raise c.Error(c.tr('An operation was interrupted. Run tunvoy recover first.',
                               'Операция прервана. Сначала выполните tunvoy recover.'))
        result = callback()
    screen.hold = screen.active
    return result


next_provider = inst.next_provider


def select_profile(wait):
    while True:
        if not screen.active:
            print(c.tr('\nSwitch Proton server', '\nСменить сервер Proton'))
        names, rows = profile_rows()
        folder = profiles.default_folder()
        scan = (c.tr('Scan for new profiles', 'Найти новые профили') if screen.active else
                c.tr(f'Scan {folder} for new profiles', f'Найти новые профили в папке {folder}'))
        rows.append(f'  {len(names)+1:>2}  {scan}')
        rows.append(c.tr(f'  {len(names)+2:>2}  Proton VPN settings  [NetShield and Accelerator]',
                         f'  {len(names)+2:>2}  Настройки Proton VPN  [NetShield и ускорение]'))
        name = screen.show(rows, items=[*names, import_default, protection])
        if name is protection:
            return protection(wait)
        if name is not import_default:
            break
        screen.start(c.tr('Scan profile folder', 'Проверить папку профилей'))
        import_default()
        if screen.hold:
            screen.pause()
        screen.start(c.tr('Switch Proton server', 'Сменить сервер Proton'))
    if name is None:
        return
    selected = c.profile_name(c.load_json(c.SETTINGS)['selected'])
    if name == selected:
        print(c.tr('Already selected. Choose Reconnect to start a new connection.',
                   'Этот сервер уже выбран. Для нового подключения выберите «Переподключиться».'))
        screen.hold = screen.active
        return
    screen.start(c.tr('Switch Proton server', 'Сменить сервер Proton'))
    if confirm(c.tr(f'Switch from {selected} to {name} and reconnect?',
                    f'Сменить сервер {selected} на {name} и переподключиться?')):
        def switch():
            if c.load_json(c.SETTINGS)['selected'] != selected:
                raise c.Error(c.tr('The selected profile changed. Choose again.',
                                   'Выбранный профиль изменился. Выберите его ещё раз.'))
            inst.switch(name, wait)
        mutate(switch)


def import_menu(folder=False):
    label = c.tr('folder', 'папке') if folder else c.tr('.ovpn file', 'файлу .ovpn')
    path = screen.ask(c.tr(f'Absolute path to the {label} (Enter to cancel): ',
                           f'Полный путь к {label} (Enter — отмена): '), limit=4094).strip()
    if not path:
        return
    if not Path(path).is_absolute():
        raise c.Error(c.tr('Enter an absolute path.', 'Укажите абсолютный путь.'))
    if folder:
        mutate(lambda: import_directory(Path(path)))
    else:
        name = screen.ask(c.tr('Save as (Enter to keep the filename): ',
                               'Новое имя файла (Enter — оставить текущее): '), limit=101).strip() or None
        mutate(lambda: import_profile(Path(path), name))


def remove_profile():
    names, rows = profile_rows()
    name = screen.show(rows, items=names)
    if not name:
        return
    screen.start(c.tr('Delete profile', 'Удаление профиля'))
    if confirm(c.tr(f'Delete {name}? A backup will be created first.',
                    f'Удалить {name}? Сначала будет создана резервная копия.')):
        mutate(lambda: delete_profile(name))


def provider_choice(providers):
    rows = []
    for number, (name, provider) in enumerate(providers.items(), 1):
        route = (c.tr('direct', 'напрямую') if provider['proxy'] == 'DIRECT' else
                 c.tr('via proxy', 'через прокси'))
        rows.append(f'  {number:>2}  {name}  ({route})')
    return screen.show(rows, items=list(providers), intro=(c.tr('Subscriptions', 'Подписки'),))


def subscription_link(providers, prompt):
    while True:
        try:
            value = inst.read_secret(prompt)
        except c.InputError as error:
            screen.problem(error)
            continue
        try:
            if not value:
                return ''
            value = c.checked_line(value, 4094).strip()
            mihomo.validate_url(value)
            if any(item['url'] == value for item in providers.values()):
                raise c.Error(c.tr('That subscription is already in the list.', 'Эта подписка уже есть в списке.'))
            return value
        except c.Error as error:
            if not screen.active:
                raise
            screen.problem(error)


def update_subscription(action, wait):
    inst.interactive_access()
    original = c.load_json(c.MIHOMO)
    cfg = mihomo.build(original['proxy-providers'], network.dns_list(original))
    providers = cfg['proxy-providers']

    def commit():
        if c.load_json(c.MIHOMO) != original:
            raise c.Error(c.tr('Another session changed the configuration. Try again.',
                               'Настройки изменились в другом сеансе. Повторите попытку.'))
        if action == 'refresh':
            verified_guard()
            mihomo.refresh(name)
            eventlog.record('refresh')
            print(c.tr('Mihomo accepted the refresh request.', 'Mihomo принял запрос на обновление.'))
        else:
            inst.change_subscriptions(cfg, wait)

    if action == 'dns':
        print(c.tr('Bootstrap DNS is used by Mihomo outside the VPN.',
                   'Mihomo обращается к начальному DNS вне VPN.'))
        print(c.tr(
            f'Use DNS over HTTPS such as {c.DEFAULT_DNS}. Bare IPv4 addresses enable plaintext DNS.',
            f'Используйте DNS через HTTPS, например {c.DEFAULT_DNS}. С обычными IPv4-адресами запросы идут без шифрования.'))
        print(c.tr('Current servers:', 'Текущие серверы  '), ' '.join(network.dns_list(cfg)))
        while True:
            raw = screen.ask(c.tr('New resolvers separated by spaces (Enter to cancel): ',
                                  'Новые серверы через пробел (Enter — отмена): '), limit=1024).split()
            if not raw:
                return
            try:
                servers = network.dns_list({'dns': {'default-nameserver': raw}})
                break
            except c.Error as error:
                if not screen.active:
                    raise
                screen.problem(error)
        if not servers[0].startswith('https://'):
            print(c.tr('WARNING: Bootstrap DNS queries will be sent unencrypted.',
                       'Внимание! Запросы к начальному DNS будут отправляться без шифрования.'))
        cfg = mihomo.build(providers, servers)
    elif action == 'add':
        if len(providers) >= 32:
            raise c.Error(c.tr('You already have 32 subscriptions.', 'Уже добавлено 32 подписки.'))
        value = subscription_link(providers, c.tr(
            'HTTPS subscription URL (hidden, Enter to cancel): ',
            'HTTPS-ссылка на подписку (ввод скрыт, Enter — отмена): '))
        if not value:
            return
        key = next_provider(providers)
        providers[key] = mihomo.provider(key, value)
    else:
        name = provider_choice(providers)
        if not name:
            return
        if action == 'refresh':
            mutate(commit)
            return
        if action == 'route':
            route = pick(['DIRECT', 'Tunvoy'], c.tr(
                '1  Direct    2  Via proxy    0  Back\nChoose: ',
                '1  Напрямую    2  Через прокси    0  Назад\nВыбор: '))
            if route is None or route == providers[name]['proxy']:
                return
            if route == 'Tunvoy':
                cache = c.STATE / 'providers' / f'{name}.yaml'
                if cache.is_symlink() or not cache.is_file() or not cache.stat().st_size:
                    raise c.Error(c.tr(
                        'Refresh directly first. A cached proxy list is required.',
                        'Сначала обновите подписку напрямую, чтобы сохранить список прокси в кэше.'))
                print(c.tr('Switch back to Direct if all cached nodes become unreachable.',
                           'Если все узлы в кэше станут недоступны, вернитесь к обновлению напрямую.'))
            providers[name]['proxy'] = route
        elif action == 'remove':
            if len(providers) == 1:
                raise c.Error(c.tr('Keep at least one subscription.', 'Оставьте хотя бы одну подписку.'))
            del providers[name]
            print(c.tr(f'Removing {name}.', f'Подписка {name} будет удалена.'))
        elif action == 'replace':
            value = subscription_link(providers, c.tr(
                'New HTTPS URL (hidden, Enter to cancel): ',
                'Новая HTTPS-ссылка (ввод скрыт, Enter — отмена): '))
            if not value:
                return
            key = next_provider(providers)
            providers[key] = mihomo.provider(key, value)
            del providers[name]
            print(c.tr(f'{key} will replace {name} with a fresh cache and direct updates.',
                       f'Вместо {name} будет добавлена подписка {key} с новым кэшем и прямым обновлением.'))
        else:
            raise c.Error(c.tr('Unknown subscription action.', 'Неизвестное действие с подпиской.'))
    inst.interactive_access()
    if confirm(c.tr('Save changes and reconnect?', 'Сохранить изменения и переподключиться?')):
        mutate(commit)


def restore_saved(wait, name=None):
    mode = inst.mode()
    if mode not in ('managed', 'clean'):
        raise c.Error(c.tr('Finish recovery before restoring saved backups.',
                           'Завершите прерванную операцию перед восстановлением из резервной копии.'))
    saved = removed_backup.available()
    if name is None:
        if not saved:
            print(c.tr('No saved uninstall backups.', 'Нет резервных копий, сохранённых при удалении Tunvoy.'))
            screen.hold = screen.active
            return False
        name = screen.show([f'  {n:>2}  {item}' for n, item in enumerate(saved, 1)], items=saved)
        if name is None:
            return False
    if name not in saved:
        raise c.Error(c.tr('Unknown uninstall backup ID.',
                           'Неизвестный номер резервной копии, сохранённой при удалении Tunvoy.'))
    identity = removed_backup.verify(name)
    print(c.tr(
        f'Restore {name}, including credentials, subscriptions, profiles and the saved logging preference?',
        f'Восстановить {name}, включая данные входа, подписки, профили и настройку журнала событий?'))
    if mode == 'clean':
        print(c.tr('Tunvoy will install the services and reconnect with the saved settings.',
                   'Tunvoy установит службы и подключится с сохранёнными настройками.'))
    else:
        print(c.tr(
            'Tunvoy will import backup history, save the current configuration and reconnect.',
            'Tunvoy импортирует историю резервных копий, сохранит текущие настройки и переподключится.'))
    confirm_network()

    def apply():
        if mode != inst.mode() or name not in removed_backup.available() or removed_backup.verify(name) != identity:
            raise c.Error(c.tr('The installation or backup changed. Choose again.',
                               'Состояние установки или резервная копия изменились. Повторите выбор.'))
        if mode == 'clean':
            return inst.setup(wait, saved=name)
        key = removed_backup.import_saved(name)
        inst.restore(key, wait, snapshot=True)

    mutate(apply)
    return True


def uninstall_menu():
    if uninstall.run():
        screen.hold = screen.active
        return EXIT_MENU


def restore_menu(wait):
    names = inst.list_backups(restorable_only=True)
    if not names:
        print(c.tr('No restorable backups.', 'Нет резервных копий для восстановления.'))
        screen.hold = screen.active
        return
    name = screen.show([f'  {n:>2}  {item}' for n, item in enumerate(names, 1)], items=names)
    if name:
        print(c.tr(f'Restore {name}? The current configuration will be backed up first.',
                   f'Восстановить {name}? Сначала будет создана резервная копия текущих настроек.'))
        confirm_network()
        mutate(lambda: inst.restore(name, wait, snapshot=True))


def preflight_menu():
    value = screen.ask(c.tr('Absolute path to a .ovpn file (Enter for default checks): ',
                            'Полный путь к файлу .ovpn (Enter — стандартная проверка): '), limit=4094).strip()
    if value and not Path(value).is_absolute():
        raise c.Error(c.tr('Enter an absolute path or press Enter for default checks.',
                           'Укажите абсолютный путь или нажмите Enter для стандартной проверки.'))
    with c.lock():
        inst.preflight(Path(value) if value else None)
    screen.hold = screen.active


def install(wait, expected, deps=False):
    def apply():
        if inst.mode() != expected:
            raise c.Error(c.tr('Installation state changed. Check tunvoy status.',
                               'Состояние установки изменилось. Выполните tunvoy status.'))
        inst.setup(wait, deps)

    if inst.mode() != expected:
        raise c.Error(c.tr(
            'Use install on a clean host or repair on an existing Tunvoy installation.',
            'Для новой установки используйте install, для восстановления установленного Tunvoy — repair.'))
    confirm_network()
    mutate(apply)


def recover(wait, *, new_auth=False):
    if not audit.found(c.PENDING):
        raise c.Error(c.tr('There is no interrupted operation to recover.',
                           'Нет прерванных операций для восстановления.'))
    inst.interactive_access()
    confirm_network()
    mutate(lambda: recovery(wait, new_auth=new_auth), allow_pending=True)


def restart(wait):
    if confirm(c.tr('Reconnect Mihomo and Proton VPN? The tunnel will briefly disconnect.',
                    'Переподключить Mihomo и Proton VPN? Туннель ненадолго отключится.')):
        mutate(lambda: reconnect(wait))
        return True
    return False


def show_error(error):
    if isinstance(error, network.MissingSSH):
        if screen.active:
            screen.start(c.tr('SSH access', 'Доступ по SSH'))
            screen.problem(c.tr('SSH_CONNECTION is missing.', 'Переменная SSH_CONNECTION отсутствует.'))
            screen.note(c.tr('Exit with Q. Run tunvoy without sudo in the original LAN SSH shell, or use',
                             'Нажмите Q. В исходном сеансе SSH по локальной сети запустите tunvoy без sudo или выполните команду'), '1;33')
            print()
            print('  ' + network.SSH_COMMAND)
            print()
            screen.note(c.tr(
                'If this persists, reconnect over the same private LAN or use the local console.',
                'Если ошибка повторится, подключитесь по той же локальной сети или используйте локальную консоль.'))
        else:
            print(str(error), file=sys.stderr)
        return
    if isinstance(error, c.Error):
        message = str(error)
    elif isinstance(error, FileNotFoundError):
        message = c.tr('File or command not found. Check the path and run tunvoy audit.',
                       'Файл или команда не найдены. Проверьте путь и выполните tunvoy audit.')
    elif isinstance(error, PermissionError):
        message = c.tr('Permission denied. Check the file owner and access rights.',
                       'Доступ запрещён. Проверьте владельца файла и права доступа.')
    elif isinstance(error, OSError):
        message = c.tr(
            f'System operation failed (error {error.errno}). Check storage and permissions.',
            f'Системная ошибка {error.errno}. Проверьте свободное место на диске и права доступа.')
    else:
        message = c.tr('Invalid or incomplete data. Check tunvoy status and run tunvoy audit.',
                       'Неверные или неполные данные. Выполните tunvoy status и tunvoy audit.')
    screen.problem(message)


def choose(actions, *, home=False):
    start = 0 if home and actions[0][0] == GUIDE else 1
    shortcuts = {}
    if not screen.active or screen.height >= 22 or not home:
        print()
    for number, (label, callback) in enumerate(actions, start):
        shortcuts[str(number)] = label, callback
        screen.option(number, label)
    if home:
        if screen.active:
            if screen.height >= 25:
                print()
            if screen.height >= 20:
                screen.rule()
            commands = [('R', c.tr('Refresh screen', 'Обновить экран')), ('L', 'Language / Язык')]
            if screen.problems:
                commands.append(('E', c.tr('Errors', 'Ошибки')))
            commands.append(('Q', c.tr('Exit', 'Выход')))
            labels = 2 + sum(len(text) + 5 for _, text in commands)
            gap = '    ' if labels + 4 * (len(commands) - 1) < screen.width else '  '
            if labels + len(gap) * (len(commands) - 1) >= screen.width:
                commands[1] = 'L', 'EN / RU'
            length = 0
            for key, text in commands:
                size = len(text) + 5
                if length and length + len(gap) + size > screen.width - 1:
                    print()
                    length = 0
                prefix = gap if length else '  '
                print(prefix + screen.paint(f' {key} ', 'key') + '  ' + text, end='')
                length += len(prefix) + size
            print()
        else:
            print(c.tr('  R  Refresh screen', '  R  Обновить экран'))
            print('  L  Language / Язык')
            if screen.problems:
                print(c.tr('  E  Recent errors', '  E  Последние ошибки'))
            print(c.tr('  Q  Exit', '  Q  Выход'))
    else:
        screen.option('0', c.tr('Back', 'Назад'))
    prompt = ('  ' if screen.active else '') + c.tr('Choose: ', 'Выбор: ')
    if screen.active and screen.height >= 23:
        print()
    while True:
        choice = screen.ask(screen.paint(prompt, '1;36')).strip().lower()
        if home and choice == 'l':
            return select_language
        if home and choice == 'e' and screen.problems:
            return screen.show_problems
        if home and choice == 'r':
            return lambda: None
        if choice == 'q' or (start == 1 and choice in ('', '0')):
            return None
        if choice in shortcuts:
            label, action = shortcuts[choice]
            return lambda: screen.invoke(label, action)
        warning = (c.tr('Choose a listed number or Q to exit.', 'Выберите пункт меню или нажмите Q для выхода.')
                   if home else c.tr('Choose a listed number or 0 to go back.', 'Введите номер пункта или 0 для возврата.'))
        if screen.active:
            print('\033[1A\r\033[2K', end='')
            prompt = c.tr('  Invalid choice. Choose: ', '  Такого пункта нет. Выбор: ')
        else:
            print(warning)


def submenu(title, actions, *, detail=''):
    while True:
        try:
            if screen.active:
                screen.start(title)
            else:
                print(f'\n{title}')
            if detail:
                print('  ' + detail)
            action = choose(actions)
            if action is None:
                return
            result = action()
            if result is EXIT_MENU:
                return EXIT_MENU
            if result is RETURN_HOME:
                return
        except ERRORS as error:
            show_error(error)
            screen.pause()
            if audit.found(c.REMOVING) or audit.found(c.PENDING):
                return
        except KeyboardInterrupt:
            print(c.tr('\nCancelled.', '\nОтменено.'))
            return


def copy_profiles():
    if first_run.copy_folder(screen):
        import_default()


def import_default():
    folder = profiles.default_folder()
    batch = first_run.scan(screen)
    if not batch:
        return
    if screen.active:
        screen.start(c.tr('Profiles found', 'Найденные профили'))
        screen.listing(list(batch))
    else:
        print(c.tr('\nProfiles found', '\nНайденные профили'))
        for name in batch:
            print('  ' + name)
    if confirm(c.tr(
        'Import new profiles? Identical copies are skipped. The active server stays the same.',
        'Импортировать новые профили? Дубликаты будут пропущены. Текущий сервер не изменится.')):
        mutate(lambda: import_directory(folder, reviewed=batch))


def protection(wait):
    inst.interactive_access()
    with c.lock():
        require_managed()
        original = proton.saved()
        current = proton.settings(original)
    choice = proton.select(screen, current)
    if choice is None or choice == current:
        return
    updated = proton.change(original, *choice)
    screen.start(c.tr('Review Proton VPN settings', 'Проверка настроек Proton VPN'))
    screen.field('NetShield', proton.labels()[choice[0]])
    screen.field(c.tr('Accelerator', 'Ускорение'), proton.accelerator()[choice[1]])
    screen.note(c.tr('Tunvoy will back up the current login and reconnect the VPN.',
                     'Tunvoy сохранит резервную копию данных входа и переподключит VPN.'))
    screen.note(c.tr('Keep local access available. SSH may disconnect.',
                     'Сохраните локальный доступ. Соединение SSH может прерваться.'), '1;33')
    if not confirm(c.tr('Apply to all Proton profiles and reconnect?',
                        'Применить ко всем профилям Proton и переподключиться?')):
        return

    def apply():
        require_managed()
        inst.local_access()
        verified_guard()
        if proton.saved() != original:
            raise c.Error(c.tr('The login changed in another session. Choose again.',
                               'Данные входа изменились в другом сеансе. Повторите выбор.'))
        inst.change_auth(updated, wait)

    screen.start(c.tr('Reconnecting', 'Переподключение'))
    mutate(apply)
    screen.note(c.tr('VPN reconnected. Proton VPN login settings saved.',
                     'VPN подключён повторно. Настройки входа в Proton VPN сохранены.'))
    screen.note(c.tr('OpenVPN does not confirm server-side filtering or acceleration.',
                     'OpenVPN не подтверждает работу фильтра и ускорения на сервере.'), '2')
    return RETURN_HOME


def change_login(wait):
    inst.interactive_access()
    auth = first_run.credentials(screen)
    if not auth:
        return
    inst.interactive_access()
    original = proton.saved()
    auth = proton.inherit(auth, original)
    shield, disabled = proton.settings(auth)
    screen.note(c.tr('NetShield login setting: ', 'Режим NetShield  ') + proton.labels()[shield])
    screen.note(c.tr('VPN Accelerator: ', 'Ускорение VPN    ') + proton.accelerator()[disabled])
    if confirm(c.tr('Save this OpenVPN login and reconnect? A backup will be created.',
                    'Сохранить эти данные OpenVPN и переподключиться? Будет создана резервная копия.')):
        def apply():
            require_managed()
            verified_guard()
            if proton.saved() != original:
                raise c.Error(c.tr('The login changed in another session. Try again.',
                                   'Данные входа изменились в другом сеансе. Повторите попытку.'))
            inst.change_auth(auth, wait)
        mutate(apply)


def profile_menu(wait=240):
    submenu(c.tr('Proton profiles, login and settings', 'Профили, вход и настройки Proton'), [
        (c.tr('List profiles', 'Список профилей'), show_profiles),
        (c.tr('Scan profile folder', 'Проверить папку профилей'), import_default),
        (c.tr('Copy from another folder', 'Скопировать из другой папки'), copy_profiles),
        (c.tr('Import one file', 'Импортировать один файл'), import_menu),
        (c.tr('Delete a profile', 'Удалить профиль'), remove_profile),
        (c.tr('Change OpenVPN login', 'Изменить данные входа OpenVPN'), lambda: change_login(wait)),
        (c.tr('Proton VPN settings', 'Настройки Proton VPN') + '  [NetShield and Accelerator]',
         lambda: protection(wait)),
    ], detail=c.tr('Folder  ', 'Папка  ') + str(profiles.default_folder()))


def subscription_menu(wait):
    options = [
        (c.tr('Refresh now', 'Обновить сейчас'), 'refresh'),
        (c.tr('Add a subscription', 'Добавить подписку'), 'add'),
        (c.tr('Replace a URL', 'Заменить ссылку'), 'replace'),
        (c.tr('Remove a subscription', 'Удалить подписку'), 'remove'),
        (c.tr('Change update route', 'Изменить маршрут обновления'), 'route'),
        (c.tr('Change bootstrap DNS', 'Изменить начальный DNS'), 'dns'),
    ]
    submenu(c.tr('Subscriptions and DNS', 'Подписки и DNS'), [
        (label, lambda key=key: update_subscription(key, wait)) for label, key in options
    ])


def log_menu():
    if not logging_supported():
        raise c.Error(c.tr('Update Tunvoy first. Choose Maintenance, then Repair or update Tunvoy.',
                           'Сначала обновите Tunvoy. Откройте «Обслуживание» и выберите «Восстановить Tunvoy».'))
    while True:
        state = logging_state()
        if screen.active:
            screen.start(c.tr('Event logs', 'Журнал событий'))
            screen.field(c.tr('Recording', 'Запись'), localized_state(state))
        else:
            print(c.tr(f'\nEvent logging   {state}', f'\nЖурнал событий   {localized_state(state)}'))
        print(c.tr('Only timestamps and connection events are saved.',
                   'Сохраняются только время и события подключения.'))
        if state != 'Off':
            print(c.tr('Turning logging off keeps saved events.',
                       'При отключении записи сохранённые события останутся в журнале.'))
        next_mode = 'on' if state == 'Off' else 'off'
        action = choose([
            (c.tr('Turn logging ' + next_mode, 'Включить запись' if next_mode == 'on' else 'Выключить запись'),
             lambda: logs(next_mode)),
            (c.tr('View recent events', 'Последние события'), lambda: screen.report(logs)),
            (c.tr('Clear saved events', 'Очистить журнал событий'), lambda: logs('clear')),
        ])
        if action is None:
            return
        action()


def maintenance(wait):
    return submenu(c.tr('Maintenance', 'Обслуживание'), [
        (c.tr('Connection details', 'Сведения о подключении'), lambda: screen.report(status)),
        (c.tr('Run health checks', 'Проверить работу Tunvoy'), lambda: screen.report(check)),
        (c.tr('Create a backup', 'Создать резервную копию'), lambda: mutate(inst.backup)),
        (c.tr('Restore a backup', 'Восстановить из резервной копии'), lambda: restore_menu(wait)),
        (c.tr('Export diagnostics', 'Экспортировать диагностику'), lambda: mutate(export_report)),
        (c.tr('Inspect this host', 'Проверить систему'), lambda: screen.report(audit.inventory)),
        (c.tr('Test installation requirements', 'Проверить требования к установке'), preflight_menu),
        (c.tr('Repair Tunvoy', 'Восстановить Tunvoy'), lambda: install(wait, 'managed')),
        (c.tr('Restore a saved uninstall backup',
              'Восстановить копию, сохранённую при удалении'), lambda: restore_saved(wait)),
        (c.tr('Uninstall Tunvoy', 'Удалить Tunvoy'), uninstall_menu),
    ])


def install_manager(deps=False):
    with c.lock():
        if inst.mode() != 'clean' or audit.found(c.PENDING):
            raise c.Error(c.tr('The host is not ready for a new manager. Run tunvoy audit.',
                               'Система не готова к установке Tunvoy. Выполните tunvoy audit.'))
        if deps:
            inst.tools(True)
        folder = profiles.ensure_folder()
        inst.install_manager()
    print(c.tr(f'Tunvoy {VERSION} installed. VPN setup is still required.',
               f'Tunvoy {VERSION} установлен. Осталось настроить VPN.'))
    if not deps:
        print(c.tr('Network settings are unchanged.', 'Сетевые настройки не изменились.'))
    first_run.folder_help(folder)
    print(c.tr('Open the menu and choose 0 for guided setup or configure each item separately.',
               'Откройте меню. Выберите 0 для запуска мастера или настройте каждый пункт отдельно.'))
    print(f'  {c.BIN}')


def connect_initial(draft, wait, guided=False):
    inst.interactive_access()
    if guided:
        if not draft.guided():
            return
        inst.interactive_access()
    prepare = getattr(draft, 'prepare', None)
    if prepare and draft.selected and draft.auth and draft.urls:
        draft.validated()
        prepare()
        inst.interactive_access()
        screen.start(c.tr('5 of 5  /  Review and connect', '5 из 5  /  Проверка и подключение') if guided else c.tr('Review and connect', 'Проверка и подключение'))
    if not draft.review():
        screen.hold = screen.active
        return
    question = c.tr('Connect now? SSH may disconnect.', 'Подключиться? Связь по SSH может прерваться.') if screen.compact else c.tr('Apply these settings and connect now? This may interrupt SSH.', 'Применить настройки и подключиться? Связь по SSH может прерваться.')
    if not confirm(question):
        print(c.tr('No network changes made. Edit your settings or choose 2 to review again.',
                   'Сеть без изменений. Измените настройки или нажмите 2 для повторной проверки.'))
        screen.hold = screen.active
        return

    phases = [('validate', c.tr('Configuration', 'Настройки')), ('files', c.tr('Program files', 'Файлы')), ('firewall', c.tr('Kill switch', 'Защита от утечек')),
              ('tunnel', c.tr('VPN tunnel', 'Туннель VPN')), ('checks', c.tr('Health checks', 'Проверки'))]
    output = sys.stdout

    def progress(key):
        with redirect_stdout(output):
            screen.start(c.tr('Connecting', 'Подключение'))
            first_run.full_value(screen, c.tr('Proton server', 'Сервер Proton'), draft.selected)
            print()
            for name, title in phases:
                if name == key:
                    status = (c.tr('Waiting for the tunnel...', 'Ожидание туннеля…') if key == 'tunnel'
                              else c.tr('Working...', 'Выполняется…'))
                    first_run.full_value(screen, title, status, '1;36')
                    break
                first_run.full_value(screen, title, c.tr('Done', 'Готово'), '32')
            print()
            screen.note(c.tr('Keep this session open until the checks finish.',
                             'Не закрывайте сеанс до завершения проверок.'), '2')
            screen.note(c.tr('You can run tunvoy status in a second LAN session.',
                             'В другом сеансе по локальной сети можно выполнить tunvoy status.'), '2')
            output.flush()

    def apply():
        if inst.mode() != 'clean':
            raise c.Error(c.tr('Another session changed the installation. Reopen the menu.',
                               'Установка изменилась в другом сеансе. Откройте меню заново.'))
        if prepare and (not inst.retained() or c.load_json(c.LIB / 'standalone.json') != inst.release_hashes()):
            raise c.Error(c.tr('The installed manager changed. Reopen Tunvoy and review the installation.',
                               'Программа изменилась. Откройте Tunvoy заново и проверьте установку.'))
        inst.setup(wait, initial=draft, progress=progress if screen.active else None)

    log = io.StringIO()
    try:
        with redirect_stdout(log if screen.active else output):
            mutate(apply)
    except BaseException:
        if screen.active:
            screen.start(c.tr('Setup interrupted', 'Установка прервана'))
            for line in dict.fromkeys(log.getvalue().splitlines()):
                screen.note(line)
        raise
    if screen.active:
        progress('checks')
    initial_checks(draft, log.getvalue())


def initial_checks(draft=None, log=''):
    report = io.StringIO()
    success = check(stream=report)
    rows = report.getvalue().splitlines()
    if screen.active:
        while True:
            screen.start(c.tr('Setup complete', 'Настройка завершена') if success else c.tr('Check the connection', 'Проверьте подключение'))
            if success:
                screen.connection('Connected', 'Verified')
            if draft:
                first_run.full_value(screen, c.tr('Proton server', 'Сервер Proton'), draft.selected)
                screen.field(c.tr('Profiles', 'Профили'), len(draft.items))
            if rows:
                screen.field(c.tr('Health checks', 'Проверки'), rows[-1].split('. ')[0], '1;32' if success else '1;31')
            print()
            if not success:
                for row in rows:
                    if row.startswith('[FAIL]'):
                        screen.note(row[7:], '31')
                screen.note(c.tr('Do not rely on this connection. Review the failed checks.',
                                 'Соединение ненадёжно. Посмотрите, какие проверки не пройдены.'), '1;33')
            screen.note(c.tr('VPN outage behavior was not tested.', 'Поведение при обрыве VPN не проверялось.'), '2')
            for line in dict.fromkeys(log.splitlines()):
                if line.startswith(('[WARN', 'WARNING', 'Backup saved:', 'ВНИМАНИЕ', 'Внимание!', 'Резервная копия сохранена:')):
                    screen.note(line, '33' if not line.startswith(('Backup', 'Резервная копия')) else '2')
            print()
            screen.rule()
            screen.option('D', c.tr('View health checks', 'Результаты проверок'))
            while True:
                answer = screen.ask(screen.paint(c.tr('  Enter for the main menu, D for details: ', '  Enter — главное меню, D — подробности: '), '1;36')).strip().lower()
                if answer in ('', 'd'):
                    break
                screen.problem(c.tr('Choose D for details or press Enter to continue.',
                                    'Нажмите D для подробностей или Enter для продолжения.'))
            if not answer:
                screen.hold = False
                return
            screen.start(c.tr('Health checks', 'Проверки'))
            screen.show(rows[:-1], summary=rows[-1] if rows else '')
    for line in rows:
        if not line.startswith('[ OK ]'):
            print(line)
    if not success:
        print(c.tr('Do not rely on this connection. Open Maintenance > Run health checks.',
                   'Соединение ненадёжно. Откройте «Обслуживание» → «Проверить работу Tunvoy».'))
    else:
        print(c.tr('To add servers later, copy .ovpn files into the same folder and choose 1 to scan it.',
                   'Чтобы добавить серверы, скопируйте файлы .ovpn в ту же папку и выберите 1 для поиска.'))


def retry_subscriptions(wait):
    inst.interactive_access()
    print(c.tr('Replace the initial subscription list and retry setup with a fresh cache.',
               'Замените список подписок и повторите настройку с пустым кешем.'))
    values = first_run.subscriptions(screen)
    if not values:
        return
    inst.interactive_access()
    confirm_network()
    mutate(lambda: recovery(wait, replacement=values), allow_pending=True)


def initial_subscriptions(draft):
    inst.interactive_access()
    return submenu(c.tr('Subscriptions and DNS', 'Подписки и DNS'), [
        (c.tr('Enter subscription links', 'Ввести ссылки на подписки'), draft.links),
        (c.tr('Change bootstrap DNS', 'Изменить начальный DNS'), draft.resolvers),
    ])


def first_actions(wait, draft):
    saved = audit.found(removed_backup.BASE)
    kept = inst.retained()
    if screen.active:
        screen.field('VPN', c.tr('Not configured', 'Не настроен'), '33')
    else:
        print(c.tr('First setup   |   VPN not configured', 'Первая настройка   |   VPN не настроен'))
    print(c.tr('  Profile folder  ', '  Папка профилей  ') + str(profiles.default_folder()))
    if network.ssh_session() and not os.getenv('SSH_CONNECTION', '').strip():
        screen.note(c.tr('Exit with Q. Run tunvoy without sudo in the original LAN SSH shell, or use',
                         'Нажмите Q. Запустите tunvoy без sudo в исходном сеансе SSH по локальной сети или выполните'), '1;33')
        print('  ' + network.SSH_COMMAND)
    elif screen.compact:
        screen.note(c.tr('Add Linux TCP .ovpn files here.', 'Добавьте сюда профили Linux TCP в формате .ovpn.'))
    else:
        screen.note(c.tr('Use 0 for guided setup. Choose D there to copy an existing folder.',
                         '0 — мастер настройки. В мастере нажмите D, чтобы скопировать профили.'))
        screen.note(c.tr('Choices stay in memory until you connect or exit.',
                         'До подключения настройки хранятся в памяти. При выходе они сбросятся.'))
    if saved:
        print(c.tr('  A saved backup is available in Maintenance.',
                   '  В разделе «Обслуживание» есть резервная копия.'))
    options = [
        (c.tr('Inspect this host', 'Проверить систему'), lambda: screen.report(audit.inventory)),
        (c.tr('Test installation requirements', 'Проверить требования к установке'), preflight_menu),
        (c.tr('Install missing dependencies', 'Установить недостающие зависимости'), lambda: mutate(lambda: inst.tools(True))),
    ]
    if saved:
        options.append((c.tr('Install from a saved backup', 'Установить из резервной копии'), lambda: RETURN_HOME if restore_saved(wait) else None))
    if kept or saved:
        options.append((c.tr('Remove retained files', 'Удалить оставшиеся файлы') if saved else c.tr('Uninstall the manager', 'Удалить менеджер'), uninstall_menu))
    if kept:
        options.append((c.tr('Updates', 'Обновления'), lambda: updates.menu(wait)))
    actions = [
        (GUIDE, lambda: connect_initial(draft, wait, guided=True)),
        (c.tr('Proton server  [', 'Сервер Proton  [') + (draft.selected or 'Choose from folder') + ']', draft.choose_server),
        (c.tr('Review and connect', 'Проверка и подключение'), lambda: connect_initial(draft, wait)),
        (c.tr('OpenVPN login  [', 'Вход в OpenVPN  [') + ('Ready' if draft.auth else 'Required') + ']', draft.login),
        (c.tr('Subscriptions and DNS  [', 'Подписки и DNS  [') + (str(len(draft.urls)) if draft.urls else 'Required') + ']', lambda: initial_subscriptions(draft)),
        (c.tr('Event logs  [', 'Журнал событий  [') + ('On' if draft.logging else 'Off') + ']', draft.toggle_logs),
        (c.tr('Maintenance', 'Обслуживание'), lambda: submenu(c.tr('Maintenance', 'Обслуживание'), options)),
        (c.tr('Proton VPN settings  [NetShield and Accelerator]', 'Настройки Proton VPN  [NetShield и ускорение]'), draft.protection),
    ]
    return actions


def home_actions(wait, draft=None):
    if screen.active:
        screen.start(c.tr('Overview', 'Главное меню'))
    else:
        print(f'\nTunvoy {VERSION}')
    if audit.found(c.REMOVING):
        print(c.tr('Uninstall was interrupted. Do not reboot until it finishes.',
                   'Удаление прервано. Не перезагружайте систему до его завершения.'))
        return [(c.tr('Resume uninstall', 'Продолжить удаление'), uninstall_menu), (c.tr('Inspect this host', 'Проверить систему'), lambda: screen.report(audit.inventory))]
    mode = inst.mode()
    if audit.found(c.PENDING):
        print(c.tr('An operation was interrupted. Recover before making network changes.',
                   'Операция прервана. Выполните восстановление до изменения настроек сети.'))
        actions = [(c.tr('Recover interrupted operation', 'Восстановить после сбоя'), lambda: recover(wait))]
        if mode == 'managed':
            try:
                pending = c.load_json(c.PENDING)
                if pending.get('kind') == 'clean':
                    actions.append((c.tr('Recover with new VPN credentials',
                                         'Восстановить с новыми данными входа в VPN'), lambda: recover(wait, new_auth=True)))
                    if pending.get('saved') is None:
                        actions.append((c.tr('Replace subscriptions and retry', 'Заменить подписки и повторить'), lambda: retry_subscriptions(wait)))
            except ERRORS:
                print(c.tr('Recovery data is unreadable. Inspect this host first.',
                           'Не удалось прочитать данные восстановления. Сначала проверьте систему.'))
            if logging_supported():
                actions.append((c.tr('Event logs', 'Журнал событий'), log_menu))
        return [*actions, (c.tr('Inspect this host', 'Проверить систему'), lambda: screen.report(audit.inventory))]
    if mode == 'clean':
        return first_actions(wait, draft or first_run.Draft(screen))
    if mode != 'managed':
        print(c.tr('Incomplete installation. Inspect this host before making changes.',
                   'Установка не завершена. Проверьте систему перед изменениями.'))
        actions = [(c.tr('Inspect this host', 'Проверить систему'), lambda: screen.report(audit.inventory))]
        if inst.list_backups(restorable_only=True):
            actions.append((c.tr('Restore a backup', 'Восстановить из резервной копии'), lambda: restore_menu(wait)))
        return actions
    selection = c.tr('Unavailable', 'Нет данных')
    try:
        selected = c.profile_name(c.load_json(c.SETTINGS)['selected'])
        tunnel, guard, _ = connection()
        selection = nodes.summary(connected=tunnel == 'Connected' and guard == 'Verified')
        screen.connection(tunnel, guard)
        if sys.stdout.isatty() and sys.stdin.isatty():
            node_name, provider = proxy_details(tunnel, guard)
            screen.field(c.tr('Mihomo node', 'Узел Mihomo'), node_name if provider else localized_state(node_name), '1;36' if provider else '33')
            screen.field(c.tr('Subscription', 'Подписка'), provider or '-', '1')
        screen.field('Proton VPN', selected)
        if not screen.active or screen.height >= 27:
            shield, accelerator = proton.summary()
            screen.field('NetShield', shield + c.tr(' (login setting)', ' (при входе)'))
            screen.field('VPN Accelerator', accelerator + c.tr(' (login setting)', ' (при входе)'))
        elif screen.height >= 24 and screen.width >= 67:
            shield, accelerator = proton.summary()
            short = c.tr('Full', 'Полная') if shield == proton.short()[2] else shield
            screen.field(c.tr('Login settings', 'При входе'), c.tr(f'NetShield: {short}    VPN Accelerator: {accelerator}',
                                                f'NetShield: {short}    Ускорение: {accelerator}'))
        if guard != 'Verified':
            print(c.tr('  WARNING: Do not rely on this connection.',
                       '  ВНИМАНИЕ! Не полагайтесь на это соединение.'))
    except ERRORS:
        print(c.tr('Cannot verify this connection. Check Maintenance.',
                   'Не удалось проверить соединение. Откройте «Обслуживание».'))
    return [
        (c.tr('Switch Proton server', 'Сменить сервер Proton'), lambda: select_profile(wait)),
        (c.tr('Reconnect', 'Переподключиться'), lambda: restart(wait)),
        (c.tr('Proton profiles, login and settings', 'Профили, вход и настройки Proton'), lambda: profile_menu(wait)),
        (c.tr('Subscriptions and DNS', 'Подписки и DNS'), lambda: subscription_menu(wait)),
        (c.tr('Event logs', 'Журнал событий') + f'  [{logging_state()}]', log_menu),
        (c.tr('Maintenance', 'Обслуживание'), lambda: maintenance(wait)),
        (c.tr('Check IP and location', 'Проверить IP и местоположение'), location),
        (c.tr(f'Mihomo nodes  [{selection}]', f'Узлы Mihomo  [{selection}]'), lambda: nodes.menu(wait)),
        (c.tr('Updates', 'Обновления'), lambda: updates.menu(wait)),
        (c.tr('VPN speed test', 'Тест скорости VPN'), performance.run),
    ]


def menu(wait, plain=False, guided=False, prepare=None):
    with screen.session(plain):
        try:
            return menu_loop(wait, guided, prepare)
        except KeyboardInterrupt:
            return 130
        except EOFError:
            return 0


def menu_loop(wait, guided=False, prepare=None):
    draft = first_run.Draft(screen)
    while True:
        actions = None
        try:
            if guided:
                guided = False
                if (not audit.found(c.REMOVING) and not audit.found(c.PENDING)
                        and inst.mode() == 'clean' and inst.retained()):
                    actions = []
                    screen.invoke(GUIDE, lambda: connect_initial(draft, wait, guided=True))
                    continue
            draft.prepare = prepare
            actions = home_actions(wait, draft)
            if actions[0][0] != GUIDE:
                draft = first_run.Draft(screen)
            action = choose(actions, home=True)
            if action is None:
                return 0
            if action() is EXIT_MENU:
                return 0
        except ERRORS as error:
            show_error(error)
            screen.pause()
            if actions is None:
                return 1
        except KeyboardInterrupt:
            print(c.tr('\nInterrupted. Check tunvoy status before retrying.',
                       '\nОперация прервана. Перед повторной попыткой выполните tunvoy status.'))
            screen.pause()
        except EOFError:
            return 0


class Parser(argparse.ArgumentParser):
    def format_help(self):
        message = super().format_help()
        if c.language() == 'ru':
            for source, replacement in (
                ('usage: ', 'Запуск: '), ('options:', 'Параметры:'), ('optional arguments:', 'Параметры:'),
                ('positional arguments:', 'Аргументы:'), ('show this help message and exit', 'показать справку и выйти'),
                ("show program's version number and exit", 'показать версию и выйти'),
            ):
                message = message.replace(source, replacement)
        return message

    def fail(self, reason):
        self.exit(2, c.tr('Error: ', 'Ошибка: ') + reason + '\n')

    def error(self, message):
        self.fail(c.tr('Invalid arguments. Use --lang en or --lang ru before a command. See tunvoy --help.',
                       'Неверные аргументы. Укажите --lang en или --lang ru перед командой. См. tunvoy --lang ru --help.'))


def arguments():
    language = Parser(prog='tunvoy', add_help=False, allow_abbrev=False)
    language.add_argument('--lang')
    options, _ = language.parse_known_args()
    if options.lang in ('en', 'ru'):
        c.set_language(options.lang)
    parser = Parser(
        prog='tunvoy', description=c.tr('Manage Proton VPN over Mihomo. Run without a command for the menu.',
                                        'Управление Proton VPN через Mihomo. Запустите без команды, чтобы открыть меню.'),
        allow_abbrev=False,
    )
    parser.add_argument('--require-ssh', action='store_true', help=c.tr('require a verified direct LAN SSH session', 'требовать прямое SSH-подключение по локальной сети'))
    parser.add_argument('--guided', action='store_true', help=c.tr('open guided setup on an unconfigured host', 'открыть мастер первоначальной настройки'))
    parser.add_argument('--plain', action='store_true', help=c.tr('use a scrolling menu without terminal control codes', 'использовать обычный вывод без управляющих кодов терминала'))
    parser.add_argument('--lang', choices=('en', 'ru'),
                        help=c.tr('use this language for one run', 'выбрать язык для одного запуска'))
    parser.add_argument('--version', action='version', version=VERSION)

    def seconds(text):
        if not re.fullmatch(r'[0-9]{1,3}', text):
            parser.fail(c.tr('expected 30 to 900 seconds', 'укажите время от 30 до 900 секунд'))
        return int(text)

    parser.add_argument('--wait', type=seconds, default=240, metavar='SECONDS',
                        help=c.tr('wait for a verified tunnel, 30 to 900 seconds (default 240)',
                                  'ожидать подключения VPN от 30 до 900 секунд (по умолчанию 240)'))
    sub = parser.add_subparsers(dest='action', metavar='COMMAND', title=c.tr('commands', 'команды'))

    def command(name, help_text):
        return sub.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)

    for name, description in (
        ('status', c.tr('Show connection details and service status', 'Показать подключение и состояние служб')),
        ('ip', c.tr('Check the VPN exit address and approximate location',
                    'Проверить внешний IP и примерное местоположение сервера VPN')),
        ('profiles', c.tr('List VPN profiles', 'Показать профили VPN')),
        ('proton', c.tr('Set NetShield and turn VPN Accelerator on or off for all profiles',
                        'Настроить NetShield и VPN Accelerator для всех профилей')),
        ('restart', c.tr('Reconnect the proxy and VPN', 'Переподключить прокси и VPN')),
        ('check', c.tr('Test the active installation', 'Проверить работу VPN')),
        ('audit', c.tr('Inspect this host and the Tunvoy installation', 'Проверить систему и установку Tunvoy')),
        ('selftest', c.tr('Exercise firewall rules in an isolated network',
                          'Проверить правила межсетевого экрана в изолированной сети')),
        ('doctor', c.tr('Run the host audit and isolated network test',
                        'Проверить систему и выполнить изолированный сетевой тест')),
        ('backup', c.tr('Back up the current configuration', 'Создать резервную копию текущих настроек')),
        ('backups', c.tr('List restorable backups', 'Показать доступные резервные копии')),
        ('export', c.tr('Save a private diagnostic report', 'Сохранить закрытый отчёт диагностики')),
        ('repair', c.tr('Update or repair Tunvoy and keep settings',
                        'Обновить или восстановить Tunvoy с сохранением настроек')),
        ('reinstall', c.tr('Reinstall Tunvoy and keep settings', 'Переустановить Tunvoy с сохранением настроек')),
    ):
        command(name, description)
    p = command('uninstall', c.tr('Remove Tunvoy and choose whether to keep the installer and backups',
                                  'Удалить Tunvoy с выбором, оставлять ли установщик и резервные копии'))
    p.add_argument('--plan', action='store_true', help=c.tr('check the installation without changing it', 'проверить установку без изменений'))
    command('saved', c.tr('List verified uninstall backups',
                          'Показать проверенные копии, сохранённые при удалении'))
    command('restore-saved', c.tr('Install or restore from an uninstall backup',
                                  'Установить или восстановить из копии, сохранённой при удалении')).add_argument('name')
    p = command('logs', c.tr('View or manage the local event log',
                             'Просмотр и настройка локального журнала событий'))
    p.add_argument('operation', nargs='?', default='show', choices=('show', 'status', 'on', 'off', 'clear'))
    p = command('recover', c.tr('Recover an interrupted operation', 'Восстановить после сбоя'))
    p.add_argument('--new-auth', action='store_true', help=c.tr('replace VPN credentials during first setup recovery', 'заменить данные входа в VPN при восстановлении первой установки'))
    p = command('preflight', c.tr('Check installation requirements', 'Проверить требования к установке'))
    p.add_argument('--profile', type=Path, help=c.tr('absolute path to a Proton TCP profile',
                                                     'полный путь к TCP-профилю Proton'))
    p = command('install', c.tr('Install the manager and prepare the profile folder. VPN setup runs from the menu.',
                                'Установить менеджер и подготовить папку профилей. Настройка VPN доступна в меню.'))
    p.add_argument('--single-profile', action='store_true', help=c.tr('configure one profile and connect immediately after confirmation', 'настроить один профиль и подключиться после подтверждения'))
    p.add_argument('--install-deps', action='store_true', help=c.tr('offer missing distribution packages', 'предложить установку недостающих пакетов'))
    p = command('import-dir', c.tr('Import a folder of .ovpn files', 'Импортировать папку с файлами .ovpn'))
    p.add_argument('path', type=Path)
    p = command('import', c.tr('Import one .ovpn file', 'Импортировать файл .ovpn'))
    p.add_argument('path', type=Path)
    p.add_argument('--name', help=c.tr('save with a different .ovpn filename',
                                       'сохранить под другим именем с расширением .ovpn'))
    for name, description in (
        ('select', c.tr('Switch to a VPN profile', 'Переключить профиль VPN')),
        ('delete', c.tr('Delete an inactive profile', 'Удалить неактивный профиль')),
        ('restore', c.tr('Restore a backup by ID', 'Восстановить копию по идентификатору')),
    ):
        command(name, description).add_argument('name')
    for name in ('_uplink', '_connect', '_guard'):
        sub.add_parser(name)
    sub.add_parser('_netns').add_argument('parent', type=int)
    sub.add_parser('_dns').add_argument('params', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.guided and args.action is not None:
        parser.fail(c.tr('--guided opens the menu and takes no command',
                          '--guided открывает меню и не принимает команд'))
    if not 30 <= args.wait <= 900:
        parser.fail(c.tr('--wait must be between 30 and 900', 'значение --wait должно быть от 30 до 900'))
    return args


def dispatch(args):
    if getattr(args, 'require_ssh', False):
        if not os.getenv('SSH_CONNECTION', '').strip():
            raise network.MissingSSH()
        network.check_ssh(network.detect())
    action = args.action
    if action is None:
        if not sys.stdin.isatty():
            raise c.Error(c.tr('The menu requires a terminal. Use tunvoy --help to list commands.',
                               'Для меню нужен терминал. Список команд доступен через tunvoy --help.'))
        return menu(args.wait, plain=args.plain, guided=getattr(args, 'guided', False))
    if action == 'audit':
        return audit.inventory()
    if action == 'uninstall':
        return 0 if uninstall.run(plan=args.plan) or args.plan else 1
    if action == 'saved':
        print('\n'.join(removed_backup.available()) or c.tr('No saved uninstall backups.', 'Нет резервных копий, сохранённых при удалении.'))
        return 0
    if action == 'restore-saved':
        return 0 if restore_saved(args.wait, args.name) else 1
    if action in ('doctor', 'selftest', '_netns'):
        from . import selftest
        if action == '_netns':
            selftest.child(args.parent)
            return 0
        result = 0
        if action == 'doctor':
            result = audit.inventory()
            print(c.tr('Testing the firewall in an isolated network namespace.',
                       'Проверка межсетевого экрана в изолированном сетевом пространстве имён.'), flush=True)
        selftest.run()
        return result
    if action == '_dns':
        dns.hook(os.environ)
    elif action == '_guard':
        load_guard()
    elif action == '_uplink':
        verified_guard()
        network.uplink()
    elif action == '_connect':
        connect.main()
    elif action == 'status':
        status()
    elif action == 'ip':
        location()
    elif action == 'check':
        return 0 if check() else 1
    elif action == 'preflight':
        with c.lock():
            inst.preflight(args.profile)
    elif action == 'proton':
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise c.Error(c.tr('Open a terminal to change Proton VPN settings.',
                               'Откройте терминал для изменения настроек Proton VPN.'))
        require_managed()
        if audit.found(c.PENDING):
            raise c.Error(c.tr('Finish recovery before changing Proton VPN settings.',
                               'Завершите восстановление перед изменением настроек Proton VPN.'))
        with screen.session(args.plain):
            protection(args.wait)
            if screen.hold:
                screen.pause()
    elif action == 'profiles':
        show_profiles()
    elif action == 'logs':
        return 0 if logs(args.operation) else 1
    elif action == 'backups':
        print('\n'.join(inst.list_backups(restorable_only=True)) or c.tr('No restorable backups.', 'Нет доступных резервных копий.'))
    elif action == 'export':
        mutate(export_report)
    elif action == 'backup':
        require_managed()
        mutate(inst.backup)
    elif action == 'install':
        if args.single_profile:
            install(args.wait, 'clean', args.install_deps)
        elif Path(sys.argv[0]).resolve() == c.BIN and sys.stdin.isatty() and sys.stdout.isatty():
            if inst.mode() != 'clean' or not inst.retained():
                raise c.Error(c.tr('Tunvoy is already configured or incomplete. Run tunvoy to review its status.',
                                   'Tunvoy уже настроен или установка не завершена. Запустите tunvoy для проверки.'))
            if not getattr(args, 'lang', None):
                with screen.session(args.plain):
                    if not select_language():
                        return 0
            if args.install_deps:
                mutate(lambda: inst.tools(True))
            return menu(args.wait, plain=args.plain, guided=True)
        else:
            install_manager(args.install_deps)
    elif action in ('repair', 'reinstall'):
        install(args.wait, 'managed')
    elif action == 'recover':
        recover(args.wait, new_auth=args.new_auth)
    elif action == 'restart':
        return 0 if restart(args.wait) else 1
    elif action == 'import-dir':
        mutate(lambda: import_directory(args.path))
    elif action == 'import':
        mutate(lambda: import_profile(args.path, args.name))
    elif action in ('select', 'delete'):
        require_managed()
        c.profile_name(args.name)
        name = c.profile_name(args.name)
        if action == 'select':
            if not confirm(c.tr(f'Switch to {name} and reconnect?',
                                f'Переключиться на {name} и переподключиться?')):
                return 1
            mutate(lambda: inst.switch(name, args.wait))
        else:
            if not confirm(c.tr(f'Delete {name}? A backup will be created first.',
                                f'Удалить {name}? Сначала будет создана резервная копия.')):
                return 1
            mutate(lambda: delete_profile(name))
    elif action == 'restore':
        confirm_network()
        mutate(lambda: inst.restore(args.name, args.wait, snapshot=True))
    else:
        raise c.Error(c.tr('Unknown command.', 'Неизвестная команда.'))
    return 0


def main():
    os.umask(0o077)
    os.environ.update(PATH=c.ENV['PATH'], LANG='C.UTF-8', LC_ALL='C.UTF-8', LANGUAGE='C')
    args = arguments()
    if os.geteuid() != 0:
        print(c.tr('Run Tunvoy with sudo.', 'Запустите Tunvoy через sudo.'), file=sys.stderr)
        return 1
    try:
        if args.lang:
            initialize_language(args.lang)
        elif (not (args.action or '').startswith('_') and sys.stdin.isatty() and sys.stdout.isatty()
              and (args.action != 'install' or Path(sys.argv[0]).resolve() == c.BIN)):
            initialize_language()
        return dispatch(args)
    except ERRORS as error:
        events = {'_connect': 'startup', '_dns': 'dns', '_uplink': 'uplink', '_guard': 'guard'}
        if args.action in events:
            eventlog.record(events[args.action])
        else:
            show_error(error)
        return 1
    except EOFError:
        print(c.tr('Input closed. Check tunvoy status before retrying.',
                   'Ввод закрыт. Перед повторной попыткой выполните tunvoy status.'), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(c.tr('\nInterrupted. Check tunvoy status before retrying.',
                   '\nОперация прервана. Перед повторной попыткой выполните tunvoy status.'), file=sys.stderr)
        return 130
