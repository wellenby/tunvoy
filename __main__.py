import sys

VERSION = '1.13'
ARCHIVE_NAME = f'tunvoy-{VERSION}.zip'


def requested_language():
    code = None
    for index, arg in enumerate(sys.argv[1:], 1):
        if arg == '--':
            break
        if arg == '--lang' and index + 1 < len(sys.argv):
            code = sys.argv[index + 1]
        elif arg.startswith('--lang='):
            code = arg.partition('=')[2]
    return code


def tr(english, russian):
    return russian if requested_language() == 'ru' else english


if __name__ == '__main__':
    if not sys.flags.isolated:
        raise SystemExit(tr(f'Run python3 -I ~/{ARCHIVE_NAME} or use python3 -I -B . in the source directory.',
                            f'Запустите python3 -I ~/{ARCHIVE_NAME} или выполните python3 -I -B . в каталоге исходного кода.'))
    if __spec__ is not None and sys.path:
        sys.path.pop(0)
    sys.dont_write_bytecode = True

import argparse
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import zipfile


PROGRAM_SHA256 = '4e8361b82ecc34f3148d77dc34034abc82c93c381d102c9b53769266c7aed415'
MODULES = (
    '__init__', 'audit', 'cli', 'common', 'connect', 'dns', 'eventlog', 'first_run',
    'host', 'installer', 'mihomo', 'network', 'profiles', 'remove_account',
    'remove_network', 'remove_services', 'removed_backup', 'selftest', 'services', 'uninstall',
    'nodes', 'updates', 'performance', 'releases', 'proton',
)
PROGRAM = ('install.py', 'tunvoy') + tuple('tunvoy_core/' + name + '.py' for name in MODULES)
SUPPORT = (
    '__main__.py', 'build_release.py', 'README.md', 'GUIDE.md',
    'REINSTALL.md', 'REVIEW.md', '.gitignore', '.gitattributes', 'SHA256SUMS',
)
FILES = PROGRAM + SUPPORT
LIMIT = 1024 * 1024
PYTHON = '/usr/bin/python3'
SUDO = '/usr/bin/sudo'


def read_file(path, limit=LIMIT):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError(tr('Invalid file type or size.', 'Недопустимый тип или размер файла.'))
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError(tr('File changed while reading.', 'Файл изменился во время чтения.'))
        return data


def read_tree(root):
    if (root / 'tunvoy_core').is_symlink():
        raise ValueError(tr('Unexpected link in the source tree.',
                            'В каталоге исходного кода обнаружена неожиданная ссылка.'))
    return {name: read_file(root / name) for name in FILES}


def read_zip(path):
    raw = read_file(path, 4 * LIMIT)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) != len(FILES) or set(archive.namelist()) != set(FILES):
            raise ValueError(tr('Missing, duplicate or unexpected archive entries.',
                                'В архиве есть пропущенные, повторяющиеся или лишние файлы.'))
        result = {}
        for entry in entries:
            if (not stat.S_ISREG(entry.external_attr >> 16) or entry.flag_bits & 1
                    or entry.compress_type != zipfile.ZIP_STORED
                    or entry.orig_filename != entry.filename
                    or not 0 < entry.file_size == entry.compress_size <= LIMIT):
                raise ValueError(tr('Unsafe archive entry.', 'Небезопасный файл в архиве.'))
            result[entry.filename] = archive.read(entry)
        return result


def manifest(data, names):
    return ''.join(f'{hashlib.sha256(data[name]).hexdigest()}  {name}\n'
                   for name in sorted(names) if name != 'SHA256SUMS').encode('ascii')


def validate(data):
    if set(data) != set(FILES) or manifest(data, FILES) != data['SHA256SUMS']:
        raise ValueError(tr('Release checksum mismatch.', 'Контрольные суммы выпуска не совпадают.'))
    if hashlib.sha256(manifest(data, PROGRAM)).hexdigest() != PROGRAM_SHA256:
        raise ValueError(tr('Installer or program checksum mismatch.',
                            'Контрольная сумма установщика или программы не совпадает.'))
    for name in PROGRAM:
        compile(data[name], name, 'exec')


class Parser(argparse.ArgumentParser):
    def format_usage(self):
        return super().format_usage().replace('usage: ', tr('usage: ', 'Запуск: '), 1)

    def format_help(self):
        text = super().format_help()
        if requested_language() == 'ru':
            text = text.replace('usage: ', 'Запуск: ', 1).replace('positional arguments:', 'Команды:')
            text = text.replace('optional arguments:', 'Параметры:').replace('options:', 'Параметры:')
        return text

    def fail(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, tr('Error: ', 'Ошибка: ') + message + '\n')

    def error(self, message):
        self.fail(tr('Invalid arguments. Use --lang en or --lang ru. See --help.',
                     'Неверные аргументы. Для выбора языка укажите --lang en или --lang ru. См. --help.'))


def arguments():
    parser = Parser(prog=f'python3 -I {ARCHIVE_NAME}', allow_abbrev=False, add_help=False,
                    description=tr('Open the Tunvoy menu, or choose install for guided installation.',
                                   'Откройте меню Tunvoy или укажите install, чтобы запустить мастер настройки.'))
    parser.add_argument('--version', action='version', version=VERSION,
                        help=tr("show program's version number and exit", 'показать версию программы и выйти'))
    parser.add_argument('-h', '--help', action='help', help=tr('show this help message and exit', 'показать эту справку и выйти'))
    parser.add_argument('--lang', choices=('en', 'ru'),
                        help=tr('use English or Russian for this run', 'выбрать английский или русский язык для этого запуска'))
    parser.add_argument('action', nargs='?', choices=('install',),
                        help=tr('install or update, then start guided setup if needed. Omit for Overview',
                                'установить или обновить Tunvoy и при необходимости запустить мастер настройки. '
                                'Без команды откроется главное меню'))
    parser.add_argument('--require-ssh', action='store_true',
                        help=tr('require a direct LAN SSH session', 'требовать прямой сеанс SSH в локальной сети'))
    parser.add_argument('--plain', action='store_true',
                        help=tr('disable color and full-screen menus', 'отключить цвета и полноэкранные меню'))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--verify', action='store_true', help=tr('verify the release without sudo', 'проверить выпуск без sudo'))
    mode.add_argument('--check', action='store_true',
                      help=tr('check this host without installing or restarting',
                              'проверить систему без установки и перезапуска'))
    mode.add_argument('--no-menu', action='store_true',
                      help=tr('install or update program files and return to the shell',
                              'установить или обновить файлы программы и вернуться в командную оболочку'))
    args = parser.parse_args()
    if args.action and (args.check or args.verify):
        parser.fail(tr('install cannot be combined with --check or --verify',
                       'команда install несовместима с --check и --verify'))
    if args.verify and args.require_ssh:
        parser.fail(tr('--verify does not use a network session', 'для --verify сетевой сеанс не нужен'))
    return args


def command(args, installer):
    cmd = [PYTHON, '-I', '-B', str(installer)]
    if args.action:
        cmd.append(args.action)
    if getattr(args, 'lang', None):
        cmd.extend(('--lang', args.lang))
    if args.verify:
        return cmd + ['--verify']
    ssh = args.require_ssh or any(key in os.environ for key in ('SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY'))
    if ssh:
        if not os.getenv('SSH_CONNECTION', '').strip():
            raise SystemExit(tr('SSH_CONNECTION is missing. Run the archive from your original SSH shell without sudo.',
                                'Переменная SSH_CONNECTION отсутствует. Запустите архив из исходного сеанса SSH без sudo.'))
        cmd.append('--require-ssh')
    if args.plain:
        cmd.append('--plain')
    if args.check:
        cmd.append('--check')
    elif args.no_menu:
        cmd.append('--no-menu')
    if os.geteuid() == 0:
        return cmd
    if not os.access(SUDO, os.X_OK):
        raise SystemExit(tr('Missing /usr/bin/sudo. Install sudo or use a local root console.',
                            'Не найден /usr/bin/sudo. Установите sudo или используйте локальную консоль с правами root.'))
    return [SUDO, *(['--preserve-env=SSH_CONNECTION'] if ssh else []), '--', *cmd]


def main():
    if not sys.platform.startswith('linux') or sys.version_info < (3, 10):
        raise SystemExit(tr('Tunvoy requires Linux and Python 3.10 or later.',
                            'Требуется Linux и Python 3.10 или новее.'))
    args = arguments()
    os.umask(0o077)
    source = Path(sys.argv[0]).absolute()
    if __spec__ is None:
        source = source.parent
    try:
        data = read_tree(source) if source.is_dir() else read_zip(source)
        validate(data)
    except (OSError, ValueError, SyntaxError, EOFError, zipfile.BadZipFile, NotImplementedError):
        raise SystemExit(tr('Release verification failed. Get a fresh copy from a trusted source.',
                            'Проверка файлов выпуска не пройдена. Получите новую копию из доверенного источника.')) from None
    if not args.verify and not args.check and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit(tr('Open a terminal to install or update Tunvoy.',
                            'Откройте терминал для установки или обновления Tunvoy.'))
    with tempfile.TemporaryDirectory(prefix='tunvoy-launch-', dir='/tmp') as folder:
        root = Path(folder)
        cmd = command(args, root / 'install.py')
        (root / 'tunvoy_core').mkdir(mode=0o700)
        for name in PROGRAM:
            with (root / name).open('xb') as output:
                output.write(data[name])
        if cmd[0] == SUDO:
            banner = f' Tunvoy   {VERSION}'
            if (not args.plain and sys.stdout.isatty() and 'NO_COLOR' not in os.environ
                    and os.getenv('TERM', '') not in ('', 'dumb', 'unknown')):
                banner = f'\033[1;7;36m Tunvoy \033[0m  {VERSION}'
            if args.lang:
                verified = tr('Release verified', 'Файлы выпуска проверены')
                notice = tr('Tunvoy needs sudo to inspect this host.', 'Для проверки системы нужны права sudo.')
            else:
                verified = 'Release verified  /  Файлы проверены'
                notice = 'Host check requires sudo  /  Для проверки нужны права sudo.'
            print(f'\n  {banner}    {verified}\n  {notice}\n', flush=True)
        result = subprocess.run(cmd, cwd='/', close_fds=True)
        return result.returncode if result.returncode >= 0 else 128 - result.returncode


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(tr(f'Cannot run Tunvoy ({type(error).__name__}). Check permissions and temporary storage.',
                            f'Не удалось запустить Tunvoy ({type(error).__name__}). Проверьте права доступа и место для временных файлов.')) from None
