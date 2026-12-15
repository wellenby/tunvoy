import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import sys

from . import VERSION, audit, common as c, eventlog, installer as inst, mihomo, network, profiles
from . import remove_account as account, remove_services as services, remove_network as net, removed_backup as backups

STAGES = ('services', 'network', 'data', 'release', 'account', 'program')
REPORT = re.compile(r'diagnostics-[0-9]{8}T[0-9]{6}-[0-9]{6}Z\.txt')
PROXY_RUN = Path('/run/tunvoy-proxy')
CHOICES = (
    (False, False, 'Remove everything'),
    (True, False, 'Keep the installer only'),
    (False, True, 'Keep a backup only'),
    (True, True, 'Keep the installer and a backup'),
)


def require(ok, message):
    if not ok:
        raise c.Error(message)


def _parents(path):
    for parent in reversed(path.parents):
        if not audit.found(parent):
            break
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022,
                c.tr('Unsafe system directory. Removal stopped.',
                     'Небезопасная системная папка. Удаление остановлено.'))


def _mounts(paths):
    for line in Path('/proc/self/mountinfo').read_text(errors='surrogateescape').splitlines():
        p = Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), line.split()[4]))
        require(not any(p.is_relative_to(root) for root in paths), c.tr(
            'A managed path contains a mount point.',
            'Внутри пути Tunvoy найдена точка монтирования.'))


def _directory(p, uid=0):
    st = p.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == uid and not st.st_mode & 0o7022,
            c.tr('Unsafe managed directory. Check permissions and symbolic links.',
                 'Небезопасная папка Tunvoy. Проверьте права доступа и символические ссылки.'))
    return [st.st_dev, st.st_ino]


def _regular(p):
    st = p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_uid and not st.st_mode & 0o7022,
            c.tr('Unsafe file, owner or link in the installation.',
                 'Обнаружен небезопасный файл, владелец или ссылка в папке установки.'))


def _children(folder, allowed):
    require(all(p.name in allowed for p in folder.iterdir()), c.tr(
        f'Unexpected files in {folder}. Review before removal.',
        f'В папке {folder} есть посторонние файлы. Проверьте их перед удалением.'))


def _files():
    return [c.BIN, *(c.LIB / 'tunvoy_core' / name for name in inst.MODULES)]


def _program(hashes=None, *, partial=False):
    if hashes is None:
        hashes = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in inst._release_sources().items()}
    package = c.LIB / 'tunvoy_core'
    _parents(c.LIB)
    _parents(c.BIN)
    _mounts([c.LIB, c.BIN])
    if audit.found(c.LIB):
        _directory(c.LIB)
        _children(c.LIB, {'tunvoy_core', 'standalone.json'})
        if audit.found(package):
            _directory(package)
            _children(package, set(inst.MODULES))
        marker = c.LIB / 'standalone.json'
        if audit.found(marker):
            _regular(marker)
            require(c.load_json(marker) == hashes, c.tr(
                'The saved installer was modified.',
                'Сохранённый установщик изменён.'))
    for path in _files():
        if partial and not audit.found(path):
            continue
        _regular(path)
        inst._verified_text(path, hashes[path.name])
    return hashes


def _finish_program(data):
    hashes = data['code']
    if not hashes:
        require(not audit.found(c.LIB) and not audit.found(c.BIN), c.tr(
            'Another installer is now present.',
            'Обнаружен другой установщик.'))
        return
    keep = data['keep_script']
    _program(hashes, partial=not keep)
    marker = c.LIB / 'standalone.json'
    if keep:
        c.write_json(marker, hashes)
        require(inst.retained(), c.tr('Installer verification failed.', 'Проверка установщика не пройдена.'))
        return
    if audit.found(marker):
        inst.remove_file(marker)
    for path in _files():
        if audit.found(path):
            inst.remove_file(path)
    for directory in (c.LIB / 'tunvoy_core', c.LIB):
        if audit.found(directory):
            directory.rmdir()
            inst._sync_directory(directory.parent)
    require(not audit.found(c.BIN) and not audit.found(c.LIB), c.tr(
        'Program removal is incomplete.',
        'Программа удалена не полностью.'))


def _config():
    _children(c.ROOT, {'openvpn', 'manager.json', 'mihomo.yaml', 'guard.nft', 'logging', 'backups', 'reports'})
    for p in (c.OVPN, c.PROFILES, c.BACKUPS):
        _directory(p)
    _children(c.OVPN, {'auth', 'active.conf', 'profiles'})
    for path in (c.AUTH, c.ACTIVE, c.SETTINGS, c.MIHOMO, c.GUARD):
        _regular(path)
    for p in c.PROFILES.iterdir():
        _regular(p)
        profiles.get(p.name)
    reports = c.ROOT / 'reports'
    if audit.found(reports):
        _directory(reports)
        for p in reports.iterdir():
            _regular(p)
            require(REPORT.fullmatch(p.name), c.tr(
                'Unexpected diagnostics file.',
                'Неожиданный файл диагностики.'))
    logs = eventlog.DIRECTORY
    if audit.found(logs):
        _children(logs, {'events.log', 'events.log.1'})
    eventlog.validate()
    names = backups.validate_local()
    return len(profiles.names()), len(names)


def _trees():
    return {'config': c.ROOT, 'events': eventlog.DIRECTORY, 'cache': c.STATE,
            'runtime': c.RUN, 'proxy': PROXY_RUN}


def _directories(uid):
    paths = _trees()
    _mounts(paths.values())
    result = {}
    for key, path in paths.items():
        _parents(path)
        if audit.found(path):
            result[key] = _directory(path, uid if key in ('cache', 'proxy') else 0)
    require('config' in result, c.tr('Missing installation directory.', 'Нет папки установки.'))
    return result


def _catalog():
    items = {}

    def visit(path):
        st = path.lstat()
        key = str(path.relative_to(c.ROOT))
        if stat.S_ISDIR(st.st_mode):
            _directory(path)
            items[key] = [st.st_ino, None]
            require(len(path.relative_to(c.ROOT).parts) <= 3, c.tr(
                'Unexpected managed subdirectory.',
                'Обнаружена посторонняя вложенная папка.'))
            for child in path.iterdir():
                visit(child)
        else:
            _regular(path)
            items[key] = [st.st_ino, hashlib.sha256(c.read_text(path).encode()).hexdigest()]

    if audit.found(c.ROOT):
        visit(c.ROOT)
    return items


def _check_subset(data):
    require(all(data['catalog'].get(key) == value for key, value in _catalog().items()),
            c.tr('The managed files changed during removal. Review the installation before resuming.',
                 'Файлы Tunvoy изменились при удалении. Перед продолжением проверьте установку.'))
    for folder, allowed in ((eventlog.DIRECTORY, {'events.log', 'events.log.1'}), (c.RUN, {'connection.json'})):
        if not audit.found(folder):
            continue
        _directory(folder)
        _children(folder, allowed)
        for path in folder.iterdir():
            _regular(path)
            require(stat.S_IMODE(path.lstat().st_mode) == 0o600, c.tr(
                'Unexpected runtime file permissions.',
                'Неожиданные права доступа к файлу состояния.'))


def _clear_trees(data):
    trees = _trees()
    _mounts(trees.values())
    for path in trees.values():
        _parents(path)
    _check_subset(data)
    for key in ('runtime', 'proxy', 'cache', 'events', 'config'):
        path = trees[key]
        _parents(path)
        if not audit.found(path):
            continue
        uid = data['uid'] if key in ('cache', 'proxy') else 0
        require(_directory(path, uid) == data['trees'].get(key), c.tr(
            'A managed directory changed during removal.',
            'Папка Tunvoy изменилась во время удаления.'))
        shutil.rmtree(path)
        inst._sync_directory(path.parent)
    require(not any(audit.found(p) for p in trees.values()), c.tr(
        'Managed data remains.',
        'Часть данных Tunvoy осталась на диске.'))


def _review():
    require(shutil.rmtree.avoids_symlink_attacks, c.tr(
        'This platform cannot safely remove managed folders.',
        'Эта платформа не поддерживает безопасное удаление папок Tunvoy.'))
    _parents(c.REMOVING)
    require(not audit.found(c.PENDING), c.tr('Finish the pending installation or recovery before uninstalling.',
                                             'Перед удалением завершите установку или восстановление.'))
    mode = inst.mode()
    require(mode in ('clean', 'managed'), c.tr(
        'Incomplete installation. Use a verified release to repair it first.',
        'Неполная установка. Сначала восстановите её с помощью проверенного выпуска.'))
    state = {'version': VERSION, 'managed': mode == 'managed', 'code': {}, 'uid': None, 'gid': None,
             'trees': {}, 'settings': {}, 'guard': '', 'profiles': 0, 'backups': 0, 'exports': backups.inventory()}
    if mode == 'clean':
        if inst.retained():
            state['code'] = _program()
        require(state['code'] or state['exports'], c.tr('Nothing to uninstall.', 'Удалять нечего.'))
        return state
    inst.check_storage_paths()
    proxy = inst.proxy_account(False)
    uid, gid = proxy.pw_uid, proxy.pw_gid
    account.inspect(uid, gid)
    services.inspect()
    state['trees'] = _directories(uid)
    state['profiles'], state['backups'] = _config()
    state['catalog'] = _catalog()
    _check_subset(state)
    settings = inst._settings(c.load_json(c.SETTINGS))
    selected = profiles.get(settings['selected'])
    config = c.load_json(c.MIHOMO)
    dns = network.dns_list(config)
    require(config == mihomo.build(config['proxy-providers'], dns), c.tr(
        'Unrecognized proxy configuration.',
        'Неизвестная конфигурация прокси.'))
    inst.validate_auth(c.read_text(c.AUTH, 4096))
    require(c.read_text(c.ACTIVE) == profiles.active_text(selected), c.tr(
        'Unexpected active VPN configuration.',
        'Неожиданная конфигурация активного VPN.'))
    guard = network.rules(settings['network'], uid, selected.endpoints, dns)
    require(c.read_text(c.GUARD) == guard, c.tr(
        'The saved guard is inconsistent with the active profile.',
        'Сохранённые правила защиты не соответствуют активному профилю.'))
    net.inspect(settings, uid, guard)
    state.update(uid=uid, gid=gid, settings={'network': settings['network'], 'selected': settings['selected'], 'schema': 1},
                 guard=guard, code=_program())
    return state


def _pending():
    _parents(c.REMOVING)
    _regular(c.REMOVING)
    require(stat.S_IMODE(c.REMOVING.lstat().st_mode) == 0o600, c.tr(
        'Unsafe uninstall state permissions.',
        'Небезопасные права доступа к файлу состояния удаления.'))
    data = json.loads(c.read_text(c.REMOVING, 64 * 1024 * 1024))
    require(data['version'] == VERSION and data['stage'] in STAGES
            and isinstance(data['exports'], dict)
            and all(type(data[k]) is bool for k in ('managed', 'keep_script', 'keep_backup')),
            c.tr('Uninstall state belongs to another release or is invalid.',
                 'Состояние удаления повреждено или относится к другому выпуску.'))
    if data['code']:
        require(set(data['code']) == {p.name for p in _files()} and
                all(re.fullmatch('[a-f0-9]{64}', value) for value in data['code'].values()), c.tr(
                    'Invalid code manifest.',
                    'Некорректное описание программных файлов.'))
    require(not data['keep_script'] or data['code'], c.tr(
        'Missing installer details.',
        'Нет данных об установщике.'))
    if data['managed']:
        inst._settings(data['settings'])
        require(data['code'] and data['guard'] and
                all(type(data[key]) is int and 0 < data[key] < 4294967295 for key in ('uid', 'gid')),
                c.tr('Invalid removal data.', 'Некорректные данные удаления.'))
        _verify_exports(data)
    else:
        require(data['stage'] == 'program', c.tr('Invalid cleanup stage.', 'Некорректный этап очистки.'))
    if not data['keep_backup']:
        previous = data['exports']
        stored = backups.inventory(resume=data['stage'] == 'program')
        require(all(previous.get(k) == v for k, v in stored.items()), c.tr(
            'Saved backups changed during removal.',
            'Сохранённые копии изменились во время удаления.'))
    return data


def _advance(data, stage):
    data['stage'] = stage
    encoded = json.dumps(data, separators=(',', ':'))
    require(len(encoded) <= 64 * 1024 * 1024, c.tr(
        'Installation inventory too large to uninstall automatically.',
        'Список файлов установки слишком велик для автоматического удаления.'))
    c.atomic(c.REMOVING, encoded)


def _verify_exports(data):
    if data['managed'] and data['keep_backup']:
        require(backups.verify(data['saved']) == data['saved_identity'], c.tr(
            'The saved uninstall backup changed.',
            'Копия, сохранённая при удалении, изменилась.'))


def _finish(data, *, resume=False):
    args = data['settings'], data['uid'], data['guard']
    identity = data['uid'], data['gid']
    if data['stage'] == 'services':
        account.inspect(*identity)
        net.inspect(*args, resume=resume)
        services.remove()
        _advance(data, 'network')
    if data['stage'] == 'network':
        services.verify_absent()
        net.cleanup(*args, resume=resume)
        _advance(data, 'data')
    if data['stage'] == 'data':
        services.verify_absent()
        net.inspect(*args, resume=resume)
        account.inspect(*identity, require_idle=True)
        _verify_exports(data)
        _clear_trees(data)
        _advance(data, 'release')
    if data['stage'] == 'release':
        services.verify_absent()
        require(not any(audit.found(p) for p in _trees().values()), c.tr(
            'Managed paths reappeared. Check the guard locally.',
            'Пути Tunvoy появились снова. Проверьте защиту в локальной консоли.'))
        account.inspect(*identity, require_idle=True)
        net.release(*args)
        _advance(data, 'account')
    if data['stage'] == 'account':
        net.verify_absent(*args[:2])
        account.remove(*identity)
        _advance(data, 'program')
    if data['stage'] == 'program':
        if data['managed']:
            services.verify_absent()
            net.verify_absent(*args[:2])
            account.verify_absent(*identity)
            require(not any(audit.found(p) for p in _trees().values()), c.tr(
                'Managed paths reappeared.',
                'Пути Tunvoy появились снова.'))
        if not data['keep_backup']:
            backups.erase_all(expected=data['exports'])
            require(not audit.found(backups.BASE), c.tr(
                'Backups remain. Check the backup directory.',
                'Остались резервные копии. Проверьте папку резервных копий.'))
        _verify_exports(data)
        _finish_program(data)
        inst.remove_file(c.REMOVING)
    print(c.tr('Uninstall complete.', 'Удаление завершено.'))
    if data['managed']:
        print(c.tr('The Tunvoy guard is gone. Internet traffic may use the direct connection.',
                   'Защита Tunvoy отключена. Интернет-трафик может идти напрямую.'))
    if data['keep_script']:
        print(c.tr('Installer kept. Run sudo tunvoy to set up a new connection.',
                   'Установщик сохранён. Для нового подключения выполните sudo tunvoy.'))
    if data.get('saved'):
        print(c.tr(f"Private backup: {backups.BASE / data['saved']}",
                   f"Копия только для root: {backups.BASE / data['saved']}"))
    elif data['keep_backup']:
        print(c.tr(f'Existing backups kept in {backups.BASE}', f'Существующие копии сохранены в {backups.BASE}'))


def _choices(state):
    choices = CHOICES
    if not state['managed']:
        choices = [(s, b, text.replace('a backup', 'saved backups')) for s, b, text in CHOICES
                   if (not s or state['code']) and (not b or state['exports'])
                   and (s != bool(state['code']) or b != bool(state['exports']))]
    if c.language() == 'ru':
        copies = 'резервную копию' if state['managed'] else 'сохранённые копии'
        labels = {
            (False, False): 'Удалить всё',
            (True, False): 'Оставить только установщик',
            (False, True): f'Оставить только {copies}',
            (True, True): f'Оставить установщик и {copies}',
        }
        return [(s, b, labels[s, b]) for s, b, _ in choices]
    return choices


def _select(state):
    choices = _choices(state)
    print(c.tr('\nUninstall Tunvoy', '\nУдаление Tunvoy'))
    for i, (_, _, text) in enumerate(choices, 1):
        print(f'  {i}  {text}')
    print(c.tr('  0  Back', '  0  Назад'))
    while True:
        answer = c.read_input(c.tr('\nChoose: ', '\nВыберите пункт: '), limit=16).strip()
        if answer in ('0', ''):
            return None
        if answer in map(str, range(1, len(choices) + 1)):
            return choices[int(answer) - 1][:2]
        print(c.tr('Choose a listed number.', 'Введите номер из списка.'))


def _scope(data):
    if data['managed']:
        print(c.tr(f"Remove VPN services, {c.USER}, routes, DNS overrides and the kill switch.",
                   f"Будут удалены службы VPN, учётная запись {c.USER}, маршруты,\nпереопределения DNS и блокировка трафика вне VPN."))
        print(c.tr('Remove active settings, credentials, managed profiles, event logs, reports and cache.',
                   'Будут удалены настройки, учётные данные, рабочие профили,\nжурналы событий, отчёты и кеш.'))
        print(c.tr('WARNING: Internet traffic may leave directly without VPN protection.',
                   'ВНИМАНИЕ: интернет-трафик может идти напрямую без защиты VPN.'))
        print(c.tr('Use a local console or direct LAN SSH. Do not reboot during removal.',
                   'Используйте локальную консоль или SSH по локальной сети.\nНе перезагружайте систему во время удаления.'))
    print(c.tr('Downloaded archives, source folders, original imports, system packages and system journals stay.',
               'Останутся скачанные архивы, папки с исходниками, исходные файлы\nпрофилей, системные пакеты и журналы.'))
    print(c.tr('Your profiles in ~/Tunvoy/profiles and language preference in ~/Tunvoy/language stay.',
               'Останутся профили в ~/Tunvoy/profiles и настройка языка в ~/Tunvoy/language.'))


def _summary(data):
    _scope(data)
    if data['code']:
        action = c.tr('keep', 'сохранить') if data['keep_script'] else c.tr('delete', 'удалить')
        print(c.tr('Installed launcher and modules: ', 'Команда запуска и модули: ') + action)
    if data['keep_backup']:
        if data['managed']:
            print(c.tr('Keep a root-only, unencrypted backup including credentials, subscriptions and profile history.',
                       'Останется незашифрованная копия только для root. Она содержит\nучётные данные, подписки и историю профилей.'))
            print(c.tr(f"Backup destination: {backups.BASE / data['saved']}",
                       f"Путь к резервной копии: {backups.BASE / data['saved']}"))
        else:
            print(c.tr('Keep previous removal backups.', 'Сохранятся копии от предыдущих удалений.'))
    else:
        print(c.tr(f"Delete all managed backups, including {len(data['exports'])} saved removal backups. No rollback.",
                   f"Будут удалены все копии Tunvoy, в том числе ранее экспортированные\nкопии ({len(data['exports'])}). Откат невозможен."))


def run(*, plan=False):
    pending = audit.found(c.REMOVING)
    state = _pending() if pending else _review()
    if pending:
        print(c.tr('An uninstall was interrupted. Only the original choices can be resumed.',
                   'Удаление прервано. Продолжить можно только с исходными параметрами.'))
    print(c.tr(f"Managed profiles: {state['profiles']}   Local backups: {state['backups']}   Saved backups: {len(state['exports'])}",
               f"Рабочих профилей: {state['profiles']}   Локальных копий: {state['backups']}   Сохранённых копий: {len(state['exports'])}"))
    if plan:
        if pending:
            _summary(state)
        else:
            _scope(state)
            print(c.tr('Available choices:', 'Доступные варианты:'))
            for i, (_, _, text) in enumerate(_choices(state), 1):
                print(f'  {i}  {text}')
            if state['managed'] or state['exports']:
                print(c.tr('Removing backups deletes all saved Tunvoy copies. No rollback.',
                           'Удаление затронет все сохранённые копии Tunvoy. Откат невозможен.'))
                print(c.tr(f'Backups in {backups.BASE} are unencrypted and can contain credentials.',
                           f'Копии в {backups.BASE} не зашифрованы и могут содержать учётные данные.'))
        print(c.tr('Read-only checks finished. No changes made.', 'Проверка завершена. Изменений нет.'))
        return False
    require(sys.stdin.isatty(), c.tr('Uninstall requires an interactive terminal.',
                                     'Для удаления нужен интерактивный терминал.'))
    if not pending:
        options = _select(state)
        if options is None:
            return False
        state['keep_script'], state['keep_backup'] = options
        state['saved'] = backups.new_name() if state['keep_backup'] and state['managed'] else None
    _summary(state)
    if c.read_input(c.tr('Type REMOVE to confirm or press Enter to cancel: ',
                         'Введите REMOVE для подтверждения или нажмите Enter для отмены: '), limit=16) != 'REMOVE':
        print(c.tr('Cancelled.', 'Отменено.'))
        return False
    with c.lock(removal=True):
        if pending:
            require(_pending() == state, c.tr(
                'Uninstall state changed. Check again.',
                'Состояние удаления изменилось. Повторите проверку.'))
        else:
            require(not audit.found(c.REMOVING) and _review() == {k: v for k, v in state.items()
                    if k not in ('keep_script', 'keep_backup', 'saved')}, c.tr(
                        'Installation changed. Check again.',
                        'Состояние установки изменилось. Повторите проверку.'))
            if state['saved']:
                backups.create(state['saved'])
                state['saved_identity'] = backups.verify(state['saved'])
                inst._saved_config(state['saved'], state['settings']['network'])
                _verify_exports(state)
                print(c.tr(f"Verified backup: {backups.BASE / state['saved']}",
                           f"Резервная копия проверена: {backups.BASE / state['saved']}"), flush=True)
            _advance(state, 'services' if state['managed'] else 'program')
        try:
            _finish(state, resume=pending)
        except (Exception, KeyboardInterrupt):
            print(c.tr('Uninstall stopped. Do not reboot. Resume with ./tunvoy uninstall from the same release.',
                       'Удаление остановлено. Не перезагружайте систему.\nДля продолжения выполните ./tunvoy uninstall из того же выпуска.'), flush=True)
            raise
        if audit.found(c.LOCK):
            inst.remove_file(c.LOCK)
    return True
