import os
from pathlib import Path
import stat

from . import common as c, services

TIMEOUT_POLICY = Path('/usr/lib/systemd/system/service.d/10-timeout-abort.conf')
RUNLEVELS = Path('/etc/runlevels')
RC_CONFIG = Path('/etc/conf.d')
RC_LOCAL = Path('/usr/local/etc/init.d')
DEPENDENCIES = ('RequiredBy', 'RequisiteOf', 'BoundBy', 'ConsistsOf', 'TriggeredBy',
                'UpheldBy', 'PropagatesStopTo', 'StopPropagatedFrom', 'OnSuccess',
                'OnFailure', 'OnSuccessOf', 'OnFailureOf', 'Triggers')
FIELDS = ('Id', 'Names', 'LoadState', 'ActiveState', 'UnitFileState', 'FragmentPath',
          'DropInPaths', 'NeedDaemonReload', 'ExecStop', 'ExecStopPost', 'WantedBy',
          'SuccessAction', 'FailureAction', *DEPENDENCIES)


def _require(ok, reason):
    if not ok:
        raise c.Error(reason)


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _directory(path):
    for parent in (*reversed(path.parents), path):
        st = parent.lstat()
        _require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022,
                 c.tr('Unsafe service directory.', 'Небезопасная папка служб.'))


def _text(path, mode=None):
    _directory(path.parent)
    st = path.lstat()
    _require(stat.S_ISREG(st.st_mode) and not st.st_uid and st.st_nlink == 1
             and not st.st_mode & 0o022 and (mode is None or stat.S_IMODE(st.st_mode) == mode),
             c.tr('Unexpected service file permissions.', 'Неожиданные права доступа к файлу службы.'))
    text = c.read_text(path, 65536)
    _require(st.st_size == len(text.encode()), c.tr(
        'Unexpected service file encoding.',
        'Неожиданная кодировка файла службы.'))
    return text


def _check_file(unit):
    text = _text(c.UNIT_DIR / unit, 0o755 if c.OPENRC else 0o644)
    paths = ('/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/bin', '/sbin')
    _require(any(text == services.unit_texts(path + '/mihomo', path + '/nft')[unit] for path in paths),
             c.tr(f'{unit} differs from the installed service template.',
                  f'{unit} отличается от установленного шаблона службы.'))


def _link(unit):
    if c.OPENRC:
        return RUNLEVELS / ('boot' if unit == c.UNITS[0] else 'default') / unit
    return c.UNIT_DIR / 'multi-user.target.wants' / unit


def _check_link(unit):
    path = _link(unit)
    target = c.UNIT_DIR / unit
    _directory(path.parent)
    st = path.lstat()
    _require(stat.S_ISLNK(st.st_mode) and not st.st_uid and st.st_nlink == 1
             and os.readlink(path) in (str(target), os.path.relpath(target, path.parent)),
             c.tr(f'Unexpected enable link for {unit}.', f'Нестандартная ссылка автозапуска для {unit}.'))


def _links(directory, allowed):
    for path in directory.iterdir():
        if path in allowed:
            continue
        if path.name in c.UNITS or (path.is_symlink() and Path(os.readlink(path)).name in c.UNITS):
            raise c.Error(c.tr('Extra service definition, alias or dependency link found.',
                               'Найдено лишнее определение службы, псевдоним или ссылка зависимости.'))


def _layout():
    _directory(c.UNIT_DIR)
    units = {c.UNIT_DIR / unit for unit in c.UNITS}
    links = {_link(unit) for unit in c.UNITS}
    if c.OPENRC:
        _links(c.UNIT_DIR, units)
        if _exists(RC_LOCAL):
            _links(RC_LOCAL, set())
        if _exists(RC_CONFIG):
            _require(not any(p.name.split('.')[0] in c.UNITS for p in RC_CONFIG.iterdir()),
                     c.tr('Custom OpenRC service configuration found.',
                          'Обнаружена нестандартная конфигурация службы OpenRC.'))
        _directory(RUNLEVELS)
        roots = [RUNLEVELS]
    else:
        roots = [Path(p) for p in c.system('show', '--property=UnitPath', '--value').stdout.split()]
        _require(roots and all(p.is_absolute() for p in roots),
                 c.tr('Cannot verify systemd unit search paths.',
                      'Не удалось проверить пути поиска юнитов systemd.'))
        if c.UNIT_DIR not in roots:
            roots.append(c.UNIT_DIR)
    for root in roots:
        if not root.is_dir():
            continue
        if not c.OPENRC:
            _links(root, units)
            _require(not any(_exists(root / (name + '.d')) for name in c.UNITS),
                     c.tr('Custom service override directory found.',
                          'Обнаружена нестандартная папка переопределений службы.'))
        for directory in root.iterdir():
            if (c.OPENRC or directory.name.endswith(('.wants', '.requires', '.upholds'))) and directory.is_dir():
                _links(directory, links)


def _systemd(unit, present, enabled, resume):
    result = c.system('show', '--no-pager', '--all', '--property=' + ','.join(FIELDS), unit, check=False)
    props = dict(s.split('=', 1) for s in result.stdout.splitlines() if '=' in s)
    msg = c.tr(f'Unexpected systemd state for {unit}.', f'Неожиданное состояние {unit} в systemd.')
    _require(props.get('Id') == unit, msg)
    names = set(props.get('Names', '').split())
    state = props.get('ActiveState')
    if not present and props.get('LoadState') == 'not-found':
        _require(result.returncode in (0, 4) and state == 'inactive' and not props.get('FragmentPath')
                 and not names.difference({unit}), msg)
        return 'absent'
    _require(not result.returncode and names == {unit} and props.get('LoadState') == 'loaded'
             and props.get('FragmentPath') == str(c.UNIT_DIR / unit)
             and state in ('active', 'inactive', 'activating', 'deactivating', 'failed'), msg)
    _require(not props.get('ExecStop') and not props.get('ExecStopPost')
             and all(props.get(k, 'none') in ('none', '') for k in ('SuccessAction', 'FailureAction')),
             c.tr(f'Unexpected stop or exit action for {unit}.',
                  f'Неожиданное действие при остановке или завершении {unit}.'))
    dependents = {name for key in DEPENDENCIES for name in props.get(key, '').split()}
    wants = set(props.get('WantedBy', '').split())
    _require(not dependents.difference(c.UNITS) and not wants.difference(c.UNITS, {'multi-user.target'}),
             c.tr(f'An external unit depends on {unit}.', f'Сторонний юнит зависит от {unit}.'))
    drops = props.get('DropInPaths', '').split()
    if drops:
        _require(drops == [str(TIMEOUT_POLICY)], c.tr(
            f'Unexpected override for {unit}.',
            f'Неожиданное переопределение для {unit}.'))
        values = [s.strip() for s in _text(TIMEOUT_POLICY).splitlines()
                  if s.strip() and not s.lstrip().startswith(('#', ';'))]
        _require(values == ['[Service]', 'TimeoutStopFailureMode=abort'], c.tr(
            'The system timeout policy changed.',
            'Системные настройки времени ожидания изменились.'))
    if resume and not present and state == 'inactive':
        return 'inactive'
    expected = {'enabled' if enabled else 'disabled'}
    if resume and not enabled and state == 'inactive':
        expected.add('enabled')
    _require(present and props.get('NeedDaemonReload') == 'no'
             and props.get('UnitFileState') in expected, msg)
    return state


def _openrc(unit, present):
    if not present:
        _require(unit not in c.run('rc-service', '--list').stdout.split(), c.tr(
            'Unexpected OpenRC service.',
            'Неожиданная служба OpenRC.'))
        return 'absent'
    _require(c.run('rc-service', '--resolve', unit).stdout.strip() == str(c.UNIT_DIR / unit),
             c.tr(f'Unexpected OpenRC script for {unit}.', f'Неожиданный скрипт OpenRC для {unit}.'))
    for relation in ('needsme', 'usesme', 'wantsme'):
        others = set(c.run('rc-service', unit, relation).stdout.split()).difference(c.UNITS)
        _require(not others, c.tr(f'An external OpenRC service depends on {unit}.',
                                  f'Сторонняя служба OpenRC зависит от {unit}.'))
    status = c.run('rc-service', '--nodeps', unit, 'status', check=False).returncode
    _require(status in (0, 3, 16, 32), c.tr(f'Cannot verify OpenRC state for {unit}.',
                                            f'Не удалось проверить состояние {unit} в OpenRC.'))
    return 'inactive' if status == 3 else 'active'


def _state(unit, resume):
    present = _exists(c.UNIT_DIR / unit)
    enabled = _exists(_link(unit))
    _require(present or (resume and not enabled), c.tr(
        f'Missing service file for {unit}.',
        f'Отсутствует файл службы {unit}.'))
    if present:
        _check_file(unit)
    if enabled:
        _check_link(unit)
    return _openrc(unit, present) if c.OPENRC else _systemd(unit, present, enabled, resume)


def inspect(*, resume=False):
    try:
        _layout()
        if c.OPENRC:
            for unit in c.UNITS:
                if _exists(c.UNIT_DIR / unit):
                    _check_file(unit)
                else:
                    _require(resume and not _exists(_link(unit)), c.tr(
                        f'Missing service file for {unit}.',
                        f'Отсутствует файл службы {unit}.'))
        for unit in c.UNITS:
            _state(unit, resume)
    except OSError:
        raise c.Error(c.tr('Could not inspect service files or links.',
                           'Не удалось проверить файлы служб или ссылки.')) from None


def _stop(unit):
    if _state(unit, True) in ('absent', 'inactive'):
        return
    if c.OPENRC:
        c.run('rc-service', '--nodeps', unit, 'stop', timeout=60)
    else:
        c.system('stop', unit, timeout=60)
        if _state(unit, True) == 'failed':
            c.system('reset-failed', unit)
    _require(_state(unit, True) == 'inactive', c.tr(f'{unit} did not stop.', f'{unit} не остановлена.'))


def _unlink(path):
    path.unlink()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_absent():
    try:
        _layout()
        for unit in c.UNITS:
            _require(not _exists(_link(unit)) and not _exists(c.UNIT_DIR / unit)
                     and _state(unit, True) == 'absent', c.tr(
                         f'{unit} is still installed.',
                         f'{unit} всё ещё установлена.'))
    except OSError:
        raise c.Error(c.tr('Could not verify service removal.', 'Не удалось подтвердить удаление служб.')) from None


def remove():
    try:
        inspect(resume=True)
        for unit in reversed(c.UNITS):
            _stop(unit)
        _layout()
        for unit in reversed(c.UNITS):
            _require(_state(unit, True) in ('inactive', 'absent'), c.tr(
                f'{unit} restarted during removal.',
                f'{unit} перезапущена во время удаления.'))
            if _exists(_link(unit)):
                _check_link(unit)
                _unlink(_link(unit))
            if _exists(c.UNIT_DIR / unit):
                _check_file(unit)
                _unlink(c.UNIT_DIR / unit)
        if not c.OPENRC:
            c.system('daemon-reload', timeout=60)
        verify_absent()
    except OSError:
        raise c.Error(c.tr('Could not remove Tunvoy service files or links.',
                           'Не удалось удалить файлы служб Tunvoy или ссылки.')) from None
