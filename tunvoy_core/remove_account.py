import grp
from functools import wraps
import os
from pathlib import Path
import pwd
import stat

from . import common as c, host

PASSWD = Path('/etc/passwd')
GROUP = Path('/etc/group')
PROC = Path('/proc')
MAIL_DIRS = (Path('/var/mail'), Path('/var/spool/mail'))
SHELLS = ('/usr/sbin/nologin', '/sbin/nologin', '/usr/bin/nologin', '/bin/nologin', '/bin/false', '/usr/bin/false')


def _checked(fn):
    @wraps(fn)
    def checked(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except c.Error:
            raise
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise c.Error(c.tr('Cannot verify the proxy identity. Check local accounts, processes and the mail spool.',
                               'Не удалось проверить учётную запись прокси. Проверьте локальные учётные записи, процессы и почтовую очередь.')) from None
    return checked


def _rows(path, size):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        raise c.Error(c.tr('Unsafe local account database.', 'Небезопасная база локальных учётных записей.'))
    rows = []
    for line in c.read_text(path, 16 * 1024 * 1024).splitlines():
        if not line or line.startswith('#'):
            continue
        row = line.split(':')
        if len(row) != size or not row[2].isdecimal() or (size == 7 and not row[3].isdecimal()):
            raise c.Error(c.tr('Cannot verify the local account database.',
                               'Не удалось проверить базу локальных учётных записей.'))
        rows.append(row)
    return rows


def _lookup(fn, key):
    try:
        return fn(key)
    except KeyError:
        return None


def _identity(uid, gid):
    if any(type(n) is not int or not 0 < n < 4294967295 or n == 65534 for n in (uid, gid)):
        raise c.Error(c.tr('Invalid proxy UID or GID.', 'Неверный UID или GID прокси.'))
    users = [u for u in _rows(PASSWD, 7) if u[0] == c.USER or int(u[2]) == uid or int(u[3]) == gid]
    groups = [g for g in _rows(GROUP, 4) if g[0] == c.USER or int(g[2]) == gid or c.USER in g[3].split(',')]
    if users and (len(users) != 1 or users[0][0] != c.USER or users[0][2:4] != [str(uid), str(gid)]
                  or users[0][5] != str(c.STATE) or users[0][6] not in SHELLS or not groups):
        raise c.Error(c.tr('The local proxy identity changed or its UID or GID is shared.',
                           'Учётная запись прокси изменилась или её UID либо GID не уникален.'))
    if groups and (len(groups) != 1 or groups[0][0] != c.USER or groups[0][2] != str(gid)
                   or groups[0][3] not in ('', c.USER)):
        raise c.Error(c.tr('The proxy group changed or has additional members.',
                           'Группа прокси изменилась или в ней есть другие участники.'))
    for entry in (_lookup(pwd.getpwnam, c.USER), _lookup(pwd.getpwuid, uid)):
        if bool(users) != (entry is not None) or (entry is not None and
                (entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir, entry.pw_shell)
                != (c.USER, uid, gid, str(c.STATE), users[0][6])):
            raise c.Error(c.tr('The system user lookup differs from the local proxy account.',
                               'Системные данные пользователя прокси отличаются от локальной учётной записи.'))
    for entry in (_lookup(grp.getgrnam, c.USER), _lookup(grp.getgrgid, gid)):
        if bool(groups) != (entry is not None) or (entry is not None and
                (entry.gr_name != c.USER or entry.gr_gid != gid or set(entry.gr_mem) - {c.USER})):
            raise c.Error(c.tr('The system group lookup differs from the local proxy group.',
                               'Системные данные группы прокси отличаются от локальной группы.'))
    if users and set(os.getgrouplist(c.USER, gid)) != {gid}:
        raise c.Error(c.tr('The proxy belongs to additional groups.', 'Прокси входит в дополнительные группы.'))
    if any(u.pw_name != c.USER and (u.pw_uid == uid or u.pw_gid == gid) for u in pwd.getpwall()):
        raise c.Error(c.tr('Another account uses the proxy UID or GID.',
                           'Другая учётная запись использует UID или GID прокси.'))
    return bool(users), bool(groups)


def _idle(uid, gid):
    for proc in PROC.iterdir():
        if not proc.name.isdigit():
            continue
        try:
            rows = (proc / 'status').read_bytes().splitlines()
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = {line.partition(b':')[0]: line.partition(b':')[2].split() for line in rows
                  if line.startswith((b'Uid:', b'Gid:', b'Groups:'))}
        if any(len(fields.get(key, ())) != 4 for key in (b'Uid', b'Gid')) or b'Groups' not in fields:
            raise c.Error(c.tr('Incomplete process information. Cannot remove the proxy account.',
                               'Неполные сведения о процессах. Удалить учётную запись прокси нельзя.'))
        if (str(uid).encode() in fields[b'Uid'] or str(gid).encode() in fields[b'Gid']
                or str(gid).encode() in fields[b'Groups']):
            raise c.Error(c.tr('A process still uses the proxy identity. Stop it before resuming removal.',
                               'Остановите процесс, использующий учётную запись прокси, и продолжите удаление.'))


def _mail(uid, *, delete=False):
    found = False
    for folder in MAIL_DIRS:
        try:
            root = folder.resolve(strict=True)
        except FileNotFoundError:
            continue
        if root not in MAIL_DIRS:
            raise c.Error(c.tr('Unexpected mail spool location.', 'Неожиданный путь к почтовой очереди.'))
        try:
            info = (root / c.USER).lstat()
        except FileNotFoundError:
            continue
        found = True
        parent = root.lstat()
        if parent.st_uid or not stat.S_ISDIR(parent.st_mode) or (
                parent.st_mode & 0o022 and not parent.st_mode & stat.S_ISVTX and
                (parent.st_mode & 0o002 or getattr(_lookup(grp.getgrnam, 'mail'), 'gr_gid', None) != parent.st_gid)):
            raise c.Error(c.tr('Unsafe service mailbox directory.',
                               'Небезопасная папка служебного почтового ящика.'))
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_size:
            raise c.Error(c.tr('The proxy mailbox is nonempty or has unexpected ownership or links.',
                               'Почтовый ящик прокси не пуст, имеет другого владельца или неожиданные ссылки.'))
        if delete:
            fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                current = os.stat(c.USER, dir_fd=fd, follow_symlinks=False)
                if (not os.path.samestat(parent, os.fstat(fd)) or not os.path.samestat(info, current)
                        or current.st_ctime_ns != info.st_ctime_ns or current.st_size):
                    raise c.Error(c.tr('The proxy mailbox changed during removal.',
                                       'Почтовый ящик прокси изменился во время удаления.'))
                os.unlink(c.USER, dir_fd=fd)
                os.fsync(fd)
            finally:
                os.close(fd)
    return found


@_checked
def inspect(uid, gid, *, resume=False, require_idle=False):
    user, group = _identity(uid, gid)
    if not resume and not user:
        raise c.Error(c.tr('The local proxy account is missing.', 'Нет локальной учётной записи прокси.'))
    if user:
        host.executable('userdel')
    if group:
        host.executable('groupdel')
    if _mail(uid) and not user:
        raise c.Error(c.tr('Found a mailbox without a local proxy account.',
                           'Обнаружен почтовый ящик без локальной учётной записи прокси.'))
    if require_idle:
        _idle(uid, gid)


@_checked
def verify_absent(uid, gid):
    if any(_identity(uid, gid)) or _mail(uid):
        raise c.Error(c.tr('The proxy account, private group or service mailbox still exists.',
                           'Осталась учётная запись прокси, её отдельная группа или служебный почтовый ящик.'))


@_checked
def remove(uid, gid):
    inspect(uid, gid, resume=True)
    try:
        c.STATE.lstat()
    except FileNotFoundError:
        pass
    else:
        raise c.Error(c.tr('Remove the verified proxy cache before deleting its account.',
                           'Перед удалением учётной записи прокси удалите проверенный кеш прокси.'))
    _idle(uid, gid)
    if _identity(uid, gid)[0]:
        _mail(uid, delete=True)
        c.run(host.executable('userdel'), c.USER, timeout=60)
    user, group = _identity(uid, gid)
    if user:
        raise c.Error(c.tr('Could not remove the proxy user.', 'Не удалось удалить учётную запись прокси.'))
    if group:
        _idle(uid, gid)
        if _identity(uid, gid) != (False, True):
            raise c.Error(c.tr('The group changed during removal.', 'Группа изменилась во время удаления.'))
        c.run(host.executable('groupdel'), c.USER, timeout=60)
    verify_absent(uid, gid)
