from . import common as c, installer as inst


LABELS = ('Off', 'Block malware', 'Block ads, trackers and malware')
SHORT = ('Off', 'Malware', 'Ads, trackers and malware')
ACCELERATOR = ('On', 'Off')


def labels():
    return c.tr(LABELS, ('Выкл.', 'Блокировать вредоносные сайты',
                         'Блокировать рекламу, трекеры и вредоносные сайты'))


def short():
    return c.tr(SHORT, ('Выкл.', 'Вредоносные сайты', 'Реклама, трекеры и угрозы'))


def accelerator():
    return c.tr(ACCELERATOR, ('Вкл.', 'Выкл.'))


def _parse(auth):
    user, password = inst.validate_auth(auth).splitlines()
    base, *options = user.split('+')
    filters = [value for value in options
               if value[:1].lower() == 'f' and (len(value) == 1 or value[1].isdigit())]
    if (not base or not all(options) or len(filters) > 1 or options.count('nst') > 1
            or any(ch.isspace() for ch in user)
            or any(value.lower() == 'nst' and value != 'nst' for value in options)
            or any(value not in ('f0', 'f1', 'f2') for value in filters)):
        raise c.Error(c.tr(
            'Ambiguous OpenVPN login. Enter the original username without feature suffixes.',
            'Не удалось разобрать логин OpenVPN. Введите исходный логин без суффиксов.'))
    return base, options, password, filters[0] if filters else None


def settings(auth):
    _, options, _, flag = _parse(auth)
    return (int(flag[1]) if flag else 0), 'nst' in options


def mode(auth):
    return settings(auth)[0]


def change(auth, requested, disable=None):
    if type(requested) is not int or not 0 <= requested < len(LABELS):
        raise c.Error(c.tr('Select a listed NetShield mode.', 'Выберите режим NetShield из списка.'))
    if disable is not None and type(disable) is not bool:
        raise c.Error(c.tr('Select a listed VPN Accelerator preference.', 'Выберите режим VPN Accelerator из списка.'))
    base, options, password, flag = _parse(auth)
    if flag:
        index = options.index(flag)
        if requested or flag != 'f0':
            options[index:index + 1] = [f'f{requested}'] if requested else []
    elif requested:
        options.insert(0, f'f{requested}')
    if disable is True and 'nst' not in options:
        options.append('nst')
    if disable is False and 'nst' in options:
        options.remove('nst')
    return inst.validate_auth('+'.join([base, *options]) + '\n' + password + '\n')


def inherit(auth, previous):
    _, options, _, flag = _parse(auth)
    try:
        old_mode, disabled = settings(previous)
    except c.Error:
        return auth
    return change(auth, mode(auth) if flag else old_mode, disabled or 'nst' in options)


def saved():
    inst.check_storage_paths()
    c.require_file_mode(c.AUTH, 0o600)
    return inst.validate_auth(c.read_text(c.AUTH, 4096))


def summary():
    try:
        value, disabled = settings(saved())
        return short()[value], accelerator()[disabled]
    except (OSError, c.Error):
        return (c.tr('Unavailable', 'Недоступно'),) * 2


def select(screen, current, *, guided=False, draft=False):
    shield, disabled = current
    title = (c.tr('3 of 5  /  Proton VPN settings', '3 из 5  /  Настройки Proton VPN')
             if guided else c.tr('Proton VPN settings', 'Настройки Proton VPN'))
    while True:
        screen.start(title)
        screen.note('NetShield', '1;36')
        screen.note(c.tr('Requires a paid plan and Proton DNS. Other DNS can bypass it.',
                         'Нужны платный тариф и DNS Proton. Другие DNS могут обойти фильтр.'), '2')
        if not screen.compact:
            print()
        for n, label in enumerate(labels(), 1):
            screen.option(str(n), label + ('  [Selected]' if n == shield + 1 else ''))
        print()
        screen.note('VPN Accelerator', '1;36')
        for n, label in enumerate(accelerator(), 4):
            screen.option(str(n), label + ('  [Selected]' if n == 4 + disabled else ''))
        print()
        screen.rule()
        screen.note(c.tr('Applies to all profiles. OpenVPN cannot verify the server settings.',
                         'Для всех профилей. OpenVPN не может проверить настройки сервера.'), '2')
        if not screen.compact:
            screen.note(c.tr('Change one or both settings, then press Enter.',
                             'Измените один или оба параметра и нажмите Enter.'), '2')
        screen.option('0', c.tr('Back without saving', 'Назад без сохранения'))
        if (shield, disabled) != current:
            action = (c.tr('continue', 'продолжить') if guided else
                      c.tr('save to draft', 'сохранить в черновик') if draft else
                      c.tr('review changes', 'проверить изменения'))
            prompt = c.tr(f'  Choose or press Enter to {action}: ', f'  Выбор (Enter — {action}): ')
        else:
            prompt = (c.tr('  Choose (Enter to keep, 0 to go back): ', '  Выбор (Enter — оставить, 0 — назад): ')
                      if guided else c.tr('  Choose (0 to go back): ', '  Выбор (0 — назад): '))
        while True:
            answer = screen.ask(screen.paint(prompt, '1;36'), limit=32).strip().lower()
            if not answer:
                return shield, disabled
            if answer in ('q', '0'):
                return None
            if answer in ('1', '2', '3'):
                shield = int(answer) - 1
                break
            if answer in ('4', '5'):
                disabled = answer == '5'
                break
            screen.note(c.tr('Choose 1 to 5, or enter 0 to go back.', 'Выберите пункт от 1 до 5 или 0 для возврата.'), '33')
