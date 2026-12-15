import re
import sys
from . import audit, common as c, mihomo


PREFERENCE = 'preferred_node'


def validate(settings):
    if not isinstance(settings, dict):
        raise c.Error(c.tr('Invalid manager settings.', 'Некорректные настройки Tunvoy.'))
    if PREFERENCE in settings:
        value = settings[PREFERENCE]
        if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{64}', value):
            raise c.Error(c.tr(
                'Invalid Mihomo node preference.',
                'Некорректные настройки предпочтительного узла Mihomo.'))
    return settings


def copy_preference(source, target):
    value = validate(source).get(PREFERENCE)
    if value is None:
        target.pop(PREFERENCE, None)
    else:
        target[PREFERENCE] = value
    return target


def _mode(connected=None):
    try:
        preference = validate(c.load_json(c.SETTINGS)).get(PREFERENCE)
        if preference is None:
            return 'Automatic'
        if connected is None:
            from . import cli
            connected = cli.connection()[0] == 'Connected'
        if not connected:
            return 'Preferred (idle)'
        active = mihomo.live_identity()
        if active is not None:
            return 'Preferred' if active == preference else 'Fallback'
    except (c.Error, OSError):
        pass
    return 'Unavailable'


def _mode_label(mode):
    labels = {
        'Automatic': 'Автоматически',
        'Preferred (idle)': 'Предпочтительный (ожидание)',
        'Preferred': 'Предпочтительный',
        'Fallback': 'Резервный',
        'Unavailable': 'Недоступно',
    }
    return c.tr(mode, labels[mode])


def summary(connected=None):
    return _mode_label(_mode(connected))


def _label(node, provider):
    label = mihomo._display_name(node, provider).replace('[', '(').replace(']', ')')
    label = re.sub(r'[\U0001f1e6-\U0001f1ff]{2}',
                   lambda m: ' ' + ''.join(chr(ord(ch) - 0x1f1e6 + 65) for ch in m[0]) + ' ', label)
    encoding = sys.stdout.encoding or 'utf-8'
    return ' '.join(label.split()).encode(encoding, 'replace').decode(encoding)


def _choices(sources, group, delays, preferred, active):
    rows = []
    items = []
    order = list(group)
    if delays is not None:
        order.sort(key=lambda name: delays.get(name, 65535))
    for number, name in enumerate(order, 1):
        info = group[name]
        key = mihomo.identity(sources, name, info)
        label = _label(name, info[0])
        extra = c.tr('  [selected]', '  [выбран]') if key == active else ''
        if key == preferred:
            extra += c.tr('  [preferred]', '  [предпочтительный]')
        delay = ''
        if delays is not None:
            delay = f'{delays[name]:>5} ' + c.tr('ms  ', 'мс  ') if name in delays else '      --  '
        source = info[0].split('-')[1]
        rows.append(f'{number:>4}  {delay}[{source}] {label}{extra}')
        items.append((key, info[0], label, delays is not None and name not in delays))
    return rows, items


def _check():
    from . import cli, installer
    cli.require_managed()
    if audit.found(c.PENDING):
        raise c.Error(c.tr(
            'An operation was interrupted. Run tunvoy recover first.',
            'Операция прервана. Сначала выполните tunvoy recover.'))
    installer.local_access()
    cli.verified_guard()
    return validate(c.load_json(c.SETTINGS))


def _change(settings, preference, wait):
    from . import installer
    if _check() != settings:
        raise c.Error(c.tr(
            'Settings changed in another session. Choose again.',
            'Настройки изменились в другом сеансе. Выберите ещё раз.'))
    updated = settings.copy()
    if preference is not None:
        sources = mihomo.providers()
        group = mihomo._group(sources)
        if not any(mihomo.identity(sources, node, info) == preference for node, info in group.items()):
            raise c.Error(c.tr(
                'The node is no longer available. Reload the list and choose again.',
                'Узел больше недоступен. Обновите список и выберите ещё раз.'))
        updated[PREFERENCE] = preference
    else:
        updated.pop(PREFERENCE, None)
    validate(updated)

    def apply():
        installer.stop_chain(proxy=False)
        c.write_json(c.SETTINGS, updated)
        installer.start_chain()
        installer.wait_connected(updated['selected'], wait)

    installer.transaction(apply, wait=wait)
    mode = _mode()
    if mode == 'Fallback':
        print(c.tr('The preferred node could not connect. A fallback is active.',
                   'Предпочтительный узел недоступен. Подключён резервный узел.'))
        print(c.tr('The next reconnect will try the preferred node again.',
                   'При следующем подключении Tunvoy снова попробует предпочтительный узел.'))
    elif mode in ('Unavailable', 'Preferred (idle)'):
        print(c.tr('The VPN connected, but the selected node could not be verified.',
                   'VPN подключён. Проверить выбранный узел не удалось.'))
    else:
        print(c.tr('Mihomo selection mode: ', 'Выбор узла Mihomo: ') + _mode_label(mode))


def _select(wait, test):
    from . import cli
    screen = cli.screen
    with c.lock():
        settings = _check()
        sources = mihomo.providers()
        group = mihomo.wait_group(sources, 5)
        delays = None
        if test:
            screen.note(c.tr('Testing HTTPS through each proxy, outside the Proton tunnel.',
                             'Проверяем HTTPS через каждый прокси вне туннеля Proton VPN.'), '2')
            sys.stdout.flush()
            group, delays = mihomo.measure(sources, group)
            cli.verified_guard()
        healthy = cli.connection()[0] == 'Connected'
        active = mihomo.live_identity() if healthy else None
        preferred = settings.get(PREFERENCE)
        rows, choices = _choices(sources, group, delays, preferred, active)
    screen.start(c.tr('Choose a Mihomo node', 'Выбор узла Mihomo'))
    intro = []
    if test:
        intro.append(c.tr(f'{len(delays)} of {len(group)} passed. Delay is for the proxy only.',
                          f'Проверку прошли {len(delays)} из {len(group)}. Задержка измерена только для прокси.'))
        if len(delays) < len(group):
            intro.append(c.tr('A node with -- had no result. You can still try it.',
                              'Узлы без результата отмечены знаком «--». Их тоже можно выбрать.'))
    if preferred and not any(item[0] == preferred for item in choices):
        intro.append(c.tr('The preferred node is missing. Fallback is automatic.',
                          'Предпочтительный узел не найден. Tunvoy автоматически выберет резервный.'))
    elif active and preferred and active != preferred:
        intro.append(c.tr('A fallback is active. The next reconnect will retry the preferred node.',
                          'Сейчас подключён резервный узел. При переподключении Tunvoy попробует предпочтительный.'))
    intro.append(c.tr('The number in brackets identifies the subscription.',
                      'В квадратных скобках указан номер подписки.'))
    prompt = c.tr('Node number (0 to go back): ', 'Номер узла (0 — назад): ')
    choice = screen.show(rows, items=choices, intro=intro, prompt=prompt)
    if choice is None:
        return
    key, provider, label, missed = choice
    screen.start(c.tr('Prefer this node', 'Предпочтительный узел'))
    screen.field(c.tr('Subscription', 'Подписка'), provider)
    screen.note(label, '1;36')
    if missed:
        screen.note(c.tr('The HTTPS test did not pass. Tunvoy will try the VPN anyway.',
                         'Узел не прошёл проверку HTTPS. Tunvoy всё равно попробует подключить VPN.'), '1;33')
    screen.note(c.tr('Tunvoy will try this node first on every reconnect and at boot.',
                     'При загрузке системы и переподключении Tunvoy сначала попробует этот узел.'))
    screen.note(c.tr('If it fails, Tunvoy will try other responding nodes from any subscription.',
                     'Если подключиться не удастся, Tunvoy попробует доступные узлы из всех подписок.'))
    if cli.confirm(c.tr('Save this preference and reconnect now? SSH may disconnect.',
                        'Сохранить выбор и переподключиться сейчас? Сеанс SSH может прерваться.')):
        cli.mutate(lambda: _change(settings, key, wait))
        return cli.RETURN_HOME


def _automatic(wait):
    from . import cli
    with c.lock():
        settings = _check()
    if PREFERENCE not in settings:
        cli.screen.note(c.tr('Automatic selection is already enabled.', 'Автоматический выбор уже включён.'))
        cli.screen.hold = cli.screen.active
        return
    cli.screen.note(c.tr('At each connection, try responding nodes in order of increasing HTTPS delay.',
                         'При подключении Tunvoy перебирает доступные узлы по возрастанию задержки HTTPS.'))
    if cli.confirm(c.tr('Forget the preferred node and reconnect now? SSH may disconnect.',
                        'Сбросить выбор узла и переподключиться сейчас? Сеанс SSH может прерваться.')):
        cli.mutate(lambda: _change(settings, None, wait))
        return cli.RETURN_HOME


def menu(wait):
    from . import cli
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise c.Error(c.tr(
            'Open an interactive terminal to manage Mihomo nodes.',
            'Для управления узлами Mihomo откройте интерактивный терминал.'))
    cli.require_managed()
    return cli.submenu(c.tr('Mihomo nodes', 'Узлы Mihomo'), [
        (c.tr('Test all nodes and choose', 'Проверить все узлы и выбрать'), lambda: _select(wait, True)),
        (c.tr('Choose without testing', 'Выбрать без проверки'), lambda: _select(wait, False)),
        (c.tr('Use automatic selection', 'Включить автоматический выбор'), lambda: _automatic(wait)),
    ], detail=c.tr('Selection   ', 'Выбор узла   ') + summary())
