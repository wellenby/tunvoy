from . import common as c, installer as inst, mihomo, network, profiles, proton


def problem(screen, message):
    if screen is None:
        print('  ' + message)
    else:
        screen.problem(message)


def field_input(screen, prompt, *, limit=4096):
    if screen is not None:
        return screen.ask(prompt, limit=limit)
    return c.read_input(prompt, limit=limit)


def login_field(screen, label):
    name = 'Логин' if label == 'username' else 'Пароль'
    prompt = c.tr(f'  OpenVPN {label} (Enter to cancel): ', f'  {name} OpenVPN (Enter — отмена): ')
    while True:
        try:
            value = c.checked_line(inst.read_secret(prompt), 127)
        except c.InputError as error:
            problem(screen, str(error))
            continue
        if not value:
            return None
        if not value.strip():
            problem(screen, c.tr(f'The OpenVPN {label} cannot contain only spaces.',
                                 f'{name} OpenVPN не может состоять из одних пробелов.'))
        elif label == 'username' and any(char.isspace() for char in value):
            problem(screen, c.tr('The OpenVPN username cannot contain spaces.',
                                 'Логин OpenVPN не должен содержать пробелы.'))
        else:
            return value


def credentials(screen=None):
    note = screen.note if screen else print
    if screen:
        screen.note(c.tr('Proton VPN  /  Account  /  OpenVPN username',
                         'Proton VPN  /  Аккаунт  /  Логин OpenVPN'), '1;36')
        print()
    note(c.tr('Use your separate OpenVPN username and password.', 'Введите отдельные логин и пароль для OpenVPN.'))
    note(c.tr('Both entries are hidden. Leave either blank to go back.',
              'Ввод скрыт. Чтобы вернуться, оставьте любое из полей пустым.'))
    print()
    while True:
        user = login_field(screen, 'username')
        if not user:
            return None
        password = login_field(screen, 'password')
        if not password:
            return None
        try:
            auth = inst.validate_auth(user + '\n' + password + '\n')
            proton.settings(auth)
            return auth
        except c.Error as error:
            problem(screen, str(error))


def subscriptions(screen=None):
    note = screen.note if screen else print
    if screen:
        screen.note(c.tr('Mihomo subscription links', 'Ссылки на подписки Mihomo'), '1;36')
        print()
    note(c.tr('Paste one trusted HTTPS link per prompt. Input is hidden.',
              'Вставляйте по одной проверенной HTTPS-ссылке. Ввод скрыт.'))
    warning = c.tr('Direct updates reveal your IP to the subscription provider.',
                   'При прямом обновлении поставщик подписки видит ваш IP-адрес.')
    if screen:
        screen.note(warning, '33')
    else:
        note(warning)
    print()
    urls = []
    while len(urls) < 32:
        label = c.tr('cancel', 'отмена') if not urls else c.tr('finish', 'готово')
        prompt = c.tr(f'  Link {len(urls) + 1} (Enter to {label}): ', f'  Ссылка {len(urls) + 1} (Enter — {label}): ')
        try:
            value = c.checked_line(inst.read_secret(prompt), 4094)
        except c.InputError as error:
            problem(screen, str(error))
            continue
        if not value:
            break
        try:
            value = value.strip()
            mihomo.validate_url(value)
        except c.Error as error:
            problem(screen, c.tr(f'{error} Try again.', f'{error} Повторите попытку.'))
            continue
        if value in urls:
            problem(screen, c.tr('That link is already in the list.', 'Эта ссылка уже есть в списке.'))
            continue
        urls.append(value)
    return tuple(urls)


def folder_help(path):
    print(c.tr(f'  Folder  {path}', f'  Папка  {path}'))
    print(c.tr('  Copy official Proton VPN profiles for Linux (TCP, .ovpn) here.',
               '  Скопируйте сюда официальные профили Proton VPN для Linux (TCP, .ovpn).'))
    if path.lstat().st_mode & 0o077:
        print(c.tr('  For a private folder, run chmod 700 ~/Tunvoy/profiles as your user.',
                   '  Ограничьте доступ командой chmod 700 ~/Tunvoy/profiles от своего имени.'))
    print(c.tr('  Spaces and parentheses are fine. Original files stay unchanged.',
               '  В именах допустимы пробелы и скобки. Оригиналы останутся без изменений.'))


def scan(screen=None):
    path = profiles.ensure_folder()
    folder_help(path)
    while True:
        batch = profiles.read_folder(path)
        if batch:
            return batch
        print(c.tr('No profiles found. You can copy files now from another terminal.',
                   'Профили не найдены. Скопируйте их из другого терминала.'))
        while True:
            action = field_input(screen, c.tr(
                'Press Enter to scan again or type Q to go back: ',
                'Enter — проверить ещё раз, Q — назад: '), limit=16).strip().lower()
            if action in ('q', '0'):
                return {}
            if action in ('', 'r'):
                break
            problem(screen, c.tr('Press Enter to scan or Q to go back.',
                                 'Нажмите Enter для поиска профилей или Q для возврата.'))


def begin(screen, title):
    if screen.active:
        screen.start(title)
    else:
        print('\n  ' + title + '\n')


def full_value(screen, label, value, code='1'):
    text = ''.join(ch if ch.isprintable() else '?' for ch in str(value))
    if not screen.active or screen.clip(text, screen.value_width(label)) == text:
        screen.field(label, text, code)
    else:
        screen.note(label, '2')
        screen.note(text, code)


def copy_folder(screen):
    begin(screen, c.tr('Copy Proton profiles', 'Копирование профилей Proton'))
    screen.note(c.tr('Source folder', 'Исходная папка'), '1;36')
    screen.note(c.tr('Enter an absolute path or use ~/ for your home folder.',
                     'Укажите полный путь или начните с ~/ для домашней папки.'), '2')
    screen.note(c.tr('Only Linux TCP .ovpn files in this folder are read.',
                     'Только TCP-профили .ovpn для Linux. Вложенные папки не проверяются.'), '2')
    print()
    full_value(screen, c.tr('Destination', 'Куда'), profiles.ensure_folder())
    print()
    while True:
        value = field_input(screen, screen.paint(c.tr(
            '  Folder (Enter to go back): ',
            '  Папка (Enter — назад): '), '1;36')).strip()
        if value.lower() in ('', '0', 'q'):
            return False
        try:
            plan = profiles.copy_plan(value)
            break
        except c.Error as error:
            problem(screen, str(error))
    while True:
        begin(screen, c.tr('Copy Proton profiles', 'Копирование профилей Proton'))
        full_value(screen, c.tr('From', 'Откуда'), plan.source)
        full_value(screen, c.tr('To', 'Куда'), plan.target)
        print()
        screen.field(c.tr('New profiles', 'Новые профили'), len(plan.add), '1;32')
        screen.field(c.tr('Already here', 'Уже есть'), len(plan.same))
        print()
        screen.note(c.tr('Originals stay in place. Existing files are never overwritten.',
                         'Оригиналы останутся на месте. Существующие файлы не изменятся.'), '2')
        if not plan.add:
            screen.note(c.tr('All profiles are already in the destination.',
                             'Все профили уже есть в целевой папке.'), '32')
            screen.pause()
            return True
        screen.rule()
        screen.option('L', c.tr('List new profiles', 'Список новых профилей'))
        prompt = screen.paint(c.tr('  YES to copy, L for list, Enter to cancel: ',
                                   '  YES — копировать, L — список, Enter — отмена: '), '1;36')
        while True:
            answer = field_input(screen, prompt, limit=16)
            if answer == 'YES' or answer.lower() in ('', '0', 'q', 'l'):
                break
            problem(screen, c.tr('Type YES to copy or press Enter to cancel.',
                                 'Введите YES для копирования или нажмите Enter для отмены.'))
        if answer.lower() == 'l':
            begin(screen, c.tr('New profiles', 'Новые профили'))
            screen.show(list(plan.add))
            continue
        if answer != 'YES':
            return False
        profiles.copy_from(plan)
        return True


def server_pages(screen, names):
    if not screen.active:
        return [(0, len(names))]
    capacity = max(1, screen.height - (14 if screen.compact else 16))
    width = max(1, screen.width - 9)
    pages = []
    first, used = 0, 0
    for index, name in enumerate(names):
        cost = 1 + (len(name) - 1) // width
        if used and used + cost > capacity:
            pages.append((first, index))
            first, used = index, 0
        used += cost
    return [*pages, (first, len(names))]


def server_page(screen, guided):
    path = profiles.ensure_folder()
    title = (c.tr('1 of 5  /  Proton VPN profiles', '1 из 5  /  Профили Proton VPN')
             if guided else c.tr('Proton server', 'Сервер Proton'))
    page = 0
    notice = ''
    while True:
        batch = profiles.read_folder(path)
        names = list(batch)
        begin(screen, title)
        pages = server_pages(screen, names)
        page = min(page, len(pages) - 1)
        offset, end = pages[page]
        choices = {str(index + 1): names[index] for index in range(offset, end)}
        home = profiles._home_for(profiles._owner())
        display = '~/' + str(path.relative_to(home)) if screen.active and path.is_relative_to(home) else path
        full_value(screen, c.tr('Profile folder', 'Папка профилей'), display)
        if notice and not screen.compact:
            screen.note(notice, '32')
        if not screen.compact:
            print()
        if not names:
            screen.note(c.tr('No profiles found', 'Профили не найдены'), '1;33')
            screen.note(c.tr('Add Proton VPN profiles for Linux in TCP format.',
                             'Добавьте TCP-профили Proton VPN для Linux.'), '2')
            print()
            screen.note(c.tr('Copy .ovpn files here from another terminal and press R.',
                             'Скопируйте сюда файлы .ovpn из другого терминала и нажмите R.'))
            screen.note(c.tr('Choose D if your files are already on this host.',
                             'Если файлы уже на этом компьютере, нажмите D.'))
            prompt = c.tr('  Enter to scan again, D to copy, 0 to go back: ',
                          '  Enter — повторить поиск, D — копировать, 0 — назад: ')
        else:
            screen.note(c.tr('Choose the first server. All profiles will be installed.',
                             'Выберите первый сервер. Будут установлены все профили.'), '1;36')
            if not screen.compact:
                print()
            for number, name in choices.items():
                screen.option(number, name)
            if len(pages) > 1:
                screen.note(c.tr(f'{offset+1}-{end} of {len(names)}    N next    P previous',
                                 f'{offset+1}-{end} из {len(names)}    N далее    P назад'), '2')
            prompt = c.tr('  Server number (0 to go back): ', '  Номер сервера (0 — назад): ')
        print()
        screen.rule()
        screen.option('D', c.tr('Copy from another folder', 'Скопировать из другой папки'))
        screen.option('R', c.tr('Scan profile folder again', 'Повторить поиск профилей'))
        screen.option('0', c.tr('Back to menu', 'Вернуться в меню'))
        while True:
            answer = field_input(screen, screen.paint(prompt, '1;36'), limit=16).strip().lower()
            if answer in choices:
                return batch, choices[answer]
            if answer in ('0', 'q') or (names and not answer):
                return None
            if answer in ('', 'r', 'd') or (len(pages) > 1 and answer in ('n', 'p')):
                break
            if choices:
                screen.problem(c.tr('Choose a server number shown on this page, D, R or 0.',
                                    'Введите номер сервера с этой страницы, D, R или 0.'))
            else:
                screen.problem(c.tr('No servers yet. Choose D to copy, R to scan or 0 to go back.',
                                    'Нет серверов. D — копировать, R — повторить поиск, 0 — назад.'))
        notice = ''
        if answer == 'd':
            try:
                if copy_folder(screen):
                    notice = c.tr('Profile folder ready.', 'Папка профилей готова.')
                    page = 0
            except (c.Error, OSError) as exc:
                problem(screen, str(exc) if isinstance(exc, c.Error) else c.tr(
                    'Cannot open this folder.',
                    'Не удалось открыть папку.'))
                screen.pause()
        elif answer in ('', 'r'):
            page = 0
        elif answer == 'n':
            page = (page + 1) % len(pages)
        else:
            page = (page - 1) % len(pages)


class Draft:
    def __init__(self, screen=None):
        self.screen = screen
        self.prepare = None
        self.items = {}
        self.selected = None
        self.auth = None
        self.shield = None
        self.disable_accelerator = False
        self.urls = ()
        self.dns = [c.DEFAULT_DNS]
        self.logging = False

    def choose_server(self, *, guided=False):
        view = self.screen
        if view is None:
            from .cli import screen as view
        result = server_page(view, guided)
        if result is None:
            return False
        self.items, self.selected = result
        return True

    def login(self):
        value = credentials(self.screen)
        if value is None:
            return False
        entered, disabled = proton.settings(value)
        if (entered or 'f0' in value.splitlines()[0].split('+')[1:]) and self.shield is not None and entered != self.shield:
            raise c.Error(c.tr(
                'This login specifies a different NetShield mode. Enter the original username.',
                'В логине указан другой режим NetShield. Введите исходный логин.'))
        if disabled and self.shield is not None and not self.disable_accelerator:
            raise c.Error(c.tr('This login disables VPN Accelerator. Enter the original username.',
                               'Этот логин отключает VPN Accelerator. Введите исходный логин.'))
        self.auth = value if self.shield is None else proton.change(value, self.shield, self.disable_accelerator)
        self.disable_accelerator = disabled if self.shield is None else self.disable_accelerator
        return True

    def shield_mode(self):
        return proton.mode(self.auth) if self.auth else (self.shield or 0)

    def protection(self, *, guided=False):
        inst.interactive_access()
        if self.screen is None:
            from .cli import screen
        else:
            screen = self.screen
        choice = proton.select(screen, (self.shield_mode(), self.disable_accelerator), guided=guided, draft=True)
        if choice is None:
            return False
        if self.auth:
            self.auth = proton.change(self.auth, *choice)
        self.shield, self.disable_accelerator = choice
        return True

    def links(self):
        if self.urls:
            print(c.tr(
                'Entering new links replaces the draft list. Leave the first link blank to keep it.',
                'Новые ссылки заменят список. Чтобы сохранить его, оставьте первое поле пустым.'))
        values = subscriptions(self.screen)
        if not values:
            return False
        self.urls = values
        return True

    def resolvers(self):
        print(c.tr('Mihomo uses these servers outside the VPN.', 'Mihomo обращается к этим серверам вне VPN.'))
        print(c.tr('Current servers:', 'Текущие серверы  '), ' '.join(self.dns))
        print(c.tr(f'Use up to eight HTTPS resolvers such as {c.DEFAULT_DNS}.',
                   f'Укажите до восьми DNS-серверов с HTTPS, например {c.DEFAULT_DNS}.'))
        print(c.tr('Bare IPv4 addresses send DNS queries without encryption.',
                   'Для обычных IPv4-адресов DNS-запросы идут без шифрования.'))
        while True:
            value = field_input(self.screen, c.tr(
                'New servers separated by spaces (Enter to cancel): ',
                'Новые серверы через пробел (Enter — отмена): '))
            if not value:
                return
            try:
                self.dns = network.dns_list({'dns': {'default-nameserver': value.split()}})
                return
            except c.Error as error:
                problem(self.screen, str(error))

    def toggle_logs(self):
        self.logging = not self.logging
        print(c.tr('Event logging will be ' + ('on' if self.logging else 'off') + ' after setup.',
                   'После настройки журнал событий будет ' + ('включён.' if self.logging else 'выключен.')))
        print(c.tr('Only timestamps and predefined events are recorded. System logs are separate.',
                   'В журнале только время и тип события. Системные журналы ведутся отдельно.'))
        if self.screen and self.screen.active:
            self.screen.hold = True

    def step(self, title):
        if self.screen and self.screen.active:
            self.screen.start(title)
        else:
            print('\n' + title)

    def guided(self):
        if not self.screen or not self.screen.active:
            print(c.tr('\nGuided setup   |   Return to the main menu at any step.',
                       '\nМастер настройки   |   В главное меню можно вернуться на любом шаге.'))
            print(c.tr('Completed steps are kept until you exit. Choose 0 to resume.',
                       'Настройки хранятся до выхода. Чтобы продолжить, выберите 0.'))
        if not self.selected:
            if not self.choose_server(guided=True):
                return False
        if not self.auth:
            self.step(c.tr('2 of 5  /  OpenVPN login', '2 из 5  /  Вход в OpenVPN'))
            if not self.login():
                return False
        if self.shield is None:
            if not self.screen or not self.screen.active:
                self.step(c.tr('3 of 5  /  Proton VPN settings', '3 из 5  /  Настройки Proton VPN'))
            if not self.protection(guided=True):
                return False
        if not self.urls:
            self.step(c.tr('4 of 5  /  Mihomo subscriptions', '4 из 5  /  Подписки Mihomo'))
            if not self.links():
                return False
        self.step(c.tr('5 of 5  /  Review and connect', '5 из 5  /  Проверка и подключение'))
        return True

    def review(self):
        missing = [label for value, label in (
            (self.selected, c.tr('1  Choose a Proton server', '1  Выберите сервер Proton')),
            (self.auth, c.tr('3  Enter your OpenVPN login', '3  Введите логин и пароль OpenVPN')),
            (self.urls, c.tr('4  Add a subscription', '4  Добавьте подписку')),
        ) if not value]
        if missing:
            print(c.tr('Complete these steps first or choose 0 for guided setup.',
                       'Сначала выполните эти шаги или выберите 0 для запуска мастера.'))
            for label in missing:
                print('  ' + label)
            return False
        if self.screen and self.screen.active:
            view = self.screen
            if view.alternate and (view.height < 21 or view.width < 62
                                   or len(' '.join(self.dns)) + 19 > view.width
                                   or len(self.selected) + 19 > view.width):
                view.scrollback()
            full_value(view, c.tr('First server', 'Первый сервер'), self.selected, '1;36')
            view.field(c.tr('Profiles', 'Профили'), len(self.items))
            full_value(view, 'NetShield', proton.labels()[self.shield_mode()])
            view.field(c.tr('Accelerator', 'Ускорение'), proton.accelerator()[self.disable_accelerator])
            full_value(view, c.tr('Subscriptions', 'Подписки'),
                       c.tr(f'{len(self.urls)} (direct updates)', f'{len(self.urls)} (обновление напрямую)'))
            full_value(view, c.tr('Bootstrap DNS', 'Начальный DNS'), ' '.join(self.dns))
            view.field(c.tr('Event logging', 'Журнал событий'),
                       c.tr('On', 'Вкл.') if self.logging else c.tr('Off', 'Выкл.'))
            if not view.compact:
                print()
            view.rule()
            view.note(c.tr(
                'Saves credentials. Enables host-wide VPN and kill switch now and at boot.',
                'Данные входа сохранятся. VPN и блокировка трафика вне VPN включатся для всей системы сейчас и при загрузке.'))
            view.note(c.tr('Blocks external IPv6. Keep the same interface and subnet.',
                           'Внешний IPv6 блокируется. Не меняйте интерфейс и подсеть.'))
            view.note(c.tr('Proxy, provider and bootstrap DNS can see your direct IP.',
                           'Прокси, поставщик подписки и начальный DNS видят ваш реальный IP.'))
            if not self.dns[0].startswith('https://'):
                view.note(c.tr('Bootstrap DNS is unencrypted.', 'Запросы к начальному DNS не шифруются.'), '33')
            view.note(c.tr('Keep console access and a second LAN SSH session.',
                           'Сохраните доступ к консоли и второй сеанс SSH по локальной сети.'), '33')
            view.note(c.tr('If the VPN fails, Internet access may stay blocked.',
                           'При сбое VPN интернет может остаться заблокированным.'), '33')
            return True
        print(c.tr(f'  First server    {self.selected}', f'  Первый сервер   {self.selected}'))
        print('  NetShield       ' + proton.labels()[self.shield_mode()])
        print(c.tr('  Accelerator     ', '  Ускорение       ') + proton.accelerator()[self.disable_accelerator])
        print(c.tr(f'  Profiles        {len(self.items)}', f'  Профили         {len(self.items)}'))
        print(c.tr(f'  Subscriptions   {len(self.urls)} (direct updates)',
                   f'  Подписки        {len(self.urls)} (обновление напрямую)'))
        print(c.tr('  Bootstrap DNS  ', '  Начальный DNS  '), ' '.join(self.dns))
        print(c.tr('  Event logging  ', '  Журнал событий '), c.tr('On', 'Вкл.') if self.logging else c.tr('Off', 'Выкл.'))
        if not self.dns[0].startswith('https://'):
            print(c.tr('WARNING: Bootstrap DNS is unencrypted.',
                       'Внимание! Запросы к начальному DNS не шифруются.'))
        print()
        note = self.screen.note if self.screen else print
        note(c.tr(
            'Saves credentials. Starts the host-wide VPN and kill switch now and at boot.',
            'Данные входа сохранятся. VPN и блокировка трафика вне VPN включатся для всей системы сейчас и при загрузке.'))
        note(c.tr('External IPv6 will be blocked. Keep the same interface and subnet.',
                  'Внешний IPv6 блокируется. Не меняйте интерфейс и подсеть.'))
        note(c.tr('The proxy, subscription provider and bootstrap DNS can see your direct IP.',
                  'Прокси, поставщик подписки и начальный DNS видят ваш реальный IP.'))
        note(c.tr('Keep a local console and a second LAN session available.',
                  'Сохраните доступ к локальной консоли и второй сеанс по локальной сети.'))
        note(c.tr('If the VPN fails, Internet access may stay blocked.',
                  'При сбое VPN интернет может остаться заблокированным.'))
        return True

    def validated(self):
        if self.selected not in self.items or not self.auth or not 1 <= len(self.urls) <= 32:
            raise c.Error(c.tr('Complete the profile, login and subscription steps first.',
                               'Сначала выберите сервер, укажите данные входа и добавьте подписку.'))
        if profiles.read_folder(profiles.ensure_folder()) != self.items:
            self.selected, self.items = None, {}
            raise c.Error(c.tr('Profiles changed. Choose a server again to review the new list.',
                               'Профили изменились. Проверьте новый список и снова выберите сервер.'))
        return self.configuration()

    def configuration(self):
        if self.selected not in self.items or not self.auth or not 1 <= len(self.urls) <= 32:
            raise c.Error(c.tr('Complete the profile, login and subscription steps first.',
                               'Сначала выберите сервер, укажите данные входа и добавьте подписку.'))
        providers = {}
        for number, url in enumerate(self.urls, 1):
            key = f'subscription-{number}'
            providers[key] = mihomo.provider(key, url)
        config = mihomo.build(providers, self.dns)
        return self.selected, self.items.copy(), inst.validate_auth(self.auth), config, self.logging
