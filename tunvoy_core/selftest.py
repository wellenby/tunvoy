import errno
import json
import os
import select
import socket
import sys
from pathlib import Path
from . import common as c, host, network, services


def run():
    binary = host.executable('unshare')
    args = ('--lang', 'ru') if c.language() == 'ru' else ()
    c.run(binary, '--net', '--', sys.executable, '-I', Path(sys.argv[0]).resolve(),
          *args, '_netns', str(os.getpid()), capture=False, timeout=60)


def isolation(parent):
    if parent <= 1 or parent != os.getppid():
        raise c.Error(c.tr('Cannot verify the parent process of the network test.',
                           'Не удалось проверить родительский процесс сетевого теста.'))
    try:
        ns = os.stat('/proc/self/ns/net').st_ino
        previous = {os.stat(f'/proc/{pid}/ns/net').st_ino for pid in (1, parent)}
    except OSError:
        raise c.Error(c.tr('Cannot access /proc/*/ns/net to verify isolation. Network test stopped.',
                           'Нет доступа к /proc/*/ns/net для проверки изоляции. Сетевой тест остановлен.')) from None
    if ns in previous:
        raise c.Error(c.tr('Network isolation failed. Test stopped.', 'Не удалось изолировать сеть. Тест остановлен.'))
    try:
        links = json.loads(c.run('ip', '-j', 'link', 'show').stdout)
    except ValueError:
        raise c.Error(c.tr('Cannot verify the network namespace. Test stopped.',
                           'Не удалось проверить сетевое пространство имён. Тест остановлен.')) from None
    if (not isinstance(links, list) or len(links) != 1 or not isinstance(links[0], dict)
            or links[0].get('ifname') != 'lo' or c.run('nft', 'list', 'tables').stdout.strip()):
        raise c.Error(c.tr('The network namespace is not empty. Test stopped.',
                           'Сетевое пространство имён не пусто. Тест остановлен.'))


def _restricted(uid, probe):
    pid = os.fork()
    if not pid:
        try:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(uid)
            probe()
        except BaseException:
            os._exit(1)
        os._exit(0)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]):
        raise c.Error(c.tr('A restricted user probe failed. Check the UID and firewall policy.',
                           'Не прошла проверка от имени пользователя с ограниченными правами. Проверьте UID и правила межсетевого экрана.'))


def udp(address, port, allowed, *, source=0, uid=None):
    if uid is not None:
        _restricted(uid, lambda: udp(address, port, allowed, source=source))
        return
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if source:
            sock.bind(('192.168.42.10', source))
        if address == '255.255.255.255':
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.sendto(b'tunvoy-test', (address, port))
        except OSError as exc:
            if not allowed and exc.errno in (errno.EACCES, errno.EPERM):
                return
            raise c.Error(c.tr('The UDP probe failed unexpectedly.', 'Непредвиденный сбой проверки UDP.')) from None
        if not allowed:
            raise c.Error(c.tr('A UDP probe passed when it should have been blocked.',
                               'Проверочный пакет UDP прошёл, хотя должен был быть заблокирован.'))


def tcp(address, allowed, *, uid=None):
    if address not in ('127.0.0.1', '::1'):
        raise c.Error(c.tr('The TCP probe requires a loopback address.',
                           'Для проверки TCP нужен адрес петлевого интерфейса.'))
    family = socket.AF_INET6 if ':' in address else socket.AF_INET

    def connect():
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(0.75)
            try:
                client.connect((address, c.PORT))
            except (TimeoutError, ConnectionRefusedError, PermissionError):
                if allowed:
                    raise c.Error(c.tr('The loopback TCP probe could not connect.',
                                       'Не удалось установить TCP-соединение через петлевой интерфейс.')) from None
                return
            if not allowed:
                raise c.Error(c.tr('A restricted TCP probe reached the loopback proxy port.',
                                   'Пользователь с ограниченными правами смог подключиться по TCP к локальному порту прокси.'))

    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, c.PORT))
        listener.listen(1)
        if uid is None:
            connect()
        else:
            _restricted(uid, connect)
        ready = select.select([listener], [], [], 0.05)[0]
        if bool(ready) != allowed:
            raise c.Error(c.tr('The loopback TCP listener saw an unexpected connection state.',
                               'На петлевом интерфейсе обнаружено неожиданное состояние TCP-соединения.'))


def child(parent):
    isolation(parent)
    print(c.tr('[ OK ] Network namespace isolated. Checking a virtual interface.',
               '[ OK ] Сетевое пространство имён изолировано. Проверяем виртуальный интерфейс.'), flush=True)
    dev = 'tvcheck0'
    uid = 931
    data = dict(interface=dev, lan='192.168.42.0/24', gateway='192.168.42.1')
    c.run('ip','link','set','lo','up')
    c.run('ip','link','add',dev,'type','dummy')
    c.run('ip','link','set',dev,'up')
    c.run('ip','-4','addr','add','192.168.42.10/24','dev',dev)
    c.run('ip','-4','route','add','default','via',data['gateway'],'dev',dev)
    if network.detect() != data:
        raise c.Error(c.tr('The test selected the wrong interface.', 'Во время теста выбран неверный интерфейс.'))
    udp('1.1.1.1',443,True)
    udp(data['gateway'],53,True)
    udp('1.1.1.1', 67, True, source=68)
    udp('255.255.255.255', 67, True, source=68)
    udp('127.0.0.1', c.PORT, True, uid=65534)
    tcp('127.0.0.1', True, uid=65534)
    ipv6 = Path('/proc/sys/net/ipv6/conf')/dev/'disable_ipv6'
    test6 = ipv6.is_file() and ipv6.read_text().strip() == '0'
    loop6 = test6 and Path('/proc/sys/net/ipv6/conf/lo/disable_ipv6').read_text().strip() == '0'
    if loop6:
        udp('::1', c.PORT, True, uid=65534)
        tcp('::1', True, uid=65534)
    if test6:
        c.run('ip','-6','addr','add','2001:db8::1/64','dev',dev,'nodad')
        udp('2001:db8::2',443,True)
    print(c.tr('[ OK ] UDP and loopback TCP probes passed before loading the firewall rules.',
               '[ OK ] До загрузки правил межсетевого экрана проверки UDP и TCP на петлевом интерфейсе прошли успешно.'), flush=True)
    table = str(c.ROUTE_TABLE)
    c.run('ip','-4','route','add','table',table,data['lan'],'dev',dev,'scope','link')
    c.run('ip','-4','route','add','table',table,'default','via',data['gateway'],'dev',dev)
    c.run('ip','-4','rule','add','pref',table,'uidrange',f'{uid}-{uid}','lookup',table)
    if not network.check_policy(uid, data):
        raise c.Error(c.tr('Cannot verify the UID routing rule.',
                           'Не удалось проверить правило маршрутизации по UID.'))
    print(c.tr('[ OK ] UID rule and routing table verified.',
               '[ OK ] Правило по UID и таблица маршрутизации проверены.'), flush=True)
    bootstrap = services.bootstrap_guard()
    c.run('nft', bootstrap)
    udp('1.1.1.1', 443, False)
    udp(data['gateway'], 53, False)
    udp('1.1.1.1', 67, False, source=68)
    udp('255.255.255.255', 67, True, source=68)
    udp('127.0.0.1', c.PORT, False, uid=65534)
    tcp('127.0.0.1', False, uid=65534)
    if c.run('nft', bootstrap, check=False).returncode == 0:
        raise c.Error(c.tr('The early guard unexpectedly replaced an existing table.',
                           'При запуске защиты существующая таблица была неожиданно заменена.'))
    udp('1.1.1.1', 443, False)
    udp(data['gateway'], 53, False)
    print(c.tr('[ OK ] The early guard blocked direct traffic and refused duplicate creation.',
               '[ OK ] При запуске защита заблокировала прямой трафик и не позволила повторно создать таблицу.'), flush=True)
    for endpoints, server in (
        ([('208.67.220.220', 443)], data['gateway']),
        ([('208.67.220.220', 443), ('208.67.222.222', 8443)], 'https://192.168.42.1/dns-query'),
    ):
        guard = network.rules(data, uid, endpoints, [server])
        c.run('nft','-c','-f','-',input_text=guard)
        c.run('nft','-f','-',input_text=guard)
        network.verify_guard(guard)
        udp('1.1.1.1',443,False)
        udp('192.168.42.2',22,True)
        udp(data['gateway'],53,False)
        udp(data['gateway'], 853, False)
        udp('1.1.1.1', 67, False, source=68)
        udp('255.255.255.255', 67, True, source=68)
        udp(data['gateway'], 67, True, source=68)
        udp('127.0.0.1', c.PORT, True)
        udp('127.0.0.1', c.PORT, False, uid=65534)
        tcp('127.0.0.1', False, uid=65534)
        tcp('127.0.0.1', True)
        udp('1.1.1.1', 443, False, uid=65534)
        udp('1.1.1.1', 443, True, uid=uid)
        udp(data['gateway'], 53, server == data['gateway'], uid=uid)
        udp('1.1.1.1', 53, False, uid=uid)
        udp('1.1.1.1', 853, False, uid=uid)
        udp('208.67.220.220', 443, False, uid=uid)
        if test6:
            udp('2001:db8::2',443,False)
            udp('2001:db8::2', 443, False, uid=uid)
            if loop6:
                udp('::1', c.PORT, False, uid=65534)
                tcp('::1', False, uid=65534)
                tcp('::1', True)
    print(c.tr('[ OK ] Replaced nftables rules. LAN UDP passed. External IPv4 and DNS probes were blocked.',
               '[ OK ] Правила nftables обновлены. UDP в локальной сети работает. Внешний трафик IPv4 и DNS заблокирован.'))
    print(c.tr('[ OK ] DHCP destination limits, loopback access and proxy UID exceptions passed.',
               '[ OK ] Проверены ограничения адресов DHCP, доступ через петлевой интерфейс и исключения для UID прокси.'))
    print('IPv6 UDP:', c.tr('blocked', 'заблокирован') if test6 else
          c.tr('skipped because IPv6 is disabled in the test namespace',
               'проверка пропущена, так как IPv6 отключён в тестовом пространстве имён'))
    print(c.tr('NETNS_OK. The live VPN tunnel and SSH connection were not tested.',
               'NETNS_OK. Действующий туннель VPN и подключение SSH не проверялись.'))
