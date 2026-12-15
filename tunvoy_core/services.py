from pathlib import Path
import re
from subprocess import CompletedProcess
from . import common as c, host


def bootstrap_guard():
    private = '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16'
    prefix = f'add rule inet {c.TABLE} output'
    return '; '.join((
        f'create table inet {c.TABLE}',
        f'add chain inet {c.TABLE} output {{ type filter hook output priority filter; policy drop; }}',
        f'{prefix} oifname "lo" meta l4proto {{ tcp, udp }} th dport {c.PORT} meta skuid != 0 reject',
        f'{prefix} oifname "lo" accept',
        f'{prefix} ip daddr {{ {private} }} meta l4proto tcp ct state established ct direction reply accept',
        f'{prefix} ip daddr {{ {private}, 255.255.255.255 }} udp sport 68 udp dport 67 accept',
    ))


def unit_texts(binary, nft=None):
    if not re.fullmatch(r'/(?:usr/(?:local/)?)?s?bin/mihomo', binary):
        raise c.Error(c.tr('Invalid Mihomo executable path.', 'Неверный путь к исполняемому файлу Mihomo.'))
    nft = nft or host.executable('nft')
    if not re.fullmatch(r'/(?:usr/(?:local/)?)?s?bin/nft', nft):
        raise c.Error(c.tr('Invalid nft executable path.', 'Неверный путь к исполняемому файлу nft.'))
    if c.OPENRC:
        return scripts(binary, nft)
    guard, proxy, vpn = c.UNITS
    return {
        guard: f"""[Unit]
Description=Tunvoy host egress guard
DefaultDependencies=no
After=local-fs.target nftables.service
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
StandardOutput=null
StandardError=null
ExecStartPre=-{nft} '{bootstrap_guard()}'
ExecStart={c.BIN} _guard
ExecReload={c.BIN} _guard
TimeoutStartSec=30s

[Install]
WantedBy=multi-user.target
""",
        proxy: f"""[Unit]
Description=Tunvoy subscription proxy (Mihomo)
Wants=network-online.target
Requires={guard}
After=network-online.target {guard}
StartLimitIntervalSec=0

[Service]
Type=exec
User={c.USER}
Group={c.USER}
StateDirectory=tunvoy-proxy
StateDirectoryMode=0700
RuntimeDirectory=tunvoy-proxy
RuntimeDirectoryMode=0700
UMask=0077
LimitCORE=0
CoredumpFilter=0x0
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
ExecStartPre=+{c.BIN} _uplink
ExecStart={binary} -d {c.STATE} -f {c.MIHOMO}
StandardOutput=null
StandardError=null
Restart=always
RestartSec=5s
TimeoutStartSec=60s
TimeoutStopSec=20s

[Install]
WantedBy=multi-user.target
""",
        vpn: f"""[Unit]
Description=Tunvoy Proton OpenVPN TCP via Mihomo
Requires={guard}
Wants={proxy}
After={guard} {proxy} systemd-resolved.service
StartLimitIntervalSec=0

[Service]
Type=exec
RuntimeDirectory=tunvoy
RuntimeDirectoryMode=0700
UMask=0077
LimitCORE=0
CoredumpFilter=0x0
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
WorkingDirectory={c.OVPN}
StandardOutput=null
StandardError=null
ExecStart={c.BIN} _connect
TimeoutStartSec=30s
TimeoutStopSec=30s
KillMode=mixed
Restart=always
RestartSec=10s

[Install]
WantedBy=multi-user.target
"""}


def scripts(binary, nft):
    guard, proxy, vpn = c.UNITS
    supervised = """#!/sbin/openrc-run
supervisor=supervise-daemon
respawn_delay=5
respawn_max=0
retry="TERM/20/KILL/5"
umask=0077
rc_ulimit="-c 0"
output_log=/dev/null
error_log=/dev/null
"""
    return {
        guard: f"""#!/sbin/openrc-run
description="Tunvoy host egress guard"
depend() {{
    need localmount
    after nftables
    before net
}}
start() {{
    {nft} '{bootstrap_guard()}' >/dev/null 2>&1 || :
    {c.BIN} _guard
}}
stop() {{
    return 0
}}
""",
        proxy: supervised + f"""description="Tunvoy Mihomo"
command="{binary}"
command_args="-d {c.STATE} -f {c.MIHOMO}"
command_user="{c.USER}:{c.USER}"
depend() {{
    need {guard} net
}}
start_pre() {{
    checkpath -d -m 0700 -o {c.USER}:{c.USER} {c.STATE} /run/tunvoy-proxy || return 1
    {c.BIN} _uplink
}}
""",
        vpn: supervised + f"""description="Tunvoy OpenVPN"
command="{c.BIN}"
command_args="_connect"
depend() {{
    need {guard} {proxy}
}}
start_pre() {{
    checkpath -d -m 0700 -o root:root {c.RUN}
}}
"""}


def check_loaded(unit):
    if unit not in c.UNITS:
        raise c.Error(c.tr('Unknown Tunvoy service.', 'Неизвестная служба Tunvoy.'))
    expected = {'Id': unit, 'FragmentPath': str(c.UNIT_DIR / unit), 'LoadState': 'loaded',
                'NeedDaemonReload': 'no', 'StandardOutput': 'null', 'StandardError': 'null'}
    if unit != c.UNITS[0]:
        expected.update(LimitCORE='0', NoNewPrivileges='yes')
    if unit == c.UNITS[1]:
        expected.update(User=c.USER, Group=c.USER)
    elif unit == c.UNITS[2]:
        expected.update(User='', Group='')
    output = c.system('show', '--all', '--no-pager', '--property=' + ','.join(expected), unit).stdout
    values = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    if any(values.get(key) != value for key, value in expected.items()):
        raise c.Error(c.tr('The loaded service settings differ from the installed configuration.',
                           'Загруженные настройки службы отличаются от установленной конфигурации.'))


def verify():
    if c.OPENRC:
        for unit in c.UNITS:
            c.run('/bin/sh', '-n', c.UNIT_DIR/unit)
    else:
        c.run('systemd-analyze', 'verify', *(c.UNIT_DIR/u for u in c.UNITS), timeout=60)


def rc(action, *args, check=True, timeout=30, **kwargs):
    units = [a for a in args if a in c.UNITS]

    def done(code=0, value=''):
        if check and code:
            raise c.Error(c.tr(f'OpenRC: {action} exited with status {code}.',
                               f'OpenRC: команда {action} завершилась с кодом {code}.'))
        return CompletedProcess([action, *args], code, value, '')

    if action == 'daemon-reload':
        return done()
    if not units:
        raise c.Error(c.tr('Unknown OpenRC service.', 'Неизвестная служба OpenRC.'))
    for unit in units:
        level = 'boot' if unit == c.UNITS[0] else 'default'
        enabled = (Path('/etc/runlevels') / level / unit).is_symlink()
        if action == 'show':
            if 'LoadState' in args:
                return done(value='loaded' if (c.UNIT_DIR/unit).is_file() else 'not-found')
            if 'MainPID' in args and unit == c.UNITS[2]:
                if rc('is-active', unit, check=False).returncode:
                    return done(value='0')
                pid = c.load_json(c.STATUS).get('pid')
                if type(pid) is int and pid > 1:
                    try:
                        cmd = (Path('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0')
                        if cmd[-3:] == [str(c.BIN).encode(), b'_connect', b'']:
                            return done(value=str(pid))
                    except OSError:
                        pass
                return done(value='0')
        if action == 'is-enabled':
            return done(0 if enabled else 1, 'enabled' if enabled else 'disabled')
        if action in ('enable', 'disable'):
            if enabled != (action == 'enable'):
                c.run('rc-update', 'add' if action == 'enable' else 'del', unit, level,
                      timeout=timeout, check=check)
        elif action in ('is-active', 'start', 'stop'):
            active = c.run('rc-service', unit, 'status', check=False, timeout=timeout).returncode == 0
            if action == 'is-active':
                return done(0 if active else 3, 'active' if active else 'inactive')
            if action == 'stop' or not active:
                c.run('rc-service', unit, action, timeout=timeout, check=check)
        else:
            raise c.Error(c.tr('Unsupported OpenRC action.', 'OpenRC не поддерживает это действие.'))
    return done()
