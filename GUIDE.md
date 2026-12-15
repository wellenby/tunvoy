# Tunvoy user guide

[Quick start](README.md) · [Recovery and removal](REINSTALL.md) · [Verification](REVIEW.md)

## Main menu

For a new installation, [download the installer](README.md#download-and-verify) as `~/tunvoy.zip` and open **Overview** with `python3 -I ~/tunvoy.zip`. See [installation options](#installation-options) for the other entry points. Once the manager is installed, use the following command from the local console or the original direct LAN SSH shell.

```bash
tunvoy
```

If the command is outside your `PATH`, run `/usr/local/bin/tunvoy`. In an interactive terminal the installed launcher starts sudo when necessary. In SSH it asks sudo to preserve `SSH_CONNECTION` and adds `--require-ssh`. The latter requires a verified direct LAN session even if Tunvoy cannot identify the original SSH process. Leave it out at a local console. The explicit command for an SSH administrator is below.

```bash
sudo --preserve-env=SSH_CONNECTION /usr/local/bin/tunvoy --require-ssh
```

Tunvoy uses the SSH addresses and return route to check whether the connection should survive activation of the kill switch. The check cannot guarantee uninterrupted access. If SSH details are missing, exit and run `tunvoy` in the original direct LAN shell. If sudo cannot preserve them, use a local console. Never set the variable manually. A non-interactive process must already have the required privileges.

On an unconfigured host, choose **0** to start or resume [guided setup](#first-connection). For manual configuration choose **1** for the server, **3** for your login and **4 → 1** for subscription links, in any order. Return to Overview with **0** from the subscriptions submenu. Review optional settings with **5** and **7**. Choose **2** to review and connect. **Q** exits the main menu and discards the in-memory draft. Profiles you explicitly copied into `~/Tunvoy/profiles` stay there. In a submenu, follow the prompt to return.

| Key | Before the first connection | Once configured |
| --- | --- | --- |
| 0 | Start or resume guided setup | — |
| 1 | Scan the folder and choose a Proton server | Switch Proton server, scan for new files or open Proton VPN settings |
| 2 | Review and connect | Reconnect using the current settings |
| 3 | Enter or replace the OpenVPN login | Manage profiles, login and Proton VPN settings |
| 4 | Enter subscription links or change bootstrap DNS | Refresh, add, replace or remove subscriptions. Change the update route or DNS. |
| 5 | Toggle event recording for the first connection | Toggle recording, view events or clear them |
| 6 | Check the host, install dependencies, manage saved files | Inspect the connection, run checks, manage backups, repair or uninstall |
| 7 | Choose [Proton VPN settings](#proton-vpn-settings) | Check IP and location |
| 8 | — | Choose a preferred Mihomo node or test proxy delays |
| 9 | — | Check software releases and update |
| 10 | — | Test the full VPN connection |
| L | Choose English or Russian | Change the interface language |
| E | Review recent errors when available | Review recent errors when available |
| R | Refresh the overview | Refresh the VPN, kill switch and Mihomo selection |
| Q | Discard the draft and exit | Exit the menu and leave services running |

After activation, the overview shows connection details. An interrupted operation opens [recovery options](REINSTALL.md). If prompted for confirmation, type uppercase `YES` to proceed. Uninstall requires typing `REMOVE`.

## Language

The default is English. Press **L** at the main menu, choose **1** for English or **2** for Russian, then press **Enter**. The menu redraws immediately. The draft, active connection, profiles and network configuration stay intact. **Enter** on an empty line keeps the current language. **0** or **Q** cancels the selection. Confirmations such as `YES` and `REMOVE` and the letter shortcuts use Latin characters in both languages.

An interactive ZIP `install` offers the same choice before checking requirements. Cancelling at that prompt stops installation. Explicit choices are saved per account in `~/Tunvoy/language`, separate from VPN settings. Choosing a language may create `~/Tunvoy` before installation. The choice survives updates, removal and a later decision to cancel setup. If Tunvoy cannot safely save the preference, it reports the problem and uses the choice for the current session.

Use `python3 -I ~/tunvoy.zip --lang ru` or `tunvoy --lang en` to override the language for one run. Supply the option before a command such as `tunvoy --lang ru check`. With a language override, installation skips the language prompt. The flags `--verify`, `--check` and `--no-menu` also skip the prompt. Output from external tools, system services and saved diagnostic events may remain in English.

When an older configured manager opens from a new ZIP, its menus still belong to the installed version. Run the ZIP with `install` to review the update. Keep a local console and a second direct LAN session available during the restart.

## Terminal overview

Short menus refresh in place. The guided server list uses **N** and **P** to switch pages when it fills the screen. Long reports use terminal scrollback. Scroll up and down in your terminal, then press **Enter** to return or type a row number at a selection prompt. All health checks appear in one report. Failed checks appear at the end, just above the summary. Use **R** to refresh the overview without reconnecting.

When a prompt rejects input, follow its hint to retry or return. Enter one value at a time. Only enter a server number shown on the current page. If the list is empty, use **D** to copy profiles or **R** to scan again. To revisit an error after the screen refreshes, choose **E** on Overview when available. The menu keeps up to eight recent error messages in memory for the current session, newest first. This list is separate from event logs and is never saved to a file.

Long output can stay in your terminal's scrollback even after exit, independently of event logging. Protect terminal history and avoid sharing personal information. The scrollback size and mouse or keyboard controls depend on your terminal or multiplexer. Enable scrollback if you cannot see the earlier lines. For a continuous transcript without terminal control codes, run `tunvoy --plain`. A nonempty `NO_COLOR` environment variable disables color when passed through sudo.

On compatible terminals the menu uses 256 colors and falls back to basic ANSI on other color terminals. Regional flag pairs in provider labels appear as letters, such as **SE**, to avoid missing glyphs. This only changes the display. Provider names retain their original language.

The overview shows the selected Proton profile, the current **Mihomo node** and its **Subscription**. These are separate parts of the connection. Tunvoy checks the local Mihomo selector and matches its selection to the managed subscription data. The provider controls the label. It does not establish a physical location or the path of every open socket. Tunvoy reads this information on demand, with no network probe or automatic reselection. A reconnect can choose a different node.

The overview and interactive `status` show the node label only with a verified connection. Unavailable or inconsistent selections show **Unavailable**. Secret-like and unsafe labels can appear as **Name hidden**. Long values may be shortened. Treat terminal output as private. Node names are excluded from redirects of `status`, diagnostic reports, event logs and the supervisor status file. The subscription content itself still lives in the private Mihomo cache.

### Mihomo nodes

Choose **8 · Mihomo nodes**. Option **1** tests the current subscriptions and lists recognized proxy nodes in order of increasing HTTPS delay. The number in brackets identifies the subscription. A double dash means no usable measurement. You can try that node anyway. Option **2** lists nodes without running the group test. For a long list, scroll in your terminal, then enter the node number or press Enter to go back.

Confirm a selection to reconnect. Tunvoy stores a hash based on the subscription identifier and URL, the node label and protocol. It tries that preference first on future connections, including boot. The provider can change the server behind a label. Replacing a subscription or renaming a node can break the match. The selection identifies a subscription entry and cannot guarantee a fixed IP.

If the preferred entry is missing or fails, Tunvoy can use a responding node from any configured subscription. **Fallback** on the overview means a different entry is active. The next reconnect retries the preference. Choose **8 → 3** to clear it and restore automatic selection. Changing the Proton profile keeps the preference. Node probes run through Mihomo outside the Proton tunnel. They do not measure throughput or end-to-end VPN latency.

### VPN speed test

Choose **10 · VPN speed test** and review the prompt. After confirmation Tunvoy normally makes five transfers to `ams.speedtest.clouvider.net` in Amsterdam. It measures three HTTPS response times, downloads 8 MiB and uploads 2 MiB of random bytes. The endpoint sees the VPN exit address. Additional protocol traffic counts toward data usage. This feature requires curl 8.4 or newer and an unprivileged nobody account.

The test checks the tunnel, guard and DNS route before and after each request. IPv4 HTTPS transfers bind to the VPN interface. If a transfer breaks with curl code 18, 52, 55, 56 or 92, Tunvoy waits one second, checks the connection again and retries only that request. One retry is allowed across the whole test. It can use up to 8 MiB of extra payload. A failed transfer never contributes to the result. A changed connection, a second interruption, or a failure such as a timeout or certificate error stops the test. A successful retry is marked in the results. TTFB is the median time to the first response byte across three fresh connections. Rates include connection setup for one transfer per direction. Compare runs using the same node, exit and test service. TTFB differs from an ICMP round trip.

### Software updates

Open **9 · Updates** on a configured host. Opening this menu reads local versions only. No timer or startup job checks for software updates. The subscription refresh and VPN health checks operate separately.

1. Tunvoy uses the public GitHub repository selected when the release was built. It checks the numeric repository ID and a fingerprint of the owner ID. A new owner or repository cannot silently take over the update channel. Earlier repository preferences in settings and backups are ignored. Mihomo uses `MetaCubeX/mihomo`.
2. Choose **1 · Check for updates** to contact GitHub. The check reads the release GitHub marks as latest. It accepts stable numeric tags with an optional `v` prefix, two components for Tunvoy and three for Mihomo. A Tunvoy release must provide a single matching asset named `tunvoy-MAJOR.MINOR.zip` with a GitHub SHA-256 digest. Review either product independently. The check alone does not install anything.
3. Select an available update. Choose **1 · Download and install** or **2 · Install from home folder**. For a manual download, use the displayed URL and exact filename. Put the file in the home directory of the user who launched Tunvoy. Both paths need GitHub connectivity to recheck the release, asset address, file size and SHA-256. A changed release or missing digest stops installation.
4. Review the source and prompts. GitHub supplies both the files and their checksums. These checks detect mismatches but do not authenticate an independent publisher signature. Only approve trusted releases. The installer and package scripts run as root. Keep a second LAN session and a local console available. Close other menus. A configured update can interrupt SSH and leave Internet access blocked if verification fails.
5. The ZIP installer requests confirmation before applying changes. After it exits, reopen the menu with `tunvoy` and run `tunvoy check` if configured. To upgrade a previous build that has no update source, run a trusted release ZIP with `install` as described under [installation options](#installation-options).
6. Mihomo installation from this menu supports the matching upstream RPM on conventional Fedora x86_64 or aarch64 with DNF5. Check the transaction before approving. Tunvoy uses the local RPM with other DNF repositories disabled. It validates the configuration, reconnects and runs health checks on configured hosts. A Tunvoy backup contains settings and secrets but cannot roll back a system RPM. If the RPM changes but the process does not, verify the package, then use **2 · Reconnect** from the overview. On other platforms use your package manager.

On configured hosts the GitHub transfers require a verified connection and bind to the VPN interface. No direct fallback is used. If the manager is installed but the VPN is unconfigured, open **6 · Maintenance → Updates**. GitHub can then see your direct IP. The same built-in release source applies. A package already installed by the system may have separate update policies.

### When the proxy changes

The generated Mihomo group uses `select`. In automatic mode, at the start of a connection cycle the Tunvoy supervisor requests HTTP 204 probes through Mihomo. It tries responding nodes in order of increasing measured delay. This measures response time and does not measure download throughput. A healthy tunnel stays on the selected node.

Tunvoy requests a group test against `https://www.gstatic.com/generate_204` with an 8-second timeout and requires HTTP 204 and a positive delay. Only if the first group test yields no usable candidates does it try `https://cp.cloudflare.com/generate_204`. A failed node is not retried individually when another node passes. A missing result can mean that the test destination was unreachable through that node. To compare clients, use the same node, subscription revision, test URL, IP family and proxy-based measurement. A TCP connection to the server port alone does not test the entire path.

The supervisor checks the selected node and the VPN's public IPv4 roughly every 30 seconds. A missing or changed selection, a lost tunnel route, an exited OpenVPN process or three consecutive failed public IPv4 checks can end the attempt. The supervisor can move on to the next candidate from the existing list. Once that list is exhausted, a new cycle starts after a short wait. A service restart also starts a new cycle. The hourly provider refresh is separate from these checks and can change which nodes exist.

To diagnose future changes, enable **5. Event logs** and use **View recent events**. Events can show retries and restarts. They omit the node names. Enabling logging does not reconstruct past events.

## Check the VPN exit

Press **7** after setup or run `tunvoy ip`. The lookup uses HTTPS through the VPN and reports one public IPv4 address, approximate country, region, city, network and source. Some data can be unavailable. The location refers to the VPN exit as estimated by the answering service. It can differ from the selected proxy label and from the physical location of a server.

1. [ipwho.is](https://ipwhois.io/documentation)
2. [GeoJS](https://www.geojs.io/docs/v1/endpoints/geo/)
3. [ipapi.is](https://ipapi.is/developers.html)

Tunvoy contacts these services one at a time and stops after the first usable response. Each curl transfer has a 10-second limit. A timeout, rate limit, HTTP error or invalid response can trigger the next provider. Each contacted provider can see the VPN exit IP. Provider limits may be shared with other users of that IP. No lookup key is required. Only the explicit IP command and menu option use these providers.

Before and after every request Tunvoy checks the running VPN process, profile, route, DNS, firewall and session identity. It binds curl to the tunnel interface. If the checks fail, Tunvoy stops the lookup. There is no direct retry. Tunvoy does not save the geographic result or add it to logs or reports. A successful lookup does not prove that the system is leak-free.

## Event logging

Recording is **off by default**. During initial setup, press **5** to change the draft preference. After setup, open **5. Event logs** and choose **1** to switch it on or off. The label describes the action. Changes take effect without reconnecting. The setting survives a reboot, repair or ordinary backup restore. Turning logging off keeps recorded events. Use **3** and confirm to clear both Tunvoy log files.

```bash
tunvoy logs status
tunvoy logs on
tunvoy logs
tunvoy logs off
tunvoy logs clear
```

- Each record contains a UTC timestamp and one predefined message. Events cover proxy checks, connection attempts, health changes, reconnects and selected failures. No free-form errors, IP addresses, profile or node names, credentials or subscription URLs are accepted as event data.
- The viewer shows the latest 120 recognized events. Only root can access the log directory. Tunvoy retains at most two 256 KiB files under `/var/log/tunvoy`. Keep `/var/log` root-owned with no group or world write access. Logging is best effort. Busy or unavailable storage can cause missing events without stopping the VPN.
- The presence of a valid private `/etc/tunvoy/logging` file enables recording. Ordinary backups omit this preference. An uninstall backup includes the preference. Event files are always excluded. Diagnostic exports are separate and created only on request.
- Tunvoy discards raw OpenVPN output and keeps Mihomo silent. The toggle controls Tunvoy events only. The OS can still record service starts and failures, sudo activity or security events. Existing system journals are left intact. The private runtime file `/run/tunvoy/connection.json` contains the current profile, a temporary keyed node identifier and the public IPv4 when connected. The identifier changes when the supervisor restarts. It is overwritten as the connection changes.

## Uninstall

Open **6. Maintenance** and choose **10. Uninstall Tunvoy**. Preview the scope or open the same interactive menu from a direct LAN SSH session.

```bash
tunvoy uninstall --plan
tunvoy uninstall
```

| Choice | Installed launcher and modules | Private backups |
| --- | --- | --- |
| 1. Remove everything | Delete | Delete all |
| 2. Keep the installer only | Keep | Delete all |
| 3. Keep a backup only | Delete | Save the configuration and backup history. Keep existing exports. |
| 4. Keep the installer and a backup | Keep | Save the configuration and backup history. Keep existing exports. |

**Removing the kill switch can expose direct Internet traffic.** Keep local recovery access. Stop applications that should only use the VPN. Check the summary. Press Enter to cancel or type `REMOVE` to proceed. No choice is selected by default. An unconfigured installation offers only the choices relevant to its retained files.

For a configured host, all four options remove Tunvoy services and startup links, policy routing, DNS overrides, the firewall table, the dedicated proxy account, live configuration, managed profiles, events, reports and cache. Original imports, downloaded archives, extracted source folders, shared system packages and system journals remain. No automatic restore runs. **Delete all** also removes saved Tunvoy uninstall backups. The user folder `~/Tunvoy/profiles` stays intact. Confirm that every profile you need is present there before deleting backups.

A retained installer opens the setup menu with `tunvoy`. To remove retained items later, open **6. Maintenance** and choose **Remove retained files** or **Uninstall the manager**. If the launcher was removed, use `sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./tunvoy` from the same verified release.

### Saved uninstall backups

Tunvoy verifies the export under `/var/backups/tunvoy/ID` before stopping services. These root-only files **contain unencrypted credentials and subscription URLs**. They also include profiles, the active selection, DNS settings, the logging preference and managed backup history. The export excludes program code, event records, diagnostics and the proxy cache.

Use **6. Maintenance** and **Install from a saved backup** during setup or **6. Maintenance** and **9. Restore a saved uninstall backup** on a managed installation. The same interface and LAN are required. Confirm only if the credentials and subscriptions are still trusted. To use the command line from an extracted release, replace `ID` with a listed ID.

```bash
sudo /usr/bin/python3 -I -B ./tunvoy saved
sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./tunvoy restore-saved ID
```

An empty cache cannot bootstrap a configuration where all providers update through the proxy. For that case only, reinstall asks for permission to set the first subscription to direct updates. This exposes the host address to that provider. Press Enter to cancel. The saved export remains unchanged.

If uninstall stops after confirmation, keep the host running. Resolve the reported issue. Use `sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./tunvoy uninstall` from the same release to resume the original choices. A partial removal can interrupt connectivity. Never delete the pending state by hand.

## Installation options

For the commands below, [save the installer](README.md#download-and-verify) as `~/tunvoy.zip`. The [Updates menu](#software-updates) uses the original filename for local updates. Start it as your regular user from a local console or a direct IPv4 SSH session on the same private LAN. The launcher checks the release contents before requesting sudo. Only run a ZIP from a trusted publisher. Python executes the launcher even for `--verify`.

| Command | Effect |
| --- | --- |
| `python3 -I ~/tunvoy.zip` | Open Overview. Choose **0** for the wizard or configure individual items. On a configured host the ZIP opens the verified installed manager. |
| `python3 -I ~/tunvoy.zip install` | Choose a language, check requirements and offer to install or update. On an unconfigured host, continue into guided setup. On a configured host, open the installed manager after the checks or update. |
| `python3 -I ~/tunvoy.zip --verify` | Check the archive contents, checksums and application syntax without sudo. |
| `python3 -I ~/tunvoy.zip --check` | Check the host without installing software or restarting the VPN. |
| `python3 -I ~/tunvoy.zip --plain` | Open the menu with scrolling output and no screen control sequences. You can also add `--plain` to `install`. |
| `python3 -I ~/tunvoy.zip --no-menu` | Install or update, then return to the shell. On a new host the VPN stays off. Open `tunvoy` when ready. |

Use `--verify` and `--check` separately, without `install`. Installation and updates require an interactive terminal even with `--no-menu`. Updating a recognized unconfigured manager replaces its program files and keeps profiles intact. A configured update creates a private backup, keeps settings and restarts the VPN after confirmation. Close other Tunvoy menus before an update. Opening a ZIP without a command on a configured host leaves the installed version in place.

If SSH is detected, the launcher requests preservation of `SSH_CONNECTION` and requires direct LAN access. Add `--require-ssh` to an installation or host check to explicitly require SSH, even when running inside a terminal multiplexer. If SSH details are missing, reopen the original SSH shell.

### From source

For a source archive, extract the complete project into an empty directory. Open the folder containing `install.py` and `__main__.py`, then run `python3 -I -B . --verify`. Use `python3 -I -B .` to open Overview or `python3 -I -B . install` to install first. Keep the distributed files, including hidden files and `SHA256SUMS`, with LF line endings. The published release ZIP can run directly without extraction.

### Dependencies

On a conventional Fedora system the installer offers missing distribution packages through DNF. Inspect each transaction before accepting it. The installer offers a Mihomo package only when the executable is missing. If Mihomo falls below the required version, update it first. When Mihomo is absent on `x86_64` or `aarch64`, a separate prompt offers the [MetaCubeX v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) RPM. Only proceed if you trust the upstream project to run package installation scripts as root. The installer downloads over HTTPS as an unprivileged user. It checks the release tag, asset name, architecture label, URL, size and [SHA-256 supplied by GitHub](https://docs.github.com/en/rest/releases/assets). The digest and package use the same distribution channel. DNF uses your system policy.

Package downloads and subscription setup can expose your direct IP. A blocked GitHub API, rate limit, missing digest or unsupported CPU requires manual installation. On Fedora, download a compatible RPM from the official release, verify it against a trusted digest and use `sudo dnf install ./PACKAGE.rpm` with the actual filename. Do not disable package verification. Install other missing dependencies from your distribution. Confirm `mihomo -v` works from a system directory, then run setup again. Other distributions need manual provisioning. See [requirements](#requirements-and-data).

The installer does not change your DNS backend. Configure a supported resolver before running setup. To use systemd-resolved, check `resolvectl status` and ensure the only nameservers in `/etc/resolv.conf` are its local stubs. Use your distribution's network management tools. The installer will stop if the current setup cannot be verified.

### Host checks

Run `tunvoy audit` to inspect dependencies, service state, network settings and routes. Use `tunvoy selftest` for a separate firewall test or `tunvoy doctor` for both. The isolated test creates a dummy interface in a temporary network namespace. It stops if isolation cannot be verified. Kernel modules may load. `NETNS_OK` describes this test network only. See [Verification](REVIEW.md) for live checks.

## First connection

Keep a second LAN session and a local console available. Stop applications that require a protected connection. Choose **0** on Overview for the wizard or use the [manual setup options](#main-menu). If you already installed the manager, you can also enter guided setup with `tunvoy install` in a terminal.

When you open the ZIP without a command, it waits until the draft is complete and you request review to run installation checks. Running the ZIP with `install` performs these checks first. Review any package prompts. At the installation summary, choose **D** to inspect the checks if offered. Type `YES` to approve the manager installation or update when prompted. The first VPN connection requires separate confirmation.

1. **Choose a Proton server.** Tunvoy prepares `~/Tunvoy/profiles` for the account that launched it. Use [official Linux TCP profiles](https://protonvpn.com/support/vpn-config-download). Add them using either method below, then choose a server by number. Tunvoy imports the entire reviewed set when you activate the connection.
   - **Manual copy.** Leave the wizard open. Put the `.ovpn` files directly in the displayed folder, then press **R** to scan again.
   - **Copy from another folder.** Press **D**, enter a path such as `~/Downloads/Proton` or an absolute directory path. Review the counts and press **L** to see the new filenames. Type `YES` to copy new profiles. Tunvoy skips matching profiles and leaves the source files in place. A filename conflict with different settings stops the copy. A copy you approved remains available even if you cancel activation.
2. **Enter your OpenVPN login.** Find the [separate OpenVPN credentials](https://protonvpn.com/support/linux-openvpn) in your [Proton VPN account](https://account.protonvpn.com/). Both prompts hide your input. Keep credentials out of shell commands, screenshots and reports.
3. **Choose [NetShield and VPN Accelerator](#proton-vpn-settings).** Review both options and press **Enter** to continue. All managed profiles share these preferences.
4. **Add subscriptions.** Paste one trusted HTTPS subscription URL at a time. Input stays hidden. Submit an empty line after the last link. The first subscription refresh uses your direct connection. The subscription provider, bootstrap resolver and upstream proxy can see your source address.
5. **Review and connect.** Check the server, profile count, Proton preferences, subscriptions, DNS and logging. Read [network boundaries](#network-boundaries). Type `YES` to save settings, start the host-wide VPN and kill switch, and enable startup services. SSH may disconnect. To change your choices, cancel the confirmation, edit the draft, then choose **2** to review again.

Use **N** and **P** to browse a multi-page server list. Choose a number on the displayed page. On activation, Tunvoy saves validated working profiles in `/etc/tunvoy/openvpn/profiles`. The default tunnel verification timeout is 240 seconds. Check the connection and open an independent LAN SSH session before relying on it.

```bash
tunvoy status
tunvoy check
```

### Proton VPN settings

During guided setup, review NetShield and VPN Accelerator after entering the OpenVPN login. You can also use **7** on the first setup screen before or after entering your login. Once connected, open **1** and choose **Proton VPN settings** below the scan option, or go to **3 → 7**. The shortcut `tunvoy proton` opens the same settings directly.

[NetShield](https://protonvpn.com/support/netshield) filters DNS requests on paid Proton VPN plans. The setting applies to **all profiles** using the saved login. Enter the original OpenVPN username and let Tunvoy handle the [Proton username suffix](https://protonvpn.com/support/openvpn-windows-setup).

| Choice | Requested mode | NetShield suffix |
| --- | --- | --- |
| 1 | Off by default | None |
| 2 | Block malware | `+f1` |
| 3 | Block ads, trackers and malware | `+f2` |

Change one or both preferences and press **Enter** to review. Press **0** to discard edits. A change to an active configuration requires confirmation, creates a private backup and reconnects the VPN. A login with a recognized suffix can set the requested mode. Check the mode if you replace your login.

Tunvoy shows the **requested** mode. It cannot confirm your subscription entitlement or the filtering applied by the server. NetShield needs Proton DNS through the VPN. Apps or browsers using a [third-party DNS service](https://protonvpn.com/support/custom-dns), including their own DNS over HTTPS, can bypass it. The bootstrap DNS setting in **4** serves Mihomo separately.

[VPN Accelerator](https://protonvpn.com/features/vpn-accelerator) supports OpenVPN TCP. Tunvoy offers two preferences based on the [Proton client username flags](https://sources.debian.org/src/python-proton-vpn-api-core/5.2.5-1/proton/vpn/connection/vpnconnection.py#L739).

- **4 · On** removes the opt-out flag and uses Proton’s default acceleration behavior. The client does not send a separate force-on flag.
- **5 · Off** adds the `+nst` opt-out flag. This is a client implementation detail. Proton does not guarantee that every manual connection will honor it. Return to **4** if your server rejects the login.

OpenVPN does not report the active Accelerator state. Speed measurements alone cannot establish whether it is active. Both preferences are stored in the protected OpenVPN login. Changing servers retains them. A new login without modifiers inherits these choices. Entering the original credentials during recovery can reset them.

### Adding profiles later

Open **3 · Proton profiles, login and settings**. Choose **3 · Copy from another folder** to bring new files into `~/Tunvoy/profiles`. To use files you placed there manually, choose **2 · Scan profile folder**. Review the proposed imports and confirm. Use **1 · Switch Proton server** when ready to change servers. Folder scans are manual. Removing a source file leaves its managed copy in place.

Tunvoy scans up to 128 profiles directly inside one folder. Each file must be a regular UTF-8 file of at most 512 KiB with no symbolic or extra hard links. Keep folders private with mode `0700` and files at `0600`. Use real directories owned by your account. A source path may start with `~/` or `/` and must have no parent references. The profiles must share the same CA certificates. Only use trusted Proton downloads.

Names must begin with an ASCII letter or digit. The managed name allows up to 96 characters before `.ovpn`. Use ASCII letters, numbers, dots, underscores or hyphens. If the source name contains spaces or parentheses, Tunvoy lowercases the stem and converts groups of spaces, parentheses and hyphens into a hyphen. The source file keeps its name. Resolve duplicate normalized names and conflicting contents before importing. If a copy is interrupted, inspect the destination and retry the scan.

### Interrupted setup

Keep the host running and keep your console available. Internet access may remain blocked until the VPN connects. Reopen the installed menu with `tunvoy`. Use **Recover interrupted operation** to retry. A fully staged fresh installation also offers a new OpenVPN login or a replacement subscription list. A replacement keeps the current bootstrap DNS and uses fresh cache names. Saved-backup recovery preserves its subscription configuration. Never flush the firewall or delete the transaction file to clear an error.

## Command reference

Run `tunvoy --help` to see all commands. NAME is a managed filename including its extension. PATH is the absolute path to a profile you supply. Use these commands from an interactive terminal. The installed launcher handles sudo and SSH. For a checkout, use explicit sudo and preserve SSH details when appropriate.

| Command | Purpose |
| --- | --- |
| `tunvoy` | Open Overview. |
| `tunvoy install` | Start guided setup in a terminal on an installed, unconfigured manager. |
| `tunvoy install --single-profile` | Use an absolute profile path and hidden login prompts. Connect after confirmation. |
| `tunvoy install --install-deps` | Also offer missing distribution packages. Check the package transaction before proceeding. |
| `tunvoy import-dir /path/to/folder` | Check and import a folder into a configured installation. |
| `tunvoy profiles` | List the available profiles and current selection. |
| `tunvoy select NAME` | Confirm and switch to a different profile. |
| `tunvoy import PATH --name NAME` | Add one profile with a custom filename. |
| `tunvoy delete NAME` | Back up and delete an inactive profile. |
| `tunvoy --wait 360 restart` | Reconnect with a 360-second verification timeout. The default is 240, with a range of 30 to 900. |
| `tunvoy status`, `tunvoy check` | Show details or run the health checks. A failed check returns a nonzero exit code. |
| `tunvoy ip` | Check the current VPN exit address and approximate location on demand. |
| `tunvoy --plain` | Open the menu without terminal control sequences. |
| `tunvoy --guided` | Open guided setup on an unconfigured installation. |
| `tunvoy proton` | Review NetShield and VPN Accelerator preferences. |
| `tunvoy audit`, `tunvoy selftest`, `tunvoy doctor` | Inspect the host, test isolated firewall rules or run both checks. |
| `tunvoy preflight` | Check the installation requirements. |
| `tunvoy backup`, `tunvoy backups` | Create a private backup or list candidate backups with readable managed manifests. |
| `tunvoy restore ID` | Validate a backup, save the current state and restore the managed settings. Additional profiles outside the manifest are preserved. |
| `tunvoy recover` | Resume initial setup, roll back an interrupted change or retry an interrupted partial restore. |
| `tunvoy recover --new-auth` | Replace credentials when resuming a staged first installation. |
| `tunvoy repair`, `tunvoy reinstall` | Regenerate the manager and services using the release you invoked. |
| `tunvoy export` | Create a private health report without raw logs, IP addresses, credentials or subscription URLs. Review it before sharing. |

## Requirements and data

| Component | Requirement |
| --- | --- |
| Host | Linux, system Python 3.10+ with SSL at `/usr/bin/python3`. No third-party Python packages. |
| Services | Active systemd with systemd-analyze, or experimental OpenRC with supervise-daemon and checkpath. |
| Network | IPv4, one preferred default gateway on a directly connected /8 to /31 subnet, TUN, nftables and iproute2 with JSON, numeric routing tables and UID rules. |
| DNS | systemd-resolved with a local stub in /etc/resolv.conf, or openresolv. A working bootstrap DNS server is required. |
| VPN | Security-patched OpenVPN 2.6.x or 2.7.x with SOCKS support, Mihomo 1.19.34 or later, curl with HTTPS and a trusted CA store. |
| Accounts | Root for network administration, useradd, userdel, groupdel and a dedicated tunvoy-proxy account. Clean preflight uses nobody. |
| Network test | unshare, network namespaces, dummy interface support and permission to manage the test network. |

The launcher is installed in `/usr/local/bin/tunvoy`. Modules go in `/usr/local/libexec/tunvoy`. The user controls `~/Tunvoy/profiles`, while services read working profiles in `/etc/tunvoy/openvpn/profiles`. Protect `/etc/tunvoy`, its backups and `/var/lib/tunvoy-proxy` as secrets. Tunvoy does not encrypt or automatically prune configuration backups and subscription caches. Monitor storage use.

## Network boundaries

The kill switch applies to local output once the host loads the `inet tunvoy` table. It permits loopback with a restriction on the local proxy port, VPN IPv4 traffic, scoped proxy traffic, DHCP and private LAN traffic subject to DNS and endpoint restrictions. It blocks non-loopback IPv6 without editing boot parameters. The uplink sets the interface rp_filter to 2 and records the original value in `/run/tunvoy-rpf.json` for the current boot.

### Bootstrap DNS and network exceptions

A new installation defaults to Cloudflare DNS over HTTPS at `https://1.1.1.1/dns-query`. This is a direct connection used by Mihomo. The resolver can observe the names it resolves and your direct address. DNS encryption protects the query in transit. Application DNS is checked separately against the tunnel and its routing domain. If the selected HTTPS endpoint is unreachable, choose a reachable trusted alternative. Tunvoy never automatically falls back to plaintext.

Open **4. Subscriptions and DNS** to change bootstrap resolvers. Supply up to eight space-separated entries, either all `https://IPv4/dns-query` URLs with valid TLS certificates for their IPs or all plain IPv4 addresses. Plain addresses enable unencrypted bootstrap DNS on port 53 for the proxy account. Existing installations and restored backups retain the selected mode.

The dedicated proxy account can reach upstream nodes outside the tunnel. New subscription updates initially connect directly, exposing your source IP to the provider. Use only trusted subscriptions. Changing the update route to the proxy requires an existing node cache. A node or subscription operator is outside the trust boundary of this tool.

Node checks use gstatic.com and cp.cloudflare.com via Mihomo. Public IPv4 checks use ip.me or api.ipify.org over the tunnel. The diagnostic command verifies the active guard, profile, process, routes and DNS before issuing the public IP probe. A successful response does not establish who owns the exit address.

### Boot and failure handling

The guard service attempts to create a restricted early table before loading the verified full rules. It permits loopback with a proxy restriction, limited DHCP and TCP replies to private LAN clients. The early table uses exclusive creation, leaving any existing table untouched. Recovery can still require a local console. A systemd ordering dependency cannot make successful firewall initialization mandatory for every other service.

The supervisor checks the live guard periodically while connected. If the table is missing, it attempts exclusive creation from the verified configuration, then checks the result. It refuses to overwrite a different table, an altered file or a pending removal. Recovery is best effort. If another program deletes the rules, packets can escape before detection and recreation.

The guard covers local output in the host network namespace. Forwarded traffic, separate namespaces, early boot before firewall activation, LUKS unlock in initramfs, kernel or nft failures and a hostile root account are outside its scope. LAN traffic and the dedicated proxy have intentionally different permissions. Do not rely on an unverified connection. Do not flush the host firewall to repair a failed check.
