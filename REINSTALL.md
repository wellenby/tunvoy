# Recovery and removal

Use a local console or direct IPv4 SSH from the same private LAN. Keep a second session available. While a change is pending, keep the machine running. Do not flush nftables, delete transaction files or remove routes by hand. The kill switch can keep Internet access blocked until recovery succeeds.

## Find the right action

| What you see | What to do |
| --- | --- |
| The manager is installed and the VPN is unconfigured | Run `tunvoy` for Overview. Choose **0** for guided setup or set the server, login and subscriptions individually before choosing **2**. |
| An error disappeared after a refresh | Choose **E** on Overview if available. It shows recent errors from the current menu session. For scrolling output reopen the menu with `tunvoy --plain` or launch the ZIP with `--plain`. |
| A new ZIP opens the configured manager without updating it | After [saving the installer](README.md#download-and-verify) as `~/tunvoy.zip`, request the update with `python3 -I ~/tunvoy.zip install`. Review the version and restart warning before confirming. |
| Your profiles are missing from the list | Check `~/Tunvoy/profiles` as the account that launched Tunvoy. Use **R** in the wizard or **3 → Scan profile folder** on a configured host. See [adding profiles](GUIDE.md#adding-profiles-later). |
| A connection check fails | Run `tunvoy status` and `tunvoy check`. Inspect the failed check before choosing **2 · Reconnect**. Check the account credentials, subscriptions and bootstrap DNS if the proxy or VPN cannot connect. |
| Setup or a change was interrupted | Run `tunvoy recover` or choose **Recover interrupted operation**. During first setup the menu can offer replacement credentials or subscriptions. A retry may restart services and disconnect SSH. |
| A configured installation needs repair | If the installation is trusted, use **6 · Maintenance → Repair Tunvoy**. This reuses the settings and can restart the VPN. |
| An integrity check fails | Stop. Verify the package source, installed files and permissions. A mismatch needs investigation before repair. |
| Uninstall was interrupted | Resume with `tunvoy uninstall`. If the command is unavailable, use the [extracted release](#run-from-an-extracted-release). The removal choices remain fixed. |

After any repair or restore, repeat the [target checks](REVIEW.md#target-acceptance-checks). Verify console and LAN access before rebooting.

## Back up and restore

Run `tunvoy backup` on a configured host. Use `tunvoy backups` to list available configuration backups and `tunvoy restore ID` to restore one. Substitute the listed identifier for `ID`. A restore can change the active server and reconnect the VPN. Use the same network interface and LAN.

**Backups contain unencrypted secrets.** Protect them like passwords. Keep a separate copy of every original Proton profile. A configuration backup does not restore system packages.

## Reinstall from scratch

1. Check `tunvoy profiles` against your own profile files. Verify that you can still obtain the OpenVPN credentials and subscription URLs. Stop applications that require a VPN.
2. Run `tunvoy uninstall --plan` and read the scope. Then use `tunvoy uninstall`. [Compare the four choices](GUIDE.md#uninstall). On a configured host, **Keep a backup only** preserves the configuration for recovery. **Remove everything** deletes managed profiles and all Tunvoy backups. The files in `~/Tunvoy/profiles` and the language preference in `~/Tunvoy/language` stay in place.
3. Confirm with `REMOVE` only when ready. **Removing the kill switch allows direct Internet traffic.** Keep sensitive applications stopped until the VPN passes its checks.
4. Follow the [installation instructions](README.md). Choose **0** for guided setup. To use a saved uninstall backup, choose **6 · Maintenance → Install from a saved backup** from Overview.

## Run from an extracted release

Extract the matching trusted Tunvoy release into an empty folder and open the directory containing the `tunvoy` launcher. Verify the files first.

```bash
python3 -I -B . --verify
```

For an interrupted uninstall, resume from that directory. Use the original LAN SSH shell or a local console.

```bash
sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 -I -B ./tunvoy uninstall
```

For a different issue, use `audit` in place of `uninstall` to inspect the host. Keep reports and terminal output private.
