# Tunvoy

**Run Proton VPN through a Mihomo proxy on Linux.**

Choose a Mihomo node and a Proton VPN server from one terminal menu. Tunvoy routes the OpenVPN TCP connection through the proxy, so applications use the Proton VPN exit address.

[Install](#install-tunvoy) · [User guide](GUIDE.md) · [Recovery and removal](REINSTALL.md) · [Release checks](REVIEW.md)

![Tunvoy overview showing the VPN connection, kill switch, active Mihomo node and Proton profile](docs/screenshots/overview.png)

*The screenshots show sample data, including connection status, speed test results and update availability.*

<details>
<summary><strong>More screenshots</strong> · Proton servers, Mihomo nodes, speed test and updates</summary>

**Switch Proton servers**

Choose **1** to choose a profile or scan for new OpenVPN files.

![Proton server list with usa.ovpn selected and endpoint counts for each profile](docs/screenshots/proton.png)

**Compare Mihomo nodes**

Choose **8** to compare delays to the proxies. The number in brackets identifies the subscription for each node.

![Mihomo nodes sorted by proxy delay with the Frankfurt node selected](docs/screenshots/proxy.png)

**Test VPN speed**

Choose **10** to measure HTTPS time to first byte, download speed and upload speed through the tunnel.

![VPN speed test showing example response time and transfer rates](docs/screenshots/speed.png)

**Check for updates**

Choose **9 → 1** to check Tunvoy and Mihomo versions before deciding whether to install an update.

![Update check showing both versions and confirming that no packages were installed](docs/screenshots/updates.png)

</details>

## Before you install

Tunvoy is designed for a Linux server or desktop on a **fixed network**. Start with Fedora Server or Workstation, systemd, system Python 3.10 or later, sudo, working DNS and a single preferred IPv4 gateway. The installer can offer missing Fedora packages and a separate Mihomo RPM. See the [full requirements](GUIDE.md#requirements-and-data) and [dependency details](GUIDE.md#dependencies) for other systems.

> [!WARNING]
> Connecting changes networking for the entire machine. Services start at boot. The kill switch blocks external IPv6 and can leave Internet access blocked if the tunnel fails or the network changes. Keep a local console available. For SSH, connect directly from the same private IPv4 subnet and keep a second session open.

Start on a spare host or a full Linux VM with TUN and network namespaces. Validate the connection on your target system before relying on it. Avoid remote-only hosts, roaming laptops and machines running another VPN.

## Install Tunvoy

### Download and verify

1. Open **Releases** on the Tunvoy repository page and choose the release marked **Latest**.
2. Under **Assets**, download the ZIP whose name starts with `tunvoy-`. GitHub’s **Source code** archives are for building from source.
3. Save the installer in your Linux home directory as **`tunvoy.zip`**. Leave it zipped. The commands below use this local name for every release.

Use only a trusted release. If you have an independently trusted SHA-256 digest, compare it with the output of `sha256sum ~/tunvoy.zip` before running the installer.

The launcher checks the archive automatically. You can also run the check without sudo. This executes the launcher and checks file integrity. It cannot verify the publisher’s identity.

```bash
python3 -I ~/tunvoy.zip --verify
```

### Open the menu

Run as your regular user from a local console or the original direct LAN SSH session.

```bash
python3 -I ~/tunvoy.zip
```

The launcher requests sudo when needed and preserves SSH connection details. **Overview** opens first. Opening the menu alone leaves the manager files and network settings unchanged.

- **Language.** Press **L** in Overview and select **1** for English or **2** for Russian. You can switch languages at any time from Overview without losing the draft or restarting the VPN. See [language settings](GUIDE.md#language).
- **Guided setup.** Choose **0** to start or resume the wizard.
- **Manual setup.** Choose **1** for a server, **3** for your OpenVPN login and **4 → 1** for subscriptions. You can enter these in any order. Use **7** for Proton VPN settings and **5** for event logs. Choose **2** when ready to review.
- **Install first.** To check requirements and install the manager before entering your details, run `python3 -I ~/tunvoy.zip install`. First choose a language. On an unconfigured host this opens guided setup after installation.

### Connect with your own profiles

Have your [Proton VPN profiles](https://protonvpn.com/support/vpn-config-download) ready in Linux OpenVPN **TCP** format. The server screen prepares `~/Tunvoy/profiles` in your home directory.

1. **Servers.** Copy your `.ovpn` files into the displayed folder and press **R**. If you already have a folder of profiles on this host, choose **D**, enter its absolute path or a path starting with `~/`, and review the copy. Type **YES** to copy the files. Choose the first server from the list.
2. **Login.** Enter your [separate OpenVPN username and password](https://protonvpn.com/support/linux-openvpn). Both entries are hidden.
3. **Proton VPN settings.** Review [NetShield and VPN Accelerator](GUIDE.md#proton-vpn-settings). Leave NetShield off if your plan lacks it. Press **Enter** to continue.
4. **Subscriptions.** Paste one trusted HTTPS link for Mihomo per prompt. Input is hidden. Press **Enter** on a blank line to finish.
5. **Review.** If you started from the ZIP menu, review the package prompts and host checks. On a fresh host, use **D** for check details or type **YES** to install the manager. At the separate connection prompt, check the selected server and profile count. Type **YES** to save credentials, install all listed profiles and start the VPN. The subscription provider, bootstrap DNS resolver and upstream proxy can see your direct IP. Read [network boundaries](GUIDE.md#network-boundaries).

Tunvoy leaves the originals in place and stores working copies in `/etc/tunvoy/openvpn/profiles`. If you return to the menu, choose **0** to resume. The draft lasts until you connect or exit. Files you copied into your profile folder stay there.

No VPN profiles, account credentials or subscription links are supplied. Keep your private files outside the source directory.

### Check the connection

```bash
tunvoy check
```

Review all results and verify continued LAN access. A passing check cannot establish behavior during an outage. Complete the [target checks](REVIEW.md#target-acceptance-checks) before relying on this connection.

## Everyday use

Open the menu locally or in the original direct LAN SSH session. The installed command handles sudo and SSH details in an interactive terminal. Use `/usr/local/bin/tunvoy` if the command is outside your PATH.

```bash
tunvoy
```

| Key | Action after setup |
| --- | --- |
| **1** | Switch Proton servers, scan for new profiles or open Proton VPN settings |
| **2** | Reconnect |
| **3** | Manage profiles, the OpenVPN login and Proton VPN settings |
| **4** | Manage subscriptions and bootstrap DNS |
| **5** | Turn event logs on or off, view or clear events |
| **6** | Run checks, manage backups or [uninstall](GUIDE.md#uninstall) |
| **7** | Look up the VPN exit IP and approximate location |
| **8** | Test proxy delays, choose a preferred Mihomo node or return to automatic selection |
| **9** | Check GitHub for stable Tunvoy and Mihomo releases and review an update |
| **10** | Measure HTTPS response time, download and upload through the VPN |
| **E** | Review recent errors when available in this menu session |
| **R / Q** | Refresh the overview or exit the menu |

Run `tunvoy proton` to open [Proton VPN settings](GUIDE.md#proton-vpn-settings) directly. Choose **1–3** for NetShield and **4 · On** or **5 · Off** for VPN Accelerator. Press **Enter** to review your changes. These are login preferences. OpenVPN cannot verify the server-side state.

Exiting the menu leaves the services running. Read [how node selection works](GUIDE.md#when-the-proxy-changes) or [troubleshoot an existing installation](REINSTALL.md).

## Updates

On a configured host, open **9 · Updates → 1 · Check for updates**. Tunvoy checks the latest stable release on GitHub when you ask. Review the proposed update before you approve it. Updating can restart the VPN.

If your installed manager has no update source, [download and verify the latest installer](#download-and-verify) and run the command below. Opening the ZIP without `install` on a configured host launches the installed manager.

```bash
python3 -I ~/tunvoy.zip install
```

If you choose **Install from home folder** inside the [Updates menu](GUIDE.md#software-updates), keep the exact filename shown there.

## Build from source

To build the release asset from a clean checkout, follow the [build instructions](REVIEW.md#build-the-release-archive).
