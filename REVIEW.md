# Verify Tunvoy

Use a trusted release and a test machine with console access. The steps below describe checks to perform on your own system. An archive check alone cannot establish the publisher's identity or the behavior of a live VPN.

## Check the release and host

[Save the installer](README.md#download-and-verify) as `~/tunvoy.zip`. Compare the ZIP's SHA-256 with a digest obtained through an independently trusted channel, if available. Running the ZIP executes its launcher, including when using `--verify`.

```bash
sha256sum ~/tunvoy.zip
python3 -I ~/tunvoy.zip --verify
python3 -I ~/tunvoy.zip --check
```

The verification step checks the release file list, sizes, checksums and Python syntax without sudo. The host check requests privileges. On an unconfigured host it checks dependencies, networking and the firewall in an isolated network namespace. Missing prerequisites can stop the check. Review the reported issue before proceeding. No live tunnel or SSH recovery test runs at this stage.

## Check the setup menu

On an unconfigured test host, run `python3 -I ~/tunvoy.zip`. Confirm that Overview appears before any profile selection. Choose **1** with an empty profile folder and enter a number. Verify that the prompt remains available and offers **D** to copy or **R** to rescan. Use **D** and enter an invalid directory. Confirm that you can correct the entry, return to Overview and read the error with **E**. Use **0** from Overview to start the wizard.

Check that quitting before installation leaves the manager uninstalled on a fresh host. Explicitly copied files should remain in the user folder. Separately, run `python3 -I ~/tunvoy.zip install` to test installation before guided setup. Verify that declining activation leaves the VPN off.

## Language checks

On a test account, enter a draft choice in Overview. Press **L**, enter an invalid choice, then choose **2**. Verify that the error is visible, the draft is intact and the menu is in Russian. Exit and reopen the application to check persistence. Try `--lang en` once and confirm that an ordinary launch still uses Russian. Check that **L** also works on a configured host without a network restart. Use **L** and **1** to return to English.

Run the ZIP with `install` and choose **0** at the language prompt. Verify that installation stops before checking packages. Repeat in both languages. Check that **Enter** keeps the current language and the same settings are shown for review.

## Target acceptance checks

1. **Access.** Before activation, confirm local console access and open a separate direct LAN SSH session. Verify that the host can boot and that you can unlock any encrypted disk.
2. **Profiles.** Follow [first connection](GUIDE.md#first-connection). Confirm the selected server and count. Check that your source files are intact and compare `tunvoy profiles` with the reviewed list after activation.
3. **Connection.** Run `tunvoy status` and `tunvoy check`. Investigate any failed check. Use `tunvoy ip` to inspect the exit address. Confirm that you can open a new direct LAN SSH session.
4. **Switching.** Select a second server if available. Verify the selected profile, DNS route, kill switch and LAN access again. A changed exit address alone cannot verify the route.
5. **Outages.** On a disposable test host, observe traffic from an independent system during a controlled tunnel outage and recovery. Check for unexpected direct application traffic and DNS queries. Account for [intentional network exceptions](GUIDE.md#network-boundaries). Keep console access throughout.
6. **Startup.** Once no operation is pending, verify service startup after a controlled reboot. Repeat the live and LAN checks. Early boot and disk unlock need separate testing.

A successful check describes a point in time. If a check fails, stop sensitive traffic and follow [recovery guidance](REINSTALL.md).

## Upgrade checks

On a disposable host, install a trusted copy of the preceding release. Save the output of `tunvoy --version` and confirm that the connection and a second LAN SSH session work. Run the new ZIP with `install` and cancel at the confirmation prompt. Verify that the old version is still active. Repeat and approve the update. Confirm the new version, language, profiles, settings, VPN checks and LAN access.

To test a later release from the installed menu, publish a stable release with the matching tag and attach the builder's ZIP. Choose **9 → 1**. Confirm that checking alone leaves the old version active. Select Tunvoy, review the download URL and SHA-256, then approve both prompts. Reopen the menu and repeat the checks. If setup reports a failure, inspect `tunvoy status` and `tunvoy check` even if the version number has changed. A settings backup does not guarantee restoration of old program files.

## Build the release archive

From a trusted, complete checkout, run the following as a regular user. Keep the distributed files and line endings intact.

```bash
python3 -I -B build_release.py &&
  asset="dist/tunvoy-$(python3 -I -B . --version).zip" &&
  python3 -I "$asset" --verify &&
  sha256sum "$asset"
```

The builder checks the module lists, version and checksums. It writes a ZIP with sorted entries and fixed metadata, then prints its digest. Keep the generated filename when attaching the ZIP to the matching GitHub release. To check reproducibility, build again from the same source in a separate directory and compare the two archives byte for byte.

For maintainers, `python3 -I -B build_release.py --refresh` updates the embedded checksums and `SHA256SUMS` after intentional, reviewed edits. Inspect those changes and repeat the normal build and verification. Never use `--refresh` to bypass an unexplained mismatch.
