# AI Privacy Watch on macOS

AI Privacy Watch checks selected Mac apps for cached tracking indicators, changes to installed files, and new connections. Results stay on your Mac. It does not decrypt HTTPS traffic.

## Install on Apple silicon

**[Download AI Privacy Watch for Apple silicon](https://github.com/deliciousllc/ai-privacy-watch/releases/latest/download/AI-Privacy-Watch-Apple-Silicon.zip)** · [Release notes and checksums](https://github.com/deliciousllc/ai-privacy-watch/releases/latest)

Requires an Apple silicon Mac (M-series) running macOS 14 or later. The ZIP contains the app and its own scanner runtime. You do not need Xcode, Homebrew or Python.

1. Unzip the download. Move AI Privacy Watch into Applications or your user Applications folder before opening it.
2. Open the app and choose **Enable background monitor**. This registers a per-user login job. If you already have a source installation, this replaces its job and keeps your choices.
3. Open **Providers** and add the apps you want to check. On a new installation, the monitor waits for your selection.
4. Choose **Full scan** to open **Beacon scan**. A large cache may take a minute to read.

**Apple verification:** This build is ad-hoc signed. It has no Apple Developer ID signature or notarization. Gatekeeper may prevent opening it. If blocked, keep macOS security enabled and use the reviewed source build or the agent instructions below. A checksum verifies that the file matches the release, not who built it.

## Have an agent install it

Copy the following into a local coding agent that has permission to install apps on your Mac.

> Install AI Privacy Watch from https://github.com/deliciousllc/ai-privacy-watch/releases/latest. Check my macOS version and CPU. Read the release notes and verify the download SHA-256 against the published checksum. On Apple silicon, unzip the compiled app into my user Applications folder and open it normally. Keep Gatekeeper and quarantine intact. If blocked or on Intel, download the matching source ZIP, review the scripts and run bash install.sh from its extracted folder if Apple Command Line Tools are already available. Ask before installing developer tools. Preserve existing choices and history. Do not change my hosts file, vendor settings or privacy permissions. Leave new provider choices to me. Show me where to enable the monitor and run a full scan. Tell me what you verified and any steps still required.

## Beacon scan and detection rules

The full scan reads supported cache keys for selected providers. It runs when the selection or rules change, daily by default, and on demand. The background job checks for changes every minute by default. The timestamp on Beacon scan shows the last full scan.

Counts refer to cache entries, not confirmed transmissions or installed software. A hit might be an old request, a failed request, or a usage dashboard. Check the coverage list and any read errors. An empty result cannot rule out tracking. Use the Overview protection checks and your firewall to investigate current behavior.

In **Detection rules → Add rule**, give the rule a short name and an exact hostname such as `metrics.example.org`. Optionally restrict it to a case-sensitive path prefix such as `/images/`. Leave out the scheme, query strings and personal information. The host does not match subdomains automatically. Enable, edit or remove your rules here. Custom rules are local and additive. One entry may match both a built-in check and a custom rule. Removing a rule leaves previously recorded events subject to normal retention.

## Remediation

Open **Beacon scan → Review cleanup and privacy options** or **Remediation**. Nothing is cleaned automatically. Preview each action, confirm it and check the fresh scan for enabled providers. Historical observations stay visible.

- Choose **Quarantine Claude Sift entries** on Beacon scan or **Quarantine** in Remediation. Watch lists blocking processes and their IDs near the controls. When it can identify every owner, **Quit and quarantine** asks the named apps to quit normally, including a browser running Claude’s native host. Save work in all windows first. Watch checks the process list again for up to 15 seconds, verifies the approved files and requests a full scan after success. It never force quits, closes an unidentified app or changes files while a blocker remains. If the app or cache changes, review a fresh preview. For manual cleanup, fully quit Claude Desktop and any browser using Claude’s extension, then retry.
- **Quarantine** moves eligible single-file entries for `s-cdn.anthropic.com` to **Open data folder → Quarantine**. **Restore latest** returns the last batch unless a newer file conflicts. Chromium may rebuild its index. **Clean** permanently deletes matching live cache files. It leaves previous quarantine batches alone.
- **Block domain** asks macOS for administrator authorization to add tagged IPv4 and IPv6 entries in /etc/hosts. **Undo block** removes matching tags including those added by sift.sh. This applies across users, may affect sign-in and can be bypassed by some DNS clients. Restart Claude after a change.
- The Claude Code and Codex buttons edit standard user configuration files. Each stores a private undo copy in the data folder, which can contain secrets. Undo requires an unchanged file. Restart the affected client. See the provider notes below for limitations.
- Custom rules, shared API paths and native databases are review-only. Removing cached evidence cannot retract sent data or stop new requests. The app does not uninstall software.

## Menu bar

Click the shield for the last check, monitor status and review count. **Full Beacon Scan** opens the report and requests a fresh scan. Use **Open Dashboard**, **Providers**, **Review** or **Scan Schedule** to return to the window. Closing the dashboard hides its Dock icon and keeps the shield available.

**Open at Login** is optional. It registers the menu bar app separately from the scanner. macOS may ask you to approve it in System Settings → General → Login Items & Extensions. **Quit AI Privacy Watch** removes the shield for this session. Scheduled checks continue independently. To stop scanning in the packaged app, open the dashboard and choose **Monitor → Remove background monitor**.

## Scheduling and updates

**Scan schedule** saves background checks every 1, 5, 15, 30 or 60 minutes and full scans every 1, 6, 12, 24, 72 or 168 hours. The defaults are one minute and one day. A full scan also runs background checks. Manual full scans take priority. Longer intervals may miss connections.

**AI Privacy Watch → Check for Updates** contacts GitHub only when requested. GitHub receives normal request metadata, including your IP. No scan results are sent. Review the release notes and choose whether to download. Watch checks the ZIP against the SHA-256 digest supplied by GitHub and keeps macOS quarantine. This checks transfer integrity and cannot protect against a compromised release account. Quit Watch, unzip and replace the app in its existing folder, then reopen it. Source installations receive the source ZIP for rebuilding.

## Build locally from source

[Download the latest source ZIP](https://github.com/deliciousllc/ai-privacy-watch/releases/latest/download/AI-Privacy-Watch-source.zip). Use macOS 14 or later with Apple Command Line Tools, including Swift and /usr/bin/python3. If needed, run `xcode-select --install` and complete the installation first. The source build targets the local CPU. Intel is untested.

Unzip the source, open Terminal in the extracted folder and review the scripts. Run `bash install.sh`. The installer builds the dashboard and installs a per-user login job. It leaves system permissions, hosts entries and vendor settings alone.

To reproduce the bundled Apple silicon package, use an Apple silicon Mac with Command Line Tools and uv. Run `bash package.sh`. This downloads CPython 3.12.16 and build tools pinned in build-requirements.txt into a temporary environment. License notices for Python and PyInstaller are included in the app resources.

## Provider selection

On first launch, open **Providers** and select **Add** beside each suggested provider you want to monitor. Installed badges check for Mac app bundles. Command-line tools can exist independently. Choose **Add provider…** for another application directly in /Applications or ~/Applications. Enter its display name. This adds a separate entry for that app.

- The switch pauses or resumes checks. **Edit** changes the display name without changing the underlying app or detection rules.
- **Remove** stops monitoring and returns the entry to Suggestions. **Add** restores it. Removed entries keep identification details in monitoring.json so you can add them back and clear their history.
- To erase Watch events and destination history, pause or remove the provider, then click the trash button and confirm. This preserves the original app data and quarantine folder. Resuming can rediscover existing cached entries.
- With no active providers, the login job remains available but skips network and app scans. When some providers are active, macOS supplies system-wide process and socket listings. Only selected providers contribute new observations.
- Upgrading from v1.1 preserves the existing monitored set and history. New installations start empty. No provider selection changes your hosts file or the vendor’s privacy settings.

Custom apps use their exact bundle path for process attribution. The monitor checks the standard Chromium cache under the app name and Apple URL cache under the bundle ID. Nonstandard profiles, standalone command-line programs and activity within a web browser may escape detection. No browser history or custom app credentials are needed.

Share the public release links. Keep the local Application Support folder private. It contains your provider selections and observations, and may also contain quarantined files.

## Native dashboard

Open **AI Privacy Watch** in your user Applications folder. The existing login job runs independently when the dashboard is closed. The window refreshes every ten seconds. **Full scan** asks launchd to run the same job with a fresh cache inventory. The dashboard saves selections in monitoring.json, manages your provider list, reads the snapshot and saves hashes of reviewed event IDs in local preferences.

- **Review** shows components, permission changes, inspection tools, tracking indicators and warnings. First observations can include older components. Select **Reviewed** to clear an item from the queue. Show reviewed findings to reopen an item. Later events have separate IDs.
- **Activity** includes routine TCP and cache observations. **Destinations** lists recent app and destination pairs. Native caches are revisited in full, so the last observation can be much later than the request.
- **Applications** shows bundle identifiers, versions, declared access and SHA-256 fingerprints of available main executables, Info.plist, app.asar and CodeResources files. The scanner reuses hashes until file metadata changes. Changes may reflect normal app updates. It does not validate vendor signatures or inspect every nested file.
- **Permissions** reads matching bundle records only when macOS permits. Use the System Settings shortcuts to check manually. Avoid granting Full Disk Access to Python. Automation records can cover different target apps. Declarations alone do not establish grants.
- The scanner walks up to 12 parent processes for selected tools including ioreg, system_profiler, fdesetup and networksetup. It saves tool names and app labels, never arguments. A user-requested diagnostic can produce an event. Sampling misses short-lived commands and direct API calls.

### Rebuild or remove

Use a Mac with Apple Command Line Tools. Quit the dashboard before replacing it. Run from the repository root.

```bash
/usr/bin/python3 -B test_watch.py
bash agent.sh install
bash install-dashboard.sh
open "$HOME/Applications/AI Privacy Watch.app"
```

The installer builds locally and ad-hoc signs the bundle. For a live smoke test with isolated review preferences, run the following with the agent installed. The private temporary folder will contain images of each page with local metadata.

```bash
work=$(mktemp -d)
swiftc -parse-as-library -D DASHBOARD_TEST Dashboard.swift Providers.swift Rules.swift Remediation.swift Updates.swift MenuBar.swift -o "$work/test" && "$work/test" "$work/overview.png"
```

Turn off **Open at Login** in the shield menu if enabled. For a compiled installation, choose **Monitor → Remove background monitor** before quitting and moving the app to Trash. To remove the monitor as well, follow the login job instructions below. The dashboard requires the current monitor snapshot format.

## Check status from the source folder

```bash
/usr/bin/python3 -I -B watch.py status
launchctl print "gui/$(id -u)/local.ai-privacy-watch" | grep -E 'last exit|runs =|interval'
dscacheutil -q host -a name s-cdn.anthropic.com
```

Look for a recent scan and exit code 0. If you applied the optional Sift block, expect only 0.0.0.0 and ::. A sleeping Mac will have gaps. A stale timestamp while awake warrants checking launchctl. Fully quit and reopen Claude Desktop after a block change to clear existing connections. Start new Claude Code sessions for settings changes. Check sign-in, chat and tool use.

## Review observations

- Every 60 seconds while logged in, launchd runs the bundled scanner or the source installation’s private copy of [watch.py](watch.py). macOS can delay background jobs. It exits without scanning when no check is due.
- Read the last 30 changes with the status command. For all local observations open `~/Library/Application Support/AI Privacy Watch/status.json`. Keep it private. Hostnames and IPs may identify work or services. No upload. The file retains up to 1,000 events for 30 days, 30 days of recently observed destinations, current components, warnings and latest scan counts. The first scan is silent. Subsequent Chromium counts cover changed files only.
- The scanner reads Chromium cache keys in memory, including URLs that may contain query data. It saves only the hostname and a category. A cache entry can be stale or result from a failed request. It cannot prove receipt, payload or execution. It skips unsupported formats, missing caches and keys over 64 KiB. Cache timestamps may change on reuse.
- Review notifications for new cache hosts, Sift image or device-check cache changes, new selected top-level app components, or new warnings. macOS notification settings for the script host may suppress alerts. A newly seen host or file is a lead. Check for an app update or recently opened integration before blocking anything.
- A numeric lsof snapshot logs new public established TCP peers for matching AI process names. IP changes are log-only because shared cloud addresses rotate. LuLu can help attribute connections. Short-lived connections, UDP/QUIC, other helpers and other profiles can escape detection. The monitor cannot see inside encrypted connections or detect arbitrary spyware. Archive hashes reveal changes without identifying what changed inside.
- Review APPS, BUNDLES, PROCESS and TRACKERS in the source for coverage. Reinstall after editing. Source changes in the repository have no effect until copied by the installer.

## Controls and rollback

### Google Antigravity and Gemini

- Check [Google’s data collection settings](https://antigravity.google/docs/settings/#data-collection-settings) under Settings → Account → Enable Telemetry. In the Antigravity CLI use /config. The preference is stored with the account. The watcher cannot detect account-side changes. The CLI disclosure says general usage counts continue when telemetry is off.
- The watcher checks Antigravity’s Chromium cache, browser partitions (matching indicators only), app components, bundled helper executable paths, agy and named Gemini processes. No Chrome profile is scanned. A Gemini CLI running as generic node and Gemini website traffic can be missed. MacPaw Gemini 2 is unrelated and excluded.
- Review local installation-ID file presence and nonempty crash directories separately from network observations. The monitor never reads these identifiers or crash contents. Google Analytics, selected Firebase reporting hosts and specific Google logging paths are review signals. Websites inside embedded browsers can also load them. Avoid blocking shared Google hosts based on their names alone.

### OpenAI and embedded browsers

- Inspect native Apple URL cache request keys in read-only mode for Codex, ChatGPT and the OpenAI computer-use helper when their databases exist. Native counts cover all currently cached keys on each scan. Chromium counts cover changed files after the initial scan. Embedded Codex and T3 browser caches retain only matching indicators. A visited website can account for an indicator.
- A path containing analytics, telemetry or fingerprint is a review prompt. Usage dashboards can retrieve aggregate counts over these paths. A cache hit cannot establish a report was uploaded. New matching Chromium file timestamps and increases in matching native counts can repeat alerts.
- The artifacts list records the presence of Sentry, Crashpad and Statsig paths. The monitor does not inspect report contents. A missing database means that source is unavailable.
- [Codex configuration reference](https://developers.openai.com/codex/config-reference/) documents the user-level analytics opt-out in ~/.codex/config.toml. To opt out, set `enabled = false` under `[analytics]` in your user configuration. Remove the setting to restore the client default. Restart Codex clients after changes. The system Python check looks for the installed text format only. Profiles, client overrides and custom OTLP exporters need separate review. This setting does not control ChatGPT or T3 Code analytics.

### Claude and the login job

Run from the source folder. Each operation is independent.

```bash
bash sift.sh block
bash sift.sh undo
```

Choose one. The block affects every app honoring the Mac hosts file. It may affect sign-in. It leaves claude.ai and the API reachable and cannot filter a path on a shared host. Independent DNS or remote proxies may bypass it. Undo removes only the tagged lines.

[Claude Code data usage](https://code.claude.com/docs/en/data-usage#telemetry-services) and [settings](https://code.claude.com/docs/en/settings) document the user settings. To opt out, set `DISABLE_TELEMETRY` and `DISABLE_ERROR_REPORTING` to the string `"1"` under `env` in `~/.claude/settings.json`. Remove those two entries to restore defaults. Metrics opt-out also affects feature flags and may disable Remote Control. These flags cover Claude Code. They do not disable all Desktop analytics. The monitor checks file values only.

```bash
/usr/bin/python3 -B test_watch.py
bash agent.sh install
```

Install or refresh the login job and private copy. To stop it and remove the LaunchAgent, run

```bash
bash agent.sh remove
```

After removal, move the AI Privacy Watch folder in Application Support to Trash if you want to erase local history and the installed script. Removing the job leaves the Sift block and Claude Code settings intact.
