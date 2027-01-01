# AI Privacy Watch on macOS

AI Privacy Watch samples local Mac app activity once a minute. The dashboard runs on macOS 14 or later. Building from source requires Apple Command Line Tools with Swift and /usr/bin/python3. There is no remote reporting, packet capture or HTTPS interception.

[Download the latest source ZIP](https://github.com/deliciousllc/ai-privacy-watch/releases/latest/download/AI-Privacy-Watch-source.zip) · [Release notes](https://github.com/deliciousllc/ai-privacy-watch/releases/latest)

## Get started

This is a source release. You build the app locally. If you need Apple’s Command Line Tools, run `xcode-select --install` in Terminal and complete the installation first.

Unzip the source and open Terminal in that folder. Review the scripts, then run `bash install.sh`. The installer builds the dashboard in your user Applications folder and installs a per-user login job. It leaves system permissions, hosts entries and vendor settings alone. Allow the first scan to finish.

On first launch, open **Providers** and select **Add** beside each suggested provider you want to monitor. Installed badges check for Mac app bundles. Command-line tools can exist independently. Choose **Add provider…** for another application directly in /Applications or ~/Applications. Enter its display name. This adds a separate entry for that app.

- The switch pauses or resumes checks. **Edit** changes the display name without changing the underlying app or detection rules.
- **Remove** stops monitoring and returns the entry to Suggestions. **Add** restores it. Removed entries keep identification details in monitoring.json so you can add them back and clear their history.
- To erase Watch events and destination history, pause or remove the provider, then click the trash button and confirm. This preserves the original app data and quarantine folder. Resuming can rediscover existing cached entries.
- With no active providers, the login job remains available but skips network and app scans. When some providers are active, macOS supplies system-wide process and socket listings. Only selected providers contribute new observations.
- Upgrading from v1.1 preserves the existing monitored set and history. New installations start empty. No provider selection changes your hosts file or the vendor’s privacy settings.

Custom apps use their exact bundle path for process attribution. The monitor checks the standard Chromium cache under the app name and Apple URL cache under the bundle ID. Nonstandard profiles, standalone command-line programs and activity within a web browser may escape detection. No browser history or custom app credentials are needed.

Share the source archive only. Keep the local Application Support folder private. It contains your provider selections and observations, and may also contain quarantined files.

## Native dashboard

Open **AI Privacy Watch** in your user Applications folder. The existing login job runs independently when the dashboard is closed. The window refreshes every ten seconds. **Scan now** asks launchd to start that same job. The dashboard saves selections in monitoring.json, manages your provider list, reads the snapshot and saves hashes of reviewed event IDs in local preferences.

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
swiftc -parse-as-library -D DASHBOARD_TEST Dashboard.swift Providers.swift -o "$work/test" && "$work/test" "$work/overview.png"
```

To remove the dashboard, quit it and move the app to Trash. To remove the monitor as well, follow the login job instructions below. The dashboard requires the current monitor snapshot format.

## Check status

```bash
/usr/bin/python3 -I -B watch.py status
launchctl print "gui/$(id -u)/local.ai-privacy-watch" | grep -E 'last exit|runs =|interval'
dscacheutil -q host -a name s-cdn.anthropic.com
```

Look for a recent scan and exit code 0. If you applied the optional Sift block, expect only 0.0.0.0 and ::. A sleeping Mac will have gaps. A stale timestamp while awake warrants checking launchctl. Fully quit and reopen Claude Desktop after a block change to clear existing connections. Start new Claude Code sessions for settings changes. Check sign-in, chat and tool use.

## Review observations

- Every 60 seconds while logged in, launchd runs a private copy of [watch.py](watch.py). macOS can delay background jobs. It exits after each scan.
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
