"""Local, read-only observations. No network clients, packet capture or DNS lookups."""
import ipaddress
import hashlib
import plistlib
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import closing
import subprocess
import sys
import time

SUPPORT = Path.home() / "Library/Application Support"
CACHES = Path.home() / "Library/Caches"
NATIVE = {"com.google.antigravity": "Antigravity native",
          "com.openai.chat": "ChatGPT native", "com.openai.codex": "Codex native",
          "com.openai.sky.CUAService": "OpenAI CUA native"}
STATE = SUPPORT / "AI Privacy Watch"
APPS = ("Claude", "Claude-3p", "ChatGPT", "Codex", "Cursor", "t3code-v2", "Windsurf", "Antigravity")
BUNDLES = ("Claude", "Claude Duet", "ChatGPT", "Codex", "Cursor", "T3 Code (Beta)", "Windsurf", "Antigravity")
PROCESS = re.compile(r"(Claude(?:-3p)?|ChatGPT|Codex|Cursor|T3 Code(?: \(Beta\))?|Windsurf|Antigravity|agy(?:-desktop-(?:helper|rtc|script))?|gemini(?:-cli)?)(?: Helper(?: \([\w ]+\))?)?", re.I)
SIFT = "s-cdn.anthropic.com"
MAGIC = bytes.fromhex("305c72a71b6dfbfc")
TRACKERS = ("sift.com", "siftscience.com", "segment.io", "segment.com", "datadoghq.com",
            "datadoghq-browser-agent.com", "sentry.io", "posthog.com", "amplitude.com",
            "mixpanel.com", "fullstory.com", "statsigapi.net", "statsig.com", "statsigcdn.com",
            "browser-intake-datadoghq.com", "datadoghq.eu", "posthog.net", "launchdarkly.com",
            "fingerprint.com", "fpjs.io", "fingerprintjs.com", "rudderstack.com", "heap.io",
            "google-analytics.com", "analytics.google.com", "app-measurement.com",
            "firebasecrashlytics.googleapis.com", "crashlyticsreports-pa.googleapis.com",
            "firebaselogging.googleapis.com")
EXPERIMENTS = {"ab.chatgpt.com", "ab.openai.com", "statsig.openai.com"}


def rules_for_scan(file, errors):
    if not file.exists():
        return {}
    rules = {}
    try:
        if file.stat().st_size > 131072:
            raise ValueError
        items = json.loads(file.read_text())
        if not isinstance(items, list) or len(items) > 100:
            raise ValueError
        for rule in items:
            name, host, prefix = rule["name"], rule["host"], rule["prefix"]
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,47}", name)
                    or len(host) > 253 or "." not in host
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))
                    or not re.fullmatch(r"(?:/[A-Za-z0-9_./%~-]{0,199})?", prefix)
                    or type(rule["enabled"]) != bool):
                raise ValueError
            if rule["enabled"]:
                rules.setdefault(host, []).append((prefix.encode(),name))
    except (OSError, ValueError, KeyError, TypeError):
        errors.append("Custom rules could not be read. Standard checks remain active.")
        return {}
    return rules


def cache_key(stream, observe=None):
    header = stream.read(24)
    if len(header) != 24 or header[:8] != MAGIC:
        return
    length = int.from_bytes(header[12:16], "little")
    if not 0 < length <= 65536:
        return
    key = stream.read(length)
    # Chromium may prefix the actual URL with a partition key.
    return classify(key, observe)


def classify(key, observe=None):
    match = re.fullmatch(rb"(?:\d+/\d+/)?(?:[^\s]+\s+)*https?://([a-zA-Z0-9.-]{1,253})(?::\d+)?([/?#][^\s]*)?", key)
    if not match:
        return
    host = match[1].decode().lower().rstrip(".")
    path = (match[2] or b"").split(b"?", 1)[0]
    if observe:
        observe(host, path.split(b"#", 1)[0] or b"/")
    if host == SIFT:
        return "Sift image" if path.startswith(b"/images/") else "Sift host", host
    if host == "claude.ai" and re.fullmatch(rb"/api/organizations/[^/]+/device_check_token/?", path):
        return "device check", host
    if host in EXPERIMENTS:
        return "possible experimentation", host
    if host == "clients2.google.com" and path.startswith(b"/cr/report"):
        return "possible crash report", host
    if host == "play.googleapis.com" and path.rstrip(b"/") == b"/log":
        return "possible telemetry path", host
    if re.search(rb"/(?:telemetry|analytics|fingerprint|device_check|track|beacon|log_event)(?:/|$)", path, re.I):
        return "possible telemetry path", host
    if any(host == t or host.endswith("." + t) for t in TRACKERS):
        return "analytics or diagnostics", host
    return "cache host", host


def native_keys(db, observe=None):
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        for key, in conn.execute("SELECT request_key FROM cfurl_cache_response WHERE length(request_key)<=65536"):
            if isinstance(key, str):
                result = classify(key.encode(), observe)
                if result:
                    yield result


# Stable ids are independent of the display names chosen in the dashboard.
CATALOG = {
    "anthropic": ("Anthropic", ("Claude", "Claude Duet", "Claude-3p", "Sift hosts block", "Cannot check Claude")),
    "openai": ("OpenAI", ("ChatGPT", "Codex", "OpenAI CUA", "com.openai.chat", "com.openai.codex", "Cannot check Codex")),
    "google": ("Google", ("Google", "Antigravity", "agy", "gemini", "com.google.antigravity")),
    "cursor": ("Anysphere", ("Cursor",)),
    "t3": ("T3 Tools", ("T3 Code", "T3 preview", "t3code-v2")),
    "windsurf": ("Windsurf", ("Windsurf",)),
}


def migrate():
    """Upgrade the previous all-enabled installation exactly once."""
    path = STATE / "monitoring.json"
    snapshot = STATE / "status.json"
    if path.exists() or not snapshot.exists():
        return
    if json.loads(snapshot.read_text()).get("version") != 3:
        return
    entries = [dict(id=k, vendor=v[0], enabled=True, removed=False, cleared=0) for k,v in CATALOG.items()]
    legacy = STATE / "providers.json"
    if legacy.exists():
        for i, app in enumerate(json.loads(legacy.read_text())):
            entries.append(dict(id=f"custom-{i}", vendor=app["vendor"], enabled=True,
                                removed=False, cleared=0, app=app))
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(entries))
    temp.replace(path)


def preferences(path, errors):
    if not path.exists():
        return []
    try:
        entries = json.loads(path.read_text())
        if not isinstance(entries, list) or len(entries) > 106:
            raise ValueError
        ids = set()
        for row in entries:
            key = row["id"]
            if (not isinstance(key, str) or key in ids or type(row["enabled"]) != bool
                    or type(row["removed"]) != bool or type(row["cleared"]) not in (int, float)
                    or (key not in CATALOG and not isinstance(row["app"]["name"], str))):
                raise ValueError
            ids.add(key)
        return entries
    except (OSError, ValueError, KeyError, TypeError):
        errors.append("Provider settings unreadable. Monitoring paused.")
        return []


def owner(label, entries):
    text = label.removeprefix("Warning · ").removeprefix("Permission record ").lower() + " "
    prefixes = [(prefix.lower(), key) for key, (_, names) in CATALOG.items() for prefix in names]
    prefixes.extend((row["app"]["name"].lower(), row["id"]) for row in entries if row["id"] not in CATALOG)
    for prefix, key in sorted(prefixes, key=lambda pair: -len(pair[0])):
        if text.startswith(prefix + " ") or (prefix in ("agy", "gemini") and text.startswith(prefix + "-")):
            return key
    return None


def provider_scope(old, now, entries):
    enabled = {r["id"] for r in entries if r["enabled"] and not r["removed"]}
    erased = {r["id"]:r["cleared"] for r in entries}
    def keep(ts, label):
        return ts > max(now - 30 * 86400, erased.get(owner(label, entries), 0))
    seen = {k:t for k,t in old.get("seen", {}).items() if keep(t,k)}
    events = [e for e in old.get("events", []) if keep(*e)]
    return enabled, seen, events


def artifacts(enabled, names):
    if "google" in enabled:
        gemini = Path.home() / ".gemini"
        for name in ("installation_id", "antigravity/installation_id", "settings.json"):
            if (gemini / name).is_file():
                yield "Google local artifact .gemini/" + name
        crashes = gemini / "antigravity/crashes"
        if crashes.is_dir() and any(crashes.iterdir()):
            yield "Antigravity nonempty crash directory"
    for app in names:
        for root in (SUPPORT, CACHES):
            for name in ("io.sentry", "sentry", "Crashpad", "statsig-state.json"):
                if (root / app / name).exists():
                    yield f"{app} local artifact {root.name}/{name}"


def chromium_sources(custom, enabled, names):
    for name in custom:
        for folder in {(SUPPORT / name / part / "Cache_Data").resolve()
                       for part in ("Cache", "Cache.noindex")}:
            yield name, folder, True
    for app in names:
        for folder in sorted({(SUPPORT / app / name / "Cache_Data").resolve()
                              for name in ("Cache", "Cache.noindex")}):
            yield app, folder, False
    if "openai" in enabled:
        for profile in ("Default", "codex-browser-app"):
            yield "Codex " + profile, CACHES / "Codex" / profile / "Cache/Cache_Data", True
    if "t3" in enabled:
        for folder in (SUPPORT / "t3code-v2/Partitions").glob("t3code-preview-*/Cache/Cache_Data"):
            yield "T3 preview", folder, True
    if "google" in enabled:
        for folder in (SUPPORT / "Antigravity/Partitions").glob("*/Cache/Cache_Data"):
            yield "Antigravity browser", folder, True


def connections(output, google_pids=(), custom=None):
    app = None
    pid = None
    for line in output.splitlines():
        if line.startswith("p"):
            pid = line[1:]
            app = None
        if line.startswith("c"):
            match = PROCESS.fullmatch(line[1:])
            app = match[1] if match else None
            if pid in google_pids:
                app = "Antigravity"
            if custom and pid in custom:
                app = custom[pid]
        if app and line.startswith("n") and "->" in line:
            try:
                ip = ipaddress.ip_address(line.split("->")[-1].rsplit(":", 1)[0].strip("[]"))
            except ValueError:
                continue
            if ip.is_global:
                yield app + " TCP", str(ip)


def components(root, names=BUNDLES):
    for app in names:
        contents = root / (app + ".app") / "Contents"
        for area in ("MacOS", "Resources", "Frameworks", "XPCServices", "Helpers", "Resources/bin"):
            folder = contents / area
            if not folder.is_dir():
                continue
            for item in folder.iterdir():
                if area != "Resources" or item.suffix.lower() in (
                        ".bin", ".dylib", ".js", ".wasm", ".node", ".asar", ".app", ".bundle"
                ) or re.search("finch|summit|sift|fingerprint|telemetry", item.name, re.I):
                    yield f"{app} component {area}/{item.name}"


SERVICES = {"Camera": "Camera", "Microphone": "Microphone", "Accessibility": "Accessibility",
            "ScreenCapture": "Screen recording", "SystemPolicyAllFiles": "Full Disk Access",
            "ListenEvent": "Input monitoring", "AppleEvents": "Automation"}
TOOLS = {"system_profiler", "ioreg", "diskutil", "fdesetup", "csrutil", "spctl",
         "networksetup", "sysctl", "scutil", "profiles", "systemextensionsctl"}


def inventory(root, previous, changes, errors, names=BUNDLES):
    result = {}
    for name in names:
        base = root / (name + ".app") / "Contents"
        if not base.is_dir():
            continue
        prior = previous.get(name, {})
        try:
            with (base / "Info.plist").open("rb") as f:
                info = plistlib.load(f)
            version = str(info.get("CFBundleShortVersionString", "?"))
            bundle = info["CFBundleIdentifier"]
            declared = sorted(label for key, label in SERVICES.items()
                              if "NS" + key + "UsageDescription" in info)
            files = {}
            for path in [base / "Info.plist", base / "MacOS" / Path(info["CFBundleExecutable"]).name,
                         base / "Resources/app.asar", base / "_CodeSignature/CodeResources"]:
                if not path.is_file() or path.is_symlink():
                    continue
                key = str(path.relative_to(base))
                stat = path.stat()
                stamp = [stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns]
                record = prior.get("files", {}).get(key, {})
                if record.get("stamp") != stamp:
                    digest = hashlib.sha256()
                    with path.open("rb") as f:
                        for chunk in iter(lambda: f.read(1024 * 1024), b""):
                            digest.update(chunk)
                    record = dict(stamp=stamp, sha256=digest.hexdigest())
                files[key] = record
            result[name] = dict(version=version, bundle=bundle, declared=declared, files=files)
            if prior:
                if prior["version"] != version:
                    changes.add(f"{name} update {prior['version']} → {version}")
                if prior["bundle"] != bundle:
                    changes.add(f"{name} bundle ID changed to {bundle}")
                for key in files.keys() | prior["files"].keys():
                    if files.get(key, {}).get("sha256") != prior["files"].get(key, {}).get("sha256"):
                        changes.add(f"{name} file changed {key}")
                for label in set(declared) - set(prior["declared"]):
                    changes.add(f"{name} new declaration {label}")
        except (OSError, KeyError, ValueError, plistlib.InvalidFileException):
            errors.append(name + " bundle unreadable")
            if prior:
                result[name] = prior
    return result


def permissions(db, apps, native=NATIVE):
    clients = {item["bundle"]: name for name, item in apps.items()}
    clients.update({bid: name for bid, name in native.items() if bid not in clients})
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.2)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        rows = conn.execute("SELECT client, service, auth_value FROM access WHERE client IN ("
                            + ",".join("?" for _ in clients) + ")", tuple(clients))
        return sorted({f"{clients[c]} · {SERVICES[s[11:]]} · " +
                       {0:"Denied", 1:"Undecided", 2:"Allowed", 3:"Limited"}.get(v,"Unknown")
                       for c,s,v in rows if s.startswith("kTCCService") and s[11:] in SERVICES})


def inspections(rows, custom=None):
    procs = {}
    for row in rows.splitlines():
        parts = row.split(None, 2)
        if len(parts) == 3:
            procs[parts[0]] = parts[1:]
    for parent, command in procs.values():
        tool = Path(command).name
        if tool not in TOOLS:
            continue
        for _ in range(12):
            if parent not in procs:
                break
            if custom and parent in custom:
                yield f"{custom[parent]} observed child {tool}"
                break
            parent, ancestor = procs[parent]
            match = PROCESS.fullmatch(Path(ancestor).name)
            if match:
                yield f"{match[1]} observed child {tool}"
                break


def custom_apps(config, roots, errors):
    """Accept only named apps in the two Applications folders, pinned to bundle ID."""
    active = {}
    if isinstance(config, Path) and not config.exists():
        return active
    try:
        entries = json.loads(config.read_text()) if isinstance(config, Path) else config
        if not isinstance(entries, list) or len(entries) > 100:
            raise ValueError
        for item in entries:
            name, vendor, bundle = (item[k] for k in ("name", "vendor", "bundle"))
            if (any(not isinstance(s, str) or not s.strip() or not s.isprintable()
                    or "/" in s or s in (".", "..") for s in (name, vendor, bundle))
                    or name in BUNDLES or name in active):
                raise ValueError
            root = roots[item["location"]]
            app = root / (name + ".app")
            try:
                if app.is_symlink() or not app.is_dir():
                    raise ValueError
                with (app / "Contents/Info.plist").open("rb") as f:
                    if plistlib.load(f).get("CFBundleIdentifier") != bundle:
                        raise ValueError
            except (OSError, ValueError, plistlib.InvalidFileException, AttributeError):
                errors.append(f"{name} missing or bundle ID changed")
                continue
            active[name] = (root, bundle)
    except (OSError, ValueError, KeyError, TypeError):
        errors.append("Review custom provider configuration")
        return {}
    return active


def scan(old, now):
    errors, changes, counts, caches = [], set(), {}, []
    entries = preferences(STATE / "monitoring.json", errors)
    enabled, seen, events = provider_scope(old, now, entries)
    def allowed(label):
        return owner(label, entries) in enabled
    rule_file = STATE / "rules.json"
    rules = rules_for_scan(rule_file, errors)
    revision = rule_file.stat().st_mtime_ns if rule_file.exists() else 0
    def matches(app, modified=None):
        def record(host, path):
            for prefix, name in rules.get(host, ()):
                if not path.startswith(prefix):
                    continue
                label = f"{app} custom rule [{name}] {host}"
                counts[label] = counts.get(label, 0) + 1
                if (label not in seen or (modified is not None and modified > cutoff + 2)
                        or (modified is None and counts[label] > old.get("last_scan_counts", {}).get(label, 0))):
                    changes.add(label)
                seen[label] = now
        return record if rules else None
    prior = old.get("report", {})
    request = (STATE / "full-scan").stat().st_mtime_ns if (STATE / "full-scan").exists() else 0
    full = (prior.get("revision") != revision or prior.get("request") != request or old.get("enabled") != sorted(enabled)
            or now - prior.get("time", 0) >= 86400)
    cutoff = old.get("scan", 0) - 2
    names = [n for n in BUNDLES if allowed(n)]
    native = {k:v for k,v in NATIVE.items() if allowed(v)}
    apps = inventory(Path("/Applications"), old.get("apps", {}), changes, errors, names)
    selected = [r["app"] for r in entries if r["id"] in enabled and r["id"] not in CATALOG]
    active = custom_apps(selected,
                         {"system": Path("/Applications"), "user": Path.home() / "Applications"}, errors)
    for name, (root, _) in active.items():
        apps.update(inventory(root, old.get("apps", {}), changes, errors, [name]))
    access, unavailable = {}, []
    for scope, folder in (("User", SUPPORT), ("System", Path("/Library/Application Support"))):
        try:
            if not apps and not native:
                break
            access[scope] = permissions(folder / "com.apple.TCC/TCC.db", apps, native)
            if scope in old.get("access", {}):
                for row in set(access[scope]) - set(old["access"][scope]):
                    changes.add("Permission record " + row)
        except (sqlite3.Error, OSError):
            unavailable.append(scope)
    try:
        current = sorted(components(Path("/Applications"), names))
        changes.update(set(current) - set(old.get("components", current)))
    except OSError:
        current = [x for x in old.get("components", []) if allowed(x)]
        errors.append("App component scan failed")
    try:
        markers = sorted(artifacts(enabled, [n for n in (*APPS, "com.openai.chat", "com.openai.codex") if allowed(n)]))
    except OSError:
        markers = [x for x in old.get("artifacts", []) if allowed(x)]
        errors.append("Local artifact check failed")
    changes.update(set(markers) - set(old.get("artifacts", markers)))
    custom_native = {bundle: name + " native" for name, (_, bundle) in active.items()}
    for bundle, app in {**custom_native, **native}.items():
        db = CACHES / bundle / "Cache.db"
        if not db.is_file():
            continue
        caches.append(app)
        try:
            for kind, host in native_keys(db, matches(app)):
                if bundle in custom_native and kind == "cache host":
                    continue
                label = f"{app} {kind} {host}"
                counts[label] = counts.get(label, 0) + 1
                if label not in seen or (kind != "cache host" and counts[label] >
                                         old.get("last_scan_counts", {}).get(label, 0)):
                    changes.add(label)
                seen[label] = now
        except (OSError, sqlite3.Error):
            errors.append(app + " cache read failed")
    for app, folder, embedded in chromium_sources(active, enabled, [n for n in APPS if allowed(n)]):
        if not folder.is_dir():
            continue
        caches.append(app)
        try:
            with os.scandir(folder) as files:
                for entry in files:
                    if not entry.name.endswith("_0") or not entry.is_file(follow_symlinks=False):
                        continue
                    try:
                        modified = entry.stat(follow_symlinks=False).st_mtime
                        if not full and app in old.get("caches", []) and modified < cutoff and old.get("version") in (3, 4):
                            continue
                        with open(entry.path, "rb") as stream:
                            result = cache_key(stream, matches(app, modified))
                    except FileNotFoundError:
                        continue
                    if not result:
                        continue
                    kind, host = result
                    # Embedded pages can include unrelated browsing destinations.
                    if embedded and kind == "cache host":
                        continue
                    label = f"{app} {kind} {host}"
                    counts[label] = counts.get(label, 0) + 1
                    if label not in seen or (kind != "cache host" and modified > cutoff + 2):
                        changes.add(label)
                    seen[label] = now
        except OSError:
            errors.append(app + " cache read failed")
    if enabled:
        google_pids, custom = set(), {}
        try:
            # Only executable paths, never command arguments or prompts.
            rows = subprocess.check_output(["/bin/ps", "-axo", "pid=,ppid=,comm="], text=True, errors="replace", timeout=5)
            prefixes = {str(root / (name + ".app")) + "/Contents/": name for name, (root, _) in active.items()}
            for row in rows.splitlines():
                parts = row.split(None, 2)
                if len(parts) == 3:
                    for prefix, name in prefixes.items():
                        if parts[2].startswith(prefix):
                            custom[parts[0]] = name
            for label in inspections(rows, custom):
                if not allowed(label):
                    continue
                if now - seen.get(label, 0) > 120:
                    changes.add(label)
                seen[label] = now
            for row in rows.splitlines():
                parts = row.split(None, 2)
                if len(parts) == 3 and parts[2].startswith("/Applications/Antigravity.app/Contents/"):
                    google_pids.add(parts[0])
        except (OSError, subprocess.SubprocessError):
            errors.append("Process inspection snapshot unavailable")
        try:
            proc = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn"],
                                  capture_output=True, text=True, errors="replace", timeout=10)
            if proc.returncode or not proc.stdout:
                errors.append("TCP snapshot unavailable or empty")
            for app, ip in connections(proc.stdout, google_pids, custom):
                if not allowed(app):
                    continue
                label = app + " " + ip
                if label not in seen:
                    changes.add(label)
                seen[label] = now
        except (OSError, subprocess.TimeoutExpired):
            errors.append("TCP snapshot failed")
    checks = {}
    if "anthropic" in enabled:
        if not {"0.0.0.0", "::"} <= {line.split()[0] for line in Path("/etc/hosts").read_text().splitlines()
                                     if line.split("#")[0].split()[1:2] == [SIFT]}:
            checks["Sift hosts block"] = "Not configured"
        else:
            checks["Sift hosts block"] = "Active"
        try:
            env = json.loads((Path.home() / ".claude/settings.json").read_text()).get("env", {})
            if any(env.get(k) != "1" for k in ("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING")):
                checks["Claude Code opt-outs"] = "Not configured"
            else:
                checks["Claude Code opt-outs"] = "Active"
        except FileNotFoundError:
            checks["Claude Code opt-outs"] = "No settings file"
        except (OSError, ValueError, AttributeError):
            errors.append("Cannot check Claude Code settings")
    if "openai" in enabled:
        # System Python 3.9 lacks tomllib. Check the exact opt-out stanza we installed.
        config = Path.home() / ".codex/config.toml"
        try:
            if not re.search(r"(?m)^\[analytics\]\s*\nenabled\s*=\s*false\s*$", config.read_text()):
                checks["Codex analytics opt-out"] = "Check configuration"
            else:
                checks["Codex analytics opt-out"] = "Active"
        except FileNotFoundError:
            checks["Codex analytics opt-out"] = "No settings file"
        except (OSError, UnicodeError):
            errors.append("Cannot check Codex settings")
    for key, value in checks.items():
        if value != "Active" and old.get("checks", {}).get(key) == "Active":
            changes.add(key + " changed")
    for app in set(old.get("caches", [])) - set(caches):
        if allowed(app) and app.removesuffix(" native") not in old.get("custom", []):
            errors.append(app + " cache disappeared")
    if old:
        # New selections establish a baseline rather than reporting existing files as updates.
        if "enabled" in old:
            added = enabled - set(old["enabled"])
            changes = {c for c in changes if not (owner(c, entries) in added and
                       (" component " in c or " local artifact " in c or " cache host " in c))}
        changes.update("Warning · " + err for err in set(errors) - set(old["errors"]))
        events.extend([now, label] for label in sorted(changes))
    report = prior
    if full:
        report = dict(time=now, revision=revision, request=request, caches=sorted(set(caches)),
                      failures=[e for e in errors if "cache" in e.lower()],
                      findings={k:v for k,v in counts.items() if " custom rule [" in k or " cache host " not in k})
    return dict(version=4, report=report, enabled=sorted(enabled), checks=checks, custom=sorted(active), apps=apps, access=access, unavailable=unavailable,
                scan=now, caches=caches, components=current, artifacts=markers, seen=seen, errors=errors, events=events[-1000:],
                last_scan_counts=counts), changes


def manage_agent(enable):
    """Install only the bundled scanner as a per-user job, or unload it."""
    label = "local.ai-privacy-watch"
    domain = f"gui/{os.getuid()}"
    plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
    def launch(*args):
        return subprocess.run(["/bin/launchctl", *args], capture_output=True).returncode == 0
    if enable:
        migrate()
        plist.parent.mkdir(parents=True, exist_ok=True)
    previous = plist.read_bytes() if plist.exists() else None
    loaded = launch("print", domain + "/" + label)
    if loaded and not launch("bootout", domain + "/" + label):
        raise RuntimeError("Could not stop the existing scanner")
    if not enable:
        plist.unlink(missing_ok=True)
        return
    temp = plist.with_suffix(".new")
    try:
        temp.write_bytes(plistlib.dumps(dict(Label=label, RunAtLoad=True, StartInterval=60,
                         ThrottleInterval=2, ProcessType="Background", ProgramArguments=[sys.executable])))
        temp.replace(plist)
        if not launch("bootstrap", domain, str(plist)):
            raise RuntimeError("Could not register the scanner")
    except Exception:
        if previous is not None:
            temp.write_bytes(previous)
            temp.replace(plist)
            if loaded:
                launch("bootstrap", domain, str(plist))
        else:
            plist.unlink(missing_ok=True)
        raise


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if getattr(sys, "frozen", False) and sys.argv[1:] in (["enable"], ["disable"]):
        manage_agent(sys.argv[1] == "enable")
        return
    if sys.argv[1:] == ["migrate"]:
        migrate()
        return
    lock = (STATE / "scan.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Scan already running")
    path = STATE / "status.json"
    old = json.loads(path.read_text()) if path.exists() else {}
    if sys.argv[1:] == ["status"]:
        if not old:
            sys.exit("No baseline yet")
        print("Last scan", time.ctime(old["scan"]), "Cache sources", old["caches"])
        print("Local artifacts (presence only)", old.get("artifacts", []))
        print("Warnings", old["errors"], "Recent changes")
        for ts, label in old["events"][-30:]:
            print(time.ctime(ts), label)
        return
    if sys.argv[1:] == ["baseline"]:
        old = {}
    # Discard in-flight results if the selection changed while a scan was running.
    config = STATE / "monitoring.json"
    for _ in range(3):
        started = config.stat().st_ino if config.exists() else None
        data, changes = scan(old, time.time())
        if started == (config.stat().st_ino if config.exists() else None):
            break
    else:
        sys.exit("Provider configuration is changing. Retry next scan.")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    tmp.replace(path)
    print("Cache sources", data["caches"], "Warnings", data["errors"], "Observations", len(data["seen"]))
    if not old:
        print({k:v for k,v in data["last_scan_counts"].items() if SIFT in k})
    elif any(" TCP " not in c for c in changes) or set(data["errors"]) - set(old["errors"]):
        subprocess.run(["/usr/bin/osascript", "-e",
                        'display notification "New hosts, app components, tracking indicators or warnings. Review local status." with title "AI Privacy Watch"'],
                       timeout=10)


if __name__ == "__main__":
    main()
