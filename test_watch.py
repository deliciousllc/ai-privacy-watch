import io
import sqlite3
import tempfile
import plistlib
import watch
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from watch import MAGIC, cache_key, connections, native_keys


def parse(url):
    key = url.encode()
    return cache_key(io.BytesIO(MAGIC + bytes(4) + len(key).to_bytes(4,"little") + bytes(8) + key + b"private body"))


class WatchTests(unittest.TestCase):
    def test_custom_rules(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d)/"rules.json"
            errors = []
            rule = dict(name="Demo",host="example.org",prefix="/images/",enabled=True)
            file.write_text(json.dumps([rule]))
            self.assertEqual(watch.rules_for_scan(file,errors),{"example.org":[(b"/images/","Demo")]})
            file.write_text(json.dumps([{**rule,"enabled":False}]))
            self.assertEqual(watch.rules_for_scan(file,errors),{})
            self.assertFalse(errors)
            for prefix in ("/?secret", ".*", "/(a+)+"):
                file.write_text(json.dumps([{**rule,"prefix":prefix}]))
                self.assertFalse(watch.rules_for_scan(file,errors))
                self.assertTrue(errors)
            paths = []
            watch.classify(b"https://example.org/images/icon?secret=private",lambda h,p:paths.append((h,p)))
            self.assertEqual(paths,[("example.org",b"/images/icon")])

    def test_full_scan_recounts_existing_beacons(self):
        with tempfile.TemporaryDirectory() as d, patch.object(watch,"STATE",Path(d)), \
             patch.object(watch,"SUPPORT",Path(d)), patch.object(watch,"CACHES",Path(d)), \
             patch.object(watch,"inventory",return_value={}), patch.object(watch,"components",return_value=[]), \
             patch.object(watch.subprocess,"check_output",return_value=""), patch.object(watch.subprocess,"run"):
            (Path(d)/"monitoring.json").write_text(json.dumps([dict(id="cursor",enabled=True,removed=False,cleared=0)]))
            cache = Path(d)/"Cursor/Cache/Cache_Data"
            cache.mkdir(parents=True)
            for i in range(12):
                key = f"1/0/https://s-cdn.anthropic.com/images/{i}.gif?secret=private".encode()
                (cache/f"{i}_0").write_bytes(MAGIC + bytes(4) + len(key).to_bytes(4,"little") + bytes(8) + key)
            now = watch.time.time() + 10
            first,_ = watch.scan({},now)
            self.assertEqual(first["report"]["findings"], {"Cursor Sift image s-cdn.anthropic.com":12})
            self.assertNotIn("private",str(first["report"]))
            (cache/"0_0").unlink()
            same,_ = watch.scan(first,now+60)
            self.assertEqual(same["report"],first["report"])
            (Path(d)/"full-scan").touch()
            new,_ = watch.scan(same,now+120)
            self.assertEqual(list(new["report"]["findings"].values()),[11])
            rule = dict(name="My check",host=watch.SIFT,prefix="/images/",enabled=True)
            (Path(d)/"rules.json").write_text(json.dumps([rule]))
            custom,_ = watch.scan(new,now+130)
            self.assertEqual(len(custom["report"]["findings"]),2)
            self.assertEqual(custom["report"]["findings"]["Cursor custom rule [My check] s-cdn.anthropic.com"],11)
            rule.update(enabled=False)
            (Path(d)/"rules.json").write_text(json.dumps([rule]))
            watch.os.utime(Path(d)/"rules.json",(now+140,now+140))
            off,_ = watch.scan(custom,now+140)
            self.assertEqual(off["report"]["findings"],new["report"]["findings"])
            (Path(d)/"monitoring.json").write_text("[]")
            paused,_ = watch.scan(new,now+180)
            self.assertFalse(paused["report"]["findings"])

    def test_migrate_once(self):
        with tempfile.TemporaryDirectory() as d, patch.object(watch,"STATE",Path(d)):
            config = Path(d)/"monitoring.json"
            watch.migrate()
            self.assertFalse(config.exists())
            (Path(d)/"status.json").write_text('{"version":3}')
            (Path(d)/"providers.json").write_text('[{"vendor":"Demo","name":"Example"}]')
            watch.migrate()
            entries = watch.preferences(config, [])
            self.assertEqual([r["id"] for r in entries], list(watch.CATALOG)+["custom-0"])
            self.assertEqual(entries[-1]["app"]["name"],"Example")
            config.write_text("[]")
            watch.migrate()
            self.assertEqual(config.read_text(),"[]")

    def test_no_selection_or_corruption_stays_idle(self):
        with tempfile.TemporaryDirectory() as d, patch.object(watch,"STATE",Path(d)), \
             patch.object(watch.subprocess,"run") as proc:
            for value in (None, "[]", "[broken"):
                if value:
                    (Path(d)/"monitoring.json").write_text(value)
                result,_ = watch.scan({}, 200)
                for k in ("apps","access","seen","caches","components","artifacts","checks","enabled"):
                    self.assertFalse(result[k], k)
                self.assertEqual(bool(result["errors"]),value=="[broken")
                proc.assert_not_called()

    def test_filter_and_erase(self):
        entries = [dict(id=k, enabled=False, removed=True, cleared=0) for k in watch.CATALOG]
        labels = ["Claude Duet component test", "claude TCP 1.1.1.1", "Permission record Claude · Camera · Allowed",
                  "Sift hosts block changed", "Codex native cache host x", "OpenAI CUA native cache host y",
                  "Google local artifact file", "T3 Code (Beta) TCP 1.1.1.1"]
        old = dict(events=[[100,l] for l in labels], seen={l:100 for l in labels})
        enabled,seen,events = watch.provider_scope(old,101,entries)
        self.assertFalse(enabled)
        self.assertEqual(len(events),len(labels))
        entries[0]["cleared"]=101
        _,seen,events = watch.provider_scope(old,102,entries)
        self.assertEqual(list(seen),labels[4:])
        self.assertEqual([e[1] for e in events],labels[4:])

    def test_only_cursor(self):
        with tempfile.TemporaryDirectory() as d, patch.object(watch,"STATE",Path(d)), \
             patch.object(watch,"SUPPORT",Path(d)), patch.object(watch,"CACHES",Path(d)), \
             patch.object(watch,"inventory",return_value={}) as inventory, \
             patch.object(watch,"components",return_value=[]), patch.object(watch.subprocess,"check_output",return_value=""), \
             patch.object(watch.subprocess,"run") as proc:
            for name in watch.APPS:
                (Path(d)/name/"Cache/Cache_Data").mkdir(parents=True)
            entries = [dict(id=k,enabled=k=="cursor",removed=False,cleared=0) for k in watch.CATALOG]
            (Path(d)/"monitoring.json").write_text(json.dumps(entries))
            proc.return_value.returncode = 0
            proc.return_value.stdout="p1\ncClaude\nnx->1.1.1.1:443\np2\ncCursor\nnx->8.8.8.8:443"
            data,_ = watch.scan({},200)
            self.assertEqual(inventory.call_args.args[-1],["Cursor"])
            self.assertEqual(data["caches"],["Cursor"])
            self.assertEqual(list(data["seen"]),["Cursor TCP 8.8.8.8"])
            self.assertFalse(data["checks"])

    def test_provider_lifecycle(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root / "providers.json"
            item = dict(name="Demo AI", vendor="Demo", location="user", bundle="example.demo")
            config.write_text(json.dumps([item]))
            base = root / "Demo AI.app/Contents"
            base.mkdir(parents=True)
            info = dict(CFBundleIdentifier="example.demo", CFBundleExecutable="Demo")
            (base / "Info.plist").write_bytes(plistlib.dumps(info))
            errors = []
            active = watch.custom_apps(config, {"user":root}, errors)
            self.assertEqual(active, {"Demo AI":(root,"example.demo")})
            self.assertIn("Demo AI", watch.inventory(root, {}, set(), errors, active))
            self.assertFalse(errors)
            config.write_text("[]")
            self.assertEqual(watch.custom_apps(config, {"user":root}, errors), {})
            for change in ({"name":"../outside"}, {"bundle":"wrong.id"}, {"location":"invalid"}):
                config.write_text(json.dumps([{**item,**change}]))
                errors.clear()
                self.assertFalse(watch.custom_apps(config, {"user":root}, errors))
                self.assertTrue(errors)

    def test_provider_process(self):
        custom = {"312":"Demo AI"}
        sockets = "p312\ncHelper\nn127.0.0.1:12->1.1.1.1:443\np314\ncHelper\nn127.0.0.1:1->1.1.1.1:443"
        self.assertEqual(list(watch.connections(sockets, custom=custom)), [("Demo AI TCP","1.1.1.1")])
        self.assertEqual(list(watch.inspections("312 1 Demo\n313 312 /usr/bin/ioreg",custom)),
                         ["Demo AI observed child ioreg"])

    def test_bundle_update(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)/"Claude.app/Contents"
            (base/"Resources").mkdir(parents=True)
            info = dict(CFBundleIdentifier="test.claude", CFBundleExecutable="Claude",
                        CFBundleShortVersionString="1")
            (base/"Info.plist").write_bytes(plistlib.dumps(info))
            archive = base/"Resources/app.asar"
            archive.write_bytes(b"abc")
            changes, errors = set(), []
            first = watch.inventory(Path(d), {}, changes, errors)
            self.assertFalse(changes)
            archive.write_bytes(b"xyz")
            info.update(CFBundleShortVersionString="2", NSCameraUsageDescription="test")
            (base/"Info.plist").write_bytes(plistlib.dumps(info))
            second = watch.inventory(Path(d), first, changes, errors)
            self.assertIn("Claude file changed Resources/app.asar", changes)
            self.assertIn("Claude update 1 → 2", changes)
            self.assertIn("Claude new declaration Camera", changes)
            changes.clear()
            watch.inventory(Path(d), second, changes, errors)
            self.assertFalse(changes or errors)

    def test_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d)/"TCC.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE access(client,service,auth_value)")
            conn.executemany("INSERT INTO access VALUES(?,?,?)",
                             [("test","kTCCServiceCamera",2), ("other","kTCCServiceCamera",2),
                              ("test","kTCCServiceMicrophone",0)])
            conn.commit()
            conn.close()
            self.assertEqual(watch.permissions(db, {"App":{"bundle":"test"}}),
                             ["App · Camera · Allowed","App · Microphone · Denied"])

    def test_inspection_attribution(self):
        rows = "1 0 launchd\n2 1 /path/T3 Code (Beta)\n3 2 /bin/sh\n4 3 /usr/sbin/ioreg\n5 1 /usr/bin/csrutil"
        self.assertEqual(list(watch.inspections(rows)), ["T3 Code (Beta) observed child ioreg"])

    def test_google_signals(self):
        for url in ("https://play.googleapis.com/log?token=private",
                    "https://clients2.google.com/cr/report",
                    "https://www.google-analytics.com/g/collect",
                    "https://firebasecrashlytics.googleapis.com/v1"):
            self.assertNotEqual(parse(url)[0], "cache host")
            self.assertNotIn("private", str(parse(url)))
        for host in ("fonts.googleapis.com", "play.googleapis.com", "notgoogle-analytics.com"):
            self.assertEqual(parse("https://" + host + "/"), ("cache host", host))

    def test_google_processes(self):
        names = ["Antigravity Helper (Renderer)", "agy", "gemini", "Gemini 2", "language_server", "language_server", "node"]
        rows = "".join(f"p{i}\nc{name}\nn127.0.0.1:1->1.1.1.1:443\n" for i,name in enumerate(names))
        self.assertEqual([a for a,_ in connections(rows, {"4"})],
                         ["Antigravity TCP", "agy TCP", "gemini TCP", "Antigravity TCP"])

    def test_native(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "Cache.db"
            with self.assertRaises(sqlite3.OperationalError):
                list(native_keys(path))
            self.assertFalse(path.exists())
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE cfurl_cache_response(request_key TEXT)")
            db.execute("INSERT INTO cfurl_cache_response VALUES ('https://ab.chatgpt.com/private?token=secret')")
            db.commit()
            db.close()
            self.assertEqual(list(native_keys(path)), [("possible experimentation", "ab.chatgpt.com")])

    def test_signals(self):
        self.assertEqual(parse("https://example.org/v1/telemetry?token=secret"), ("possible telemetry path", "example.org"))
        self.assertEqual(parse("https://example.org/?url=/telemetry"), ("cache host", "example.org"))
        self.assertEqual(parse("https://notstatsig.com/"), ("cache host", "notstatsig.com"))
        self.assertEqual(parse("https://events.statsig.com/"), ("analytics or diagnostics", "events.statsig.com"))

    def test_cache(self):
        self.assertEqual(parse("1/0/https://s-cdn.anthropic.com/images/a.gif?user=secret"), ("Sift image","s-cdn.anthropic.com"))
        self.assertEqual(parse("1/0/_dk_https://claude.ai https://foo.sentry.io/x"), ("analytics or diagnostics","foo.sentry.io"))
        self.assertEqual(parse("1/0/https://claude.ai/api/organizations/secret/device_check_token?x"), ("device check","claude.ai"))
        self.assertEqual(parse("https://example.org/?next=https://s-cdn.anthropic.com"), ("cache host","example.org"))
        self.assertIsNone(parse("data:private"))

    def test_tcp(self):
        data = """p1
cClaude Helper (Plugin)
n127.0.0.1:1->1.1.1.1:443
n127.0.0.1:1->192.168.0.1:443
p2
cSafari
n127.0.0.1:1->8.8.8.8:443
p3
ccodex
n[::1]:1->[2606:4700:4700::1111]:443"""
        self.assertEqual(list(connections(data)), [("Claude TCP","1.1.1.1"), ("codex TCP","2606:4700:4700::1111")])


class ClientTests(unittest.TestCase):
    def processes(self, run, *lines):
        uid = watch.os.getuid()
        run.return_value.returncode = 0
        run.return_value.stdout = "\n".join(f"{uid} {line}" for line in
                                          (f"{watch.os.getpid()} 1 WatchScanner", *lines))

    @patch.object(watch.subprocess, "run")
    def test_claude_desktop_only(self, run):
        self.processes(run, "90 1 /Applications/Claude Usage.app/Contents/MacOS/Claude Usage",
                       "91 1 /other/chrome-native-host")
        run.return_value.stdout += f"\n{watch.os.getuid()+1} 92 1 Claude"
        watch.claude_closed()
        for name in ("Claude", "Claude Helper (Renderer)", "/Applications/Claude.app/Contents/MacOS/Claude"):
            self.processes(run, "50 1 " + name)
            self.assertRaises(watch.CacheBusy, watch.claude_closed)

    @patch.object(watch.subprocess, "run")
    def test_browser_and_helper_ancestry(self, run):
        self.processes(run, "50 1 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                       "51 50 /Applications/Claude.app/Contents/Helpers/chrome-native-host",
                       "52 1 /Applications/Claude.app/Contents/MacOS/Claude",
                       "53 52 Claude Helper (Renderer)")
        host, desktop, helper = watch.cache_blockers()
        self.assertEqual(host["name"], "chrome-native-host")
        self.assertTrue(host["browser"])
        self.assertEqual([p["pid"] for p in host["chain"]], [51, 50])
        self.assertEqual(helper["chain"], desktop["chain"])
        self.assertEqual(helper["chain"][0]["pid"], 52)

    @patch.object(watch.subprocess, "run")
    def test_unknown_or_unreadable_processes(self, run):
        self.processes(run, "91 1 /Applications/Claude.app/Contents/Helpers/chrome-native-host")
        self.assertRaises(watch.CacheBusy, watch.claude_closed)
        run.return_value.stdout = ""
        self.assertRaises(watch.ActionError, watch.cache_blockers)
        run.return_value.returncode = 1
        self.assertRaises(watch.ActionError, watch.cache_blockers)


class RemediationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.cache = self.home / "Claude/Cache.noindex/Cache_Data"
        self.cache.mkdir(parents=True)
        (self.home / "Claude/Cache").symlink_to("Cache.noindex")
        self.file = self.cache / "0123456789abcdef_0"
        self.write_key(self.file, watch.SIFT)
        for mock in (patch.object(watch, "STATE", self.home), patch.object(watch, "SUPPORT", self.home),
                     patch.object(Path, "home", return_value=self.home), patch.object(watch, "cache_blockers", return_value=[]),
                     patch.object(watch, "HOSTS", self.home / "hosts")):
            mock.start()
            self.addCleanup(mock.stop)

    def write_key(self, path, host):
        key = f"https://{host}/images/a".encode()
        path.write_bytes(MAGIC + bytes(4) + len(key).to_bytes(4, "little") + bytes(8) + key)

    def apply(self, action):
        plan = watch.remediate(action)
        return watch.remediate(action, plan["token"])

    def test_quit_then_retry(self):
        blockers = [{"name": "chrome-native-host", "pid": 91, "browser": True, "chain": []}]
        watch.cache_blockers.return_value = blockers
        plan = watch.remediate("quarantine")
        self.assertEqual(plan["blockers"], blockers)
        self.assertRaises(watch.CacheBusy, watch.remediate, "quarantine", plan["token"])
        self.assertRaises(watch.CacheBusy, watch.remediate, "clean")
        self.assertTrue(self.file.exists())
        watch.cache_blockers.side_effect = [[], blockers]
        self.assertRaises(watch.CacheBusy, watch.remediate, "quarantine", plan["token"])
        self.assertTrue(self.file.exists())
        watch.cache_blockers.side_effect = None
        watch.cache_blockers.return_value = []
        watch.remediate("quarantine", plan["token"])
        self.assertFalse(self.file.exists())

    def test_round_trip(self):
        other = self.cache / "aaaaaaaaaaaaaaaa_0"
        self.write_key(other, watch.SIFT + ".example.org")
        original = self.file.read_bytes()
        self.apply("quarantine")
        self.assertFalse(self.file.exists())
        self.apply("restore")
        self.assertEqual(self.file.read_bytes(), original)
        self.apply("clean")
        self.assertFalse(self.file.exists())
        self.assertTrue(other.exists())
        self.assertRaises(watch.ActionError, watch.remediate, "restore")

    def test_conflict(self):
        self.apply("quarantine")
        self.file.write_text("new")
        self.assertRaises(watch.ActionError, watch.remediate, "restore")
        self.assertEqual(self.file.read_text(), "new")

    def test_changed_target(self):
        preview = watch.remediate("clean")
        self.assertTrue(self.file.exists())
        self.write_key(self.cache / "bbbbbbbbbbbbbbbb_0", watch.SIFT)
        self.assertRaises(watch.ActionError, watch.remediate, "clean", preview["token"])
        self.assertTrue(self.file.exists())

    def test_no_links_or_companions(self):
        (self.cache / "bbbbbbbbbbbbbbbb_0").symlink_to(self.file)
        (self.cache / "0123456789abcdef_1").touch()
        self.assertRaises(watch.ActionError, watch.remediate, "clean")
        self.assertRaises(watch.ActionError, watch.remediate, "../other")

    def test_settings(self):
        settings = self.home / ".claude/settings.json"
        settings.parent.mkdir()
        original = b'{"env":{"other":"keep"},"hooks":{}}'
        settings.write_bytes(original)
        self.apply("claude")
        changed = json.loads(settings.read_bytes())
        self.assertEqual(changed["env"]["other"], "keep")
        self.assertEqual(changed["env"]["DISABLE_TELEMETRY"], "1")
        self.apply("undo-claude")
        self.assertEqual(settings.read_bytes(), original)
        settings.write_text('{"env":{},"env":{}}')
        self.assertRaises(watch.ActionError, watch.remediate, "claude")

    def test_codex(self):
        config = self.home / ".codex/config.toml"
        config.parent.mkdir()
        self.apply("codex")
        self.assertIn("enabled = false", config.read_text())
        self.apply("undo-codex")
        self.assertFalse(config.exists())
        config.write_text("[analytics]\nenabled = true\n")
        self.apply("codex")
        config.write_text("# new setting")
        self.assertRaises(watch.ActionError, watch.remediate, "undo-codex")
        self.assertEqual(config.read_text(), "# new setting")

    def test_hosts(self):
        watch.HOSTS.write_text("127.0.0.1 localhost\n")
        with patch.object(watch.subprocess, "run") as run:
            run.return_value.returncode = 0
            plan = watch.remediate("block")
            run.assert_not_called()
            run.side_effect = lambda *a, **kw: (watch.HOSTS.write_text("\n".join(watch.HOST_LINES)), run.return_value)[1]
            watch.remediate("block", plan["token"])
            self.assertIn("with administrator privileges", run.call_args.args[0][-1])
            self.assertRaises(watch.ActionError, watch.remediate, "block")
            run.side_effect = lambda *a, **kw: (watch.HOSTS.write_text(""), run.return_value)[1]
            self.apply("unblock")
            self.assertIn("/usr/bin/sed", run.call_args.args[0][-1])

    def test_frequency(self):
        pref = self.home / "schedule.json"
        pref.write_text('{"minutes":15,"hours":6}')
        old = {"scan": 50000, "report": {"time": 50000}}
        self.assertFalse(watch.due(old, 50100))
        self.assertTrue(watch.due(old, 50900))
        old["report"]["time"] = 28000
        self.assertTrue(watch.due(old, 50100))
        old["report"]["time"] = 50000
        (self.home / "full-scan").touch()
        self.assertTrue(watch.due(old, 50100))
        pref.write_text("{}")
        self.assertEqual(watch.schedule(), (60, 86400))


if __name__ == "__main__":
    unittest.main()
