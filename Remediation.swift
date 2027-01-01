import SwiftUI

struct Schedule: Codable {
    static let intervals = [1,5,15,30,60]
    static let full = [1,6,12,24,72,168]
    static let file = folder.appendingPathComponent("schedule.json")
    var minutes = 1
    var hours = 24
    static func load() -> Schedule {
        guard let saved = try? JSONDecoder().decode(Self.self, from:Data(contentsOf:file)),
              intervals.contains(saved.minutes), full.contains(saved.hours) else { return Schedule() }
        return saved
    }
}

private struct Reply: Decodable, Sendable {
    var message: String?
    var token: String?
    var error: String?

    static func run(_ action:String, token:String? = nil) -> Reply {
        let task = Process(), output = Pipe()
        #if BUNDLED
        task.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/WatchScanner/WatchScanner")
        task.arguments = []
        #else
        task.executableURL = URL(fileURLWithPath:"/usr/bin/python3")
        task.arguments = ["-I","-B",folder.appendingPathComponent("watch.py").path]
        #endif
        task.arguments = (task.arguments ?? []) + ["remediate", action] + (token.map { [$0] } ?? [])
        task.standardOutput = output
        do {
            try task.run()
            let bytes = output.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            if task.terminationStatus == 0 { return try JSONDecoder().decode(Self.self,from:bytes) }
        } catch {}
        return Reply(error:"Scanner busy or unavailable. Wait for the current scan to finish and try again.")
    }
}

extension Monitor {
    func updateSchedule(_ next:Schedule) {
        do {
            try JSONEncoder().encode(next).write(to:Schedule.file,options:.atomic)
            schedule = next
            feedback = "Schedule saved. The next background check will use these intervals."
        } catch { feedback = "Could not save the schedule. Check access to the data folder." }
    }

    func preview(_ action:String, _ title:String) {
        guard !acting && !busy else { return }
        acting = true
        feedback = "Checking eligibility…"
        Task {
            defer { acting = false }
            let plan = await Task.detached { Reply.run(action) }.value
            guard let token = plan.token, let message = plan.message else {
                feedback = plan.error ?? "No eligible changes."
                return
            }
            feedback = ""
            let alert = NSAlert()
            alert.messageText = title
            alert.informativeText = message
            alert.addButton(withTitle:"Cancel")
            let apply = alert.addButton(withTitle:action == "clean" ? "Delete permanently" : title)
            apply.hasDestructiveAction = action == "clean"
            guard alert.runModal() == .alertSecondButtonReturn else { return }
            feedback = "Applying change…"
            let result = await Task.detached { Reply.run(action,token:token) }.value
            feedback = result.error ?? result.message ?? "Check the latest scan."
            if result.message != nil { fullScan() }
        }
    }
}

extension Dashboard {
    func schedulePanel() -> some View {
        Panel("Automatic scans") {
            Picker("Background checks",selection:Binding(get:{model.schedule.minutes},set:{
                model.updateSchedule(Schedule(minutes:$0,hours:model.schedule.hours))
            })) {
                ForEach(Schedule.intervals,id:\.self) { n in
                    Text(n == 1 ? "Every minute" : n == 60 ? "Every hour" : "Every \(n) minutes").tag(n)
                }
            }.frame(maxWidth:380)
            Text("Checks changed files and samples connections. Longer intervals can miss short connections.").foregroundStyle(.secondary)
            Divider()
            Picker("Full beacon scans",selection:Binding(get:{model.schedule.hours},set:{
                model.updateSchedule(Schedule(minutes:model.schedule.minutes,hours:$0))
            })) {
                ForEach(Schedule.full,id:\.self) { n in
                    Text([1:"Hourly",24:"Daily",72:"Every 3 days",168:"Weekly"][n] ?? "Every \(n) hours").tag(n)
                }
            }.frame(maxWidth:380)
            Text("Rechecks all supported cache entries. Full scan, provider changes and rule changes can trigger an earlier scan.").foregroundStyle(.secondary)
            Divider()
            Text("Changes save immediately. Checks run while you’re logged in and the Mac is awake.")
            Button("Restore defaults") { model.updateSchedule(Schedule()) }
        }
    }

    func option(_ title:String, _ action:String) -> some View {
        Button(title + "…") { model.preview(action,title) }.disabled(model.acting || model.busy)
    }

    @ViewBuilder func remediation(_ d:Snapshot) -> some View {
        Text("Review each change before applying it. Automatic scans never change your apps or settings.").foregroundStyle(.secondary)
        Panel("Claude Desktop • Sift cache") {
            Text("Quit Claude first. Only single-file cache entries for s-cdn.anthropic.com qualify. Quarantine keeps a local copy. Clean deletes eligible files permanently.")
            HStack(spacing:12) {
                option("Quarantine","quarantine")
                option("Restore latest","restore")
                option("Clean","clean")
            }
            Text("Other indicators and custom rules are review-only. Cache entries can return.").foregroundStyle(.secondary)
        }
        Panel("Sift domain • \(d.checks?["Sift hosts block"] ?? "System-wide")") {
            Text("Block s-cdn.anthropic.com for apps that use the Mac’s hosts file. Requires administrator approval and may affect sign-in.")
            HStack { option("Block domain","block"); option("Undo block","unblock") }
        }
        Panel("Telemetry preferences") {
            Text("Restart each client after changing its settings. Undo is available while the updated file is unchanged.")
            HStack { option("Disable Claude Code telemetry","claude"); option("Undo Claude Code","undo-claude") }
            HStack { option("Disable Codex analytics","codex"); option("Undo Codex","undo-codex") }
            Divider()
            Text("Antigravity • Settings → Account → Enable Telemetry").bold()
            Text("Turn this off in your Google account settings. Watch cannot verify account preferences.").foregroundStyle(.secondary)
        }
    }
}
