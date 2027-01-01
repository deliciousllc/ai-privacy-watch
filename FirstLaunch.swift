import SwiftUI
import Combine

@MainActor final class Registration: ObservableObject {
    let scanner = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/WatchScanner/WatchScanner")
    @Published var active = false
    @Published var working = false
    @Published var error = ""
    var installed: Bool {
        let parent = Bundle.main.bundleURL.deletingLastPathComponent().path
        return parent == "/Applications" || parent == FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path
    }
    init() {
        let file = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/local.ai-privacy-watch.plist")
        if let bytes = try? Data(contentsOf:file),
           let plist = try? PropertyListSerialization.propertyList(from:bytes,format:nil) as? [String:Any],
           let args = plist["ProgramArguments"] as? [String] {
            active = installed && args == [scanner.path]
        }
    }
    func configure(_ enable:Bool, model:Monitor) {
        guard installed, !working else { return }
        error = ""
        working = true
        let task = Process()
        task.executableURL = scanner
        task.arguments = [enable ? "enable" : "disable"]
        task.terminationHandler = { process in
            let ok = process.terminationStatus == 0
            Task { @MainActor in
                self.working = false
                if ok {
                    self.active = enable
                    model.providerList = ProviderList()
                    model.page = model.providerList.firstRun ? .providers : .overview
                    if enable { model.scan() }
                } else {
                    self.error = "Could not update the login job. Check System Settings → General → Login Items & Extensions."
                }
            }
        }
        do { try task.run() }
        catch { working = false; self.error = "Could not launch the scanner. Check that the complete app is in Applications." }
    }
}

struct FirstLaunch: View {
    @ObservedObject var model:Monitor
    @StateObject private var job = Registration()
    var body: some View {
        Group {
            if job.active {
                Dashboard(model:model)
                    .toolbar {
                        Menu {
                            Button(model.checking ? "Checking GitHub…" : "Check for Updates…") { model.checkUpdates() }.disabled(model.checking)
                            Button("Scan schedule…") { model.page = .schedule }
                            Button("Remediation…") { model.page = .remediation }
                            Divider()
                            Button("Repair background monitor") { job.configure(true,model:model) }
                            Button("Remove background monitor") { job.configure(false,model:model) }
                        } label: {
                            Text("Monitor").padding(.horizontal,10).padding(.vertical,4)
                        }.fixedSize().padding(.horizontal,8).disabled(job.working)
                    }
            } else {
                VStack(alignment:.leading,spacing:20) {
                    Image(systemName:"shield.lefthalf.filled").font(.system(size:50)).foregroundStyle(accent)
                    Text("AI Privacy Watch").font(.largeTitle.bold())
                    if job.installed {
                        Text("Enable the local scanner to get started. It runs on your chosen schedule (every minute by default) while you’re logged in, even when you close this window.")
                        Text("Choose the providers to monitor on the next screen. The scanner checks local caches, app files and connection metadata. Your results stay on this Mac.").foregroundStyle(.secondary)
                        Text("Existing choices are preserved. You can remove the login job from the Monitor menu.").font(.callout)
                        Button(job.working ? "Setting up…" : "Enable background monitor") { job.configure(true,model:model) }
                            .buttonStyle(.borderedProminent).controlSize(.large).disabled(job.working)
                    } else {
                        Text("Quit this app. In Finder, move AI Privacy Watch to Applications or your user Applications folder. Open it there to set up the scanner.")
                        Button("Quit") { NSApplication.shared.terminate(nil) }
                    }
                }.frame(maxWidth:480,alignment:.leading).padding(40)
            }
        }.safeAreaInset(edge:.bottom) {
            if !job.error.isEmpty { Text(job.error).foregroundStyle(.orange).padding() }
        }.frame(minWidth:860,minHeight:560)
    }
}
