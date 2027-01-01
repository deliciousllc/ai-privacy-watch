import SwiftUI
import ServiceManagement

@MainActor final class WatchMenu: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let model = Monitor()
    private var item: NSStatusItem?
    private var openDashboard: OpenWindowAction?
    private var loginLaunch = false

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationWillFinishLaunching(_ notification: Notification) {
        let event = NSAppleEventManager.shared().currentAppleEvent
        loginLaunch = event?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let status = NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength)
        status.button?.image = NSImage(systemSymbolName:"shield.lefthalf.filled",accessibilityDescription:"AI Privacy Watch")
        status.button?.toolTip = "AI Privacy Watch"
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        status.menu = menu
        item = status
        if loginLaunch {
            DispatchQueue.main.async { NSApp.windows.first { $0.canBecomeMain }?.close() }
        }
        #if MENU_TEST
        Task { await testMenu(menu) }
        #endif
    }

    func attach(_ action: OpenWindowAction) {
        openDashboard = action
        if !loginLaunch && NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
    }

    func closed() {
        loginLaunch = false
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationShouldHandleReopen(_ sender:NSApplication, hasVisibleWindows flag:Bool) -> Bool {
        if !flag { showDashboard(); return false }
        return true
    }

    private var configured: Bool {
        #if BUNDLED
        return Registration().active
        #else
        let path = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/local.ai-privacy-watch.plist")
        return FileManager.default.fileExists(atPath:path.path)
        #endif
    }

    func menuNeedsUpdate(_ menu:NSMenu) {
        menu.removeAllItems()
        func add(_ title:String, _ action:Selector? = nil, enabled:Bool = true) -> NSMenuItem {
            let entry = menu.addItem(withTitle:title,action:action,keyEquivalent:"")
            entry.target = self
            entry.isEnabled = enabled && action != nil
            return entry
        }
        let ready = configured
        if ready { model.reload() }
        let selected = model.data?.enabled?.isEmpty == false
        let status: String
        if !ready { status = "Monitor not configured" }
        else if model.busy { status = "Scanning…" }
        else if !model.failure.isEmpty || model.data == nil { status = "Scan data unavailable" }
        else if model.stale { status = "Scan overdue" }
        else if !selected { status = "No providers enabled" }
        else if !model.scanError.isEmpty || model.data?.errors.isEmpty == false { status = "Check monitor warnings" }
        else { status = model.schedule.minutes == 1 ? "Checks every minute" : "Checks every \(model.schedule.minutes) min" }
        _ = add("AI Privacy Watch • " + status)
        if ready, let last = model.data?.scan {
            _ = add("Last check " + Date(timeIntervalSince1970:last).formatted(date:.abbreviated,time:.shortened))
        }
        menu.addItem(.separator())
        _ = add("Open Dashboard", #selector(showDashboard))
        if ready {
            _ = add("Full Beacon Scan", #selector(scan), enabled:selected && !model.busy && !model.acting)
            _ = add("Review (\(model.pending.count))", #selector(review))
            _ = add("Providers", #selector(providers))
            _ = add("Scan Schedule", #selector(schedule))
        }
        menu.addItem(.separator())
        _ = add("Check for Updates…", #selector(update), enabled:!model.checking)
        let login = SMAppService.mainApp.status
        let toggle = add(login == .requiresApproval ? "Approve Login Item in Settings…" : "Open at Login", #selector(toggleLogin))
        toggle.state = login == .enabled ? .on : .off
        menu.addItem(.separator())
        if ready { _ = add("Quitting leaves the scanner enabled") }
        _ = add("Quit AI Privacy Watch", #selector(quit), enabled:!model.acting && !model.checking)
    }

    @objc func showDashboard() {
        loginLaunch = false
        NSApp.setActivationPolicy(.regular)
        openDashboard?(id:"main")
        NSApp.activate(ignoringOtherApps:true)
    }
    @objc private func scan() { showDashboard(); model.fullScan() }
    @objc private func review() { model.page = .review; showDashboard() }
    @objc private func providers() { model.page = .providers; showDashboard() }
    @objc private func schedule() { model.page = .schedule; showDashboard() }
    @objc private func update() { showDashboard(); model.checkUpdates() }
    @objc private func quit() { NSApp.terminate(nil) }

    @objc private func toggleLogin() {
        let service = SMAppService.mainApp
        do {
            if service.status == .enabled { try service.unregister(); return }
            if service.status != .requiresApproval { try service.register() }
            if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } catch {
            let alert = NSAlert()
            alert.messageText = "Couldn’t change Open at Login"
            alert.informativeText = error.localizedDescription + "\nCheck System Settings → General → Login Items & Extensions."
            alert.runModal()
        }
    }
}

struct WatchWindow: View {
    let menu: WatchMenu
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Group {
            #if BUNDLED
            FirstLaunch(model:menu.model)
            #else
            Dashboard(model:menu.model)
            #endif
        }
        .onAppear { menu.attach(openWindow) }
        .onDisappear { menu.closed() }
    }
}

struct UpdateCommand: View {
    @ObservedObject var model: Monitor
    var body: some View {
        Button(model.checking ? "Checking GitHub…" : "Check for Updates…") { model.checkUpdates() }.disabled(model.checking)
    }
}

#if MENU_TEST
extension WatchMenu {
    func testMenu(_ menu:NSMenu) async {
        func settle() async { try? await Task.sleep(nanoseconds:800_000_000) }
        func check(_ ok:Bool, _ title:String) {
            print(ok ? "PASS" : "FAIL", title)
            fflush(stdout)
            if !ok { exit(1) }
        }
        await settle()
        check(item?.button?.image != nil && openDashboard != nil,"Shield installed and dashboard attached")
        menuNeedsUpdate(menu)
        print(menu.items.map(\.title))
        check(menu.items.contains { $0.title == "Full Beacon Scan" }, "Scan command")
        check(menu.items.contains { $0.title == "Quit AI Privacy Watch" }, "Quit command")
        for page in [Page.review, .schedule, .providers] {
            guard let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }) else { exit(2) }
            window.performClose(nil)
            await settle()
            check(NSApp.activationPolicy() == .accessory && !window.isVisible,"Close hides Dock icon")
            menuNeedsUpdate(menu)
            guard let index = menu.items.firstIndex(where: { $0.title.hasPrefix(page.rawValue.capitalized) }) else { exit(3) }
            menu.performActionForItem(at:index)
            await settle()
            check(model.page == page && NSApp.activationPolicy() == .regular,"Menu opens \(page.rawValue)")
            check(NSApp.windows.filter { $0.isVisible && $0.canBecomeMain }.count == 1,"One visible main window")
        }
        print("Menu lifecycle passed")
        fflush(stdout)
        exit(0)
    }
}
#endif
