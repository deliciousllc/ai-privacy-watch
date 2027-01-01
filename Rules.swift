import SwiftUI

struct DetectionRule: Codable, Identifiable {
    var id = UUID()
    var name = ""
    var host = ""
    var prefix = ""
    var enabled = true
    var valid: Bool {
        name.range(of:"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,47}$",options:.regularExpression) != nil &&
        host.count <= 253 && host.contains(".") &&
        host.components(separatedBy:".").allSatisfy {
            $0.range(of:"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",options:.regularExpression) != nil
        } && (prefix.isEmpty || prefix.range(of:"^/[A-Za-z0-9_./%~-]{0,199}$",options:.regularExpression) != nil)
    }
}

struct RuleBook {
    let url: URL
    var items: [DetectionRule] = []
    var warning = ""
    var locked = false
    init(url:URL = folder.appendingPathComponent("rules.json")) {
        self.url = url
        guard FileManager.default.fileExists(atPath:url.path) else { return }
        do {
            let rules = try JSONDecoder().decode([DetectionRule].self,from:Data(contentsOf:url))
            if rules.count <= 100 && rules.allSatisfy({$0.valid}) && Set(rules.map(\.id)).count == rules.count {
                items = rules
                return
            }
        } catch {}
        locked = true
        warning = "Cannot read rules.json. Check the data folder before making changes."
    }
    mutating func save(_ next:[DetectionRule]) -> Bool {
        guard !locked else { return false }
        guard next.count <= 100, next.allSatisfy({$0.valid}),
              Set(next.map({$0.name.lowercased()})).count == next.count else {
            warning = "Use a unique name and a valid hostname. Maximum 100 rules."
            return false
        }
        do {
            try JSONEncoder().encode(next).write(to:url,options:.atomic)
            items = next
            warning = ""
            return true
        } catch { warning = "Could not save rules."; return false }
    }
}
extension Monitor {
    func saveRules(_ next:[DetectionRule]) {
        if rules.save(next) { scan() }
    }
    func editRule(_ existing: DetectionRule? = nil) {
        var rule = existing ?? DetectionRule()
        let dialog = NSAlert()
        dialog.messageText = existing == nil ? "Add detection rule" : "Edit detection rule"
        dialog.informativeText = "Enter a name, an exact host and an optional path prefix. Exclude account IDs, tokens and query strings."
        let fields = NSStackView()
        fields.orientation = .vertical
        fields.alignment = .leading
        func field(_ label:String,_ value:String,_ hint:String) -> NSTextField {
            fields.addArrangedSubview(NSTextField(labelWithString:label))
            let box = NSTextField(string:value)
            box.placeholderString = hint
            box.widthAnchor.constraint(equalToConstant:340).isActive = true
            fields.addArrangedSubview(box)
            return box
        }
        let name = field("Name",rule.name,"Example beacon")
        let host = field("Hostname",rule.host,"metrics.example.org")
        let prefix = field("Path starts with (optional)",rule.prefix,"/images/")
        fields.setFrameSize(fields.fittingSize)
        dialog.accessoryView = fields
        dialog.window.initialFirstResponder = name
        dialog.addButton(withTitle:"Save")
        dialog.addButton(withTitle:"Cancel")
        while dialog.runModal() == .alertFirstButtonReturn {
            rule.name = name.stringValue.trimmingCharacters(in:.whitespacesAndNewlines)
            rule.host = host.stringValue.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
            rule.prefix = prefix.stringValue.trimmingCharacters(in:.whitespacesAndNewlines)
            guard rule.valid && !rules.items.contains(where:{$0.id != rule.id && $0.name.lowercased() == rule.name.lowercased()}) else {
                dialog.informativeText = "Use a unique short name (letters, numbers, spaces, dots, hyphens or underscores), a domain without https:// and a path beginning with / or blank."
                continue
            }
            saveRules(rules.items.filter{$0.id != rule.id} + [rule])
            return
        }
    }
}
extension Dashboard {
    func rulePanel() -> some View {
        Panel("Custom detection rules") {
            Text("Flag matching cache entries across selected providers. Hostnames match exactly. Paths use a case-sensitive prefix. A blank path matches the entire host.")
            Text("Rules only report matches. They cannot block connections or run scripts. The same entry may match several rules.").foregroundStyle(.secondary)
            if !model.rules.warning.isEmpty { Text(model.rules.warning).foregroundStyle(.orange) }
            Button("Add rule…",systemImage:"plus") { model.editRule() }.disabled(model.rules.locked || model.rules.items.count >= 100)
            ForEach(model.rules.items) { rule in
                Divider()
                HStack {
                    VStack(alignment:.leading) {
                        Text(rule.name).bold()
                        Text(rule.host + rule.prefix).font(.caption.monospaced()).textSelection(.enabled)
                    }
                    Spacer()
                    Toggle("Enabled",isOn:Binding(get:{rule.enabled},set:{ value in
                        var updated = model.rules.items
                        guard let i = updated.firstIndex(where:{$0.id == rule.id}) else { return }
                        updated[i].enabled = value
                        model.saveRules(updated)
                    })).toggleStyle(.switch)
                    Button("Edit") { model.editRule(rule) }
                    Button("Remove") { model.saveRules(model.rules.items.filter{$0.id != rule.id}) }
                }
            }
            Button("View beacon scan") { page = .report }
        }
    }
}
