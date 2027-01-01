import SwiftUI
import CryptoKit

struct Release: Decodable {
    struct Asset: Decodable { let name:String; let digest:String? }
    let tag_name:String
    let body:String?
    let assets:[Asset]
    static let repo = "deliciousllc/ai-privacy-watch"
    static let site = "https://github.com/" + repo + "/releases"
    #if BUNDLED
    static let filename = "AI-Privacy-Watch-Apple-Silicon.zip"
    #else
    static let filename = "AI-Privacy-Watch-source.zip"
    #endif
    func isNewer(than installed:String) throws -> Bool {
        guard tag_name.range(of:#"^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$"#,options:.regularExpression) != nil
        else { throw URLError(.cannotParseResponse) }
        let numbers = installed.split(separator:".").compactMap { Int($0) }
        let latest = tag_name.dropFirst().split(separator:".").compactMap { Int($0) }
        return Array((numbers + [0,0]).prefix(3)).lexicographicallyPrecedes(latest)
    }
    func verify(_ data:Data) throws {
        let actual = "sha256:" + SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined()
        guard assets.first(where:{$0.name == Self.filename})?.digest == actual else {
            throw URLError(.cannotDecodeContentData)
        }
    }
    static func fetch(_ session:URLSession) async throws -> Release {
        let url = URL(string:"https://api.github.com/repos/" + repo + "/releases/latest")!
        let (data,response) = try await session.data(from:url)
        guard (response as? HTTPURLResponse)?.statusCode == 200, response.url == url else {
            throw URLError(.badServerResponse)
        }
        return try JSONDecoder().decode(Self.self,from:data)
    }
}

extension Monitor {
    func checkUpdates() {
        guard !checking else { return }
        checking = true
        Task {
            let config = URLSessionConfiguration.ephemeral
            config.httpShouldSetCookies = false
            config.urlCredentialStorage = nil
            config.timeoutIntervalForRequest = 30
            let session = URLSession(configuration:config)
            defer { session.invalidateAndCancel(); checking = false }
            let alert = NSAlert()
            do {
                let release = try await Release.fetch(session)
                let current = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4"
                guard try release.isNewer(than:current) else {
                    alert.messageText = "AI Privacy Watch \(current) is up to date"
                    alert.informativeText = "Latest stable GitHub release • \(release.tag_name)"
                    alert.runModal()
                    return
                }
                alert.messageText = "AI Privacy Watch \(release.tag_name) is available"
                alert.informativeText = "Installed version \(current)\n\n" + String((release.body ?? "").prefix(900)) +
                    "\n\nDownload \(Release.filename) to Downloads? Watch verifies the GitHub checksum. Installation is manual."
                alert.addButton(withTitle:"Later")
                alert.addButton(withTitle:"Download update")
                alert.addButton(withTitle:"Release notes")
                let choice = alert.runModal()
                if choice == .alertThirdButtonReturn {
                    NSWorkspace.shared.open(URL(string:Release.site + "/tag/" + release.tag_name)!)
                    return
                }
                guard choice == .alertSecondButtonReturn else { return }
                let url = URL(string:Release.site + "/download/" + release.tag_name + "/" + Release.filename)!
                let (temp,response) = try await session.download(from:url)
                guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
                try release.verify(Data(contentsOf:temp))
                let downloads = try FileManager.default.url(for:.downloadsDirectory,in:.userDomainMask,appropriateFor:nil,create:true)
                let archive = downloads.appendingPathComponent(Release.filename.replacingOccurrences(of:".zip",with:"-" + release.tag_name + ".zip"))
                let quarantine: [String:Any] = [kLSQuarantineTypeKey as String:kLSQuarantineTypeWebDownload,
                                                kLSQuarantineDataURLKey as String:url,
                                                kLSQuarantineAgentNameKey as String:"AI Privacy Watch"]
                try (temp as NSURL).setResourceValue(quarantine,forKey:.quarantinePropertiesKey)
                try FileManager.default.moveItem(at:temp,to:archive)
                NSWorkspace.shared.activateFileViewerSelecting([archive])
                let done = NSAlert()
                done.messageText = "Download verified"
                #if BUNDLED
                done.informativeText = "Quit Watch, unzip the download and replace the app in its current folder. Reopen it to keep your settings. Keep Gatekeeper enabled."
                #else
                done.informativeText = "Unzip the source and follow the installation steps in the README."
                #endif
                done.runModal()
            } catch {
                let problem = NSAlert()
                problem.messageText = "Couldn’t complete the update"
                problem.informativeText = error.localizedDescription + "\nYour installed app is unchanged."
                problem.addButton(withTitle:"Close")
                problem.addButton(withTitle:"View releases")
                if problem.runModal() == .alertSecondButtonReturn {
                    NSWorkspace.shared.open(URL(string:Release.site + "/latest")!)
                }
            }
        }
    }
}
