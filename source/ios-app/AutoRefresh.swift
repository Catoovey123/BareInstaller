import Foundation
import BackgroundTasks

/// Automatic refresh. Honest iOS limits: BGAppRefreshTask timing is
/// entirely iOS's choice (often overnight on Wi-Fi + charger, sometimes
/// not at all), each run gets a short budget, and refresh still needs
/// Wi-Fi with Loopback on in WireGuard (this app answering it) unless
/// the pairing file connects without it. So this is best-effort —
/// the reliable paths are Refresh all in-app and the Shortcuts
/// "Refresh All Apps" action in a personal automation.
enum AutoRefresh {
    static let identifier = "com.caspar.bareinstaller.refresh"

    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier,
                                        using: nil) { task in
            guard let task = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false); return
            }
            schedule()
            let work = Task { @MainActor in
                do {
                    _ = try await SideloadedAppsManager.shared.refreshForShortcut()
                    task.setTaskCompleted(success: true)
                } catch {
                    task.setTaskCompleted(success: false)
                }
            }
            task.expirationHandler = { work.cancel() }
        }
    }

    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 6 * 3600)
        try? BGTaskScheduler.shared.submit(request)
    }
}
