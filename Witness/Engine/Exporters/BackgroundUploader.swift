import Foundation
import Security
import os

// MARK: - Server Upload Configuration & Status

/// User configuration for optional post-take background upload to a self-hosted HTTP receiver.
/// Disabled by default (empty `serverURL`); zero network activity occurs until configured.
struct ServerUploadConfig: Codable, Equatable, Sendable {
    var serverURL: String = ""
    var autoUpload: Bool = false
    /// Strict opt-in: deletes local `.witness` bundles ONLY after the server verifies every SHA-256
    /// in `manifest.sha256.json` and returns a matching `manifest_sha256`.
    var deleteAfterVerify: Bool = false
    /// Automatically uploads `Documents/log.txt` when a camera session error or take finalization occurs.
    var autoSendLogsOnError: Bool = true
    var allowCellular: Bool = false

    static let defaultsKey = "witness.serverUpload.config.v1"

    var normalizedBaseURL: URL? {
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withoutTrailing = trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
        guard let url = URL(string: withoutTrailing),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else {
            return nil
        }
        return url
    }

    var isConfigured: Bool { normalizedBaseURL != nil }

    static func load(from defaults: UserDefaults = .standard) -> ServerUploadConfig {
        guard let data = defaults.data(forKey: defaultsKey),
              let decoded = try? JSONDecoder().decode(ServerUploadConfig.self, from: data) else {
            return ServerUploadConfig()
        }
        return decoded
    }

    func save(to defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(self) {
            defaults.set(data, forKey: Self.defaultsKey)
        }
    }
}

struct ServerUploadSnapshot: Equatable, Sendable {
    var isConfigured: Bool = false
    var isUploading: Bool = false
    var isSyncedFromCloudKeychain: Bool = false
    var activeBundleName: String?
    var pendingCount: Int = 0
    var completedCount: Int = 0
    var progress: Double = 0
    var lastStatus: String?
    var lastError: String?
    var lastLogUploadAt: Date?
}

/// Synchronisable iCloud Keychain payload shared between macOS pairing tools and signed iOS builds.
struct ServerUploadCloudPairing: Codable, Equatable, Sendable {
    var serverURL: String
    var token: String
    var autoUpload: Bool
    var deleteAfterVerify: Bool
    var autoSendLogsOnError: Bool
    var allowCellular: Bool
    var updatedAt: Date?

    func asConfig() -> ServerUploadConfig {
        ServerUploadConfig(
            serverURL: serverURL,
            autoUpload: autoUpload,
            deleteAfterVerify: deleteAfterVerify,
            autoSendLogsOnError: autoSendLogsOnError,
            allowCellular: allowCellular
        )
    }
}

enum ServerUploadCloudKeychain {
    static let infoPlistGroupKey = "WitnessUploadKeychainGroup"
    static let account = "server-upload-config"

    static func defaultAccessGroup(bundle: Bundle = .main) -> String? {
        guard let raw = bundle.object(forInfoDictionaryKey: infoPlistGroupKey) as? String,
              !raw.isEmpty, !raw.contains("$(") else {
            return nil
        }
        return raw
    }

    private static func baseQuery(group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: group,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: true,
        ]
    }

    static func read(group: String? = defaultAccessGroup()) -> ServerUploadCloudPairing? {
        guard let group, !group.isEmpty else { return nil }
        var query = baseQuery(group: group)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound || status == errSecMissingEntitlement {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            AppLogger.warn("upload", "iCloud Keychain read failed (OSStatus \(status))")
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(ServerUploadCloudPairing.self, from: data)
    }

    @discardableResult
    static func write(_ pairing: ServerUploadCloudPairing, group: String? = defaultAccessGroup()) -> Bool {
        guard let group, !group.isEmpty else { return false }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(pairing) else { return false }
        let query = baseQuery(group: group)
        var add = query
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        add[kSecValueData as String] = data
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        if status == errSecMissingEntitlement {
            return false
        }
        if status != errSecSuccess {
            AppLogger.warn("upload", "iCloud Keychain write failed (OSStatus \(status))")
            return false
        }
        return true
    }

    static func delete(group: String? = defaultAccessGroup()) {
        guard let group, !group.isEmpty else { return }
        _ = SecItemDelete(baseQuery(group: group) as CFDictionary)
    }
}

// MARK: - Keychain Token Storage

enum ServerUploadKeychain {
    static let service = "anomaly.witness.server-upload"
    static let account = "bearer-token"

    static func loadToken(service: String = service, account: String = account) -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    @discardableResult
    static func saveToken(_ token: String, service: String = service, account: String = account) -> Bool {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(baseQuery as CFDictionary)
        guard !trimmed.isEmpty else { return true }
        var add = baseQuery
        add[kSecValueData as String] = Data(trimmed.utf8)
        // Accessible while screen is locked after first unlock so background URLSession wakes can auth.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
}

// MARK: - Background Uploader

/// Lock-safe, crash-safe post-take uploader implementing the generic 5-endpoint Witness HTTP protocol.
/// Uploads bounded chunks (16 MiB default) via a background `URLSession` (`nsurlsessiond`) so
/// in-flight transfers survive screen lock, app suspension, and system termination without duplicating
/// multi-GB files on low-storage devices.
final class BackgroundUploader: NSObject, @unchecked Sendable {
    static let shared = BackgroundUploader()
    static let defaultSessionIdentifier = "anomaly.witness.background-upload"
    static let defaultChunkBytes: Int = 64 * 1024 * 1024
    static let smallFileBatchThresholdBytes: Int64 = 2 * 1024 * 1024
    static let smallFileMaxConcurrency: Int = 6

    struct QueueEntry: Codable, Equatable, Sendable {
        var bundlePath: String
        var bundleID: String
        var bundleName: String
        var enqueuedAt: Date
        var attempts: Int = 0
    }

    struct HealthResponse: Decodable, Sendable {
        var ok: Bool
        var version: Int?
        var free_bytes: Int64?
    }

    struct VerifyResponse: Decodable, Sendable {
        var status: String
        var bundle_id: String?
        var bundle_name: String?
        var manifest_sha256: String?
        var files: Int?
        var total_bytes: Int64?
        var mismatched: [String]?
        var missing: [String]?
        var extra: [String]?
    }

    enum UploadError: LocalizedError, Sendable {
        case notConfigured
        case unauthorized
        case missingManifest
        case invalidResponse(String)
        case httpStatus(Int, String)
        case verificationMismatch(mismatched: [String], missing: [String], extra: [String])
        case manifestHashMismatch(local: String, server: String)

        var errorDescription: String? {
            switch self {
            case .notConfigured: return "Server upload URL is not configured."
            case .unauthorized: return "Server rejected the bearer token (401)."
            case .missingManifest: return "Bundle has no manifest.sha256.json."
            case .invalidResponse(let detail): return "Invalid server response: \(detail)"
            case .httpStatus(let code, let detail):
                return detail.isEmpty ? "Server returned HTTP \(code)." : "Server returned HTTP \(code): \(detail)"
            case .verificationMismatch(let m, let miss, let ex):
                return "Server verification failed (mismatched: \(m.count), missing: \(miss.count), extra: \(ex.count))."
            case .manifestHashMismatch:
                return "Server manifest hash did not match local manifest; kept local copy."
            }
        }
    }

    private struct InFlightTask {
        let tempFileURL: URL?
        let continuation: CheckedContinuation<(Int, [String: String], Data), Error>
        var responseData: Data = Data()
    }

    private struct State {
        var config: ServerUploadConfig
        var token: String
        var queue: [QueueEntry] = []
        var snapshot = ServerUploadSnapshot()
        var isPumping = false
        var backgroundCompletionHandler: (() -> Void)?
        var inFlight: [Int: InFlightTask] = [:]
        var lastAutoLogUploadAt: Date = .distantPast
        var activeBundlePath: String?
    }

    private let lock: OSAllocatedUnfairLock<State>
    private let defaults: UserDefaults
    private let documentsDirURL: URL?
    private let queueFileURL: URL
    private let stagingDirURL: URL
    private let chunkBytes: Int
    private let useBackgroundSession: Bool
    private let sessionIdentifier: String
    private let tokenLoader: @Sendable () -> String
    private let tokenSaver: @Sendable (String) -> Void
    private let cloudLoader: @Sendable () -> ServerUploadCloudPairing?
    private let cloudSaver: @Sendable (ServerUploadCloudPairing?) -> Void
    private let delegateQueue: OperationQueue
    private var uploadSession: URLSession!
    private let controlSession: URLSession

    private static let lastCloudSyncKey = "witness.serverUpload.lastCloudSync.v1"

    /// Called when upload snapshot changes (may be invoked on any thread).
    var onSnapshotChange: (@Sendable (ServerUploadSnapshot) -> Void)?
    /// Called after a verified bundle is safely deleted locally.
    var onBundleDeleted: (@Sendable (URL) -> Void)?
    /// Optional predicate returning `true` if a bundle path is currently active/recording and must not be uploaded or deleted.
    var isBundleActive: (@Sendable (URL) -> Bool)?

    init(
        defaults: UserDefaults = .standard,
        documentsDirectory: URL? = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first,
        queueDirectory: URL? = nil,
        stagingDirectory: URL? = nil,
        sessionIdentifier: String = BackgroundUploader.defaultSessionIdentifier,
        useBackgroundSession: Bool = true,
        chunkBytes: Int = BackgroundUploader.defaultChunkBytes,
        tokenLoader: (@Sendable () -> String)? = nil,
        tokenSaver: (@Sendable (String) -> Void)? = nil,
        cloudLoader: (@Sendable () -> ServerUploadCloudPairing?)? = nil,
        cloudSaver: (@Sendable (ServerUploadCloudPairing?) -> Void)? = nil
    ) {
        self.defaults = defaults
        self.documentsDirURL = documentsDirectory
        self.sessionIdentifier = sessionIdentifier
        self.useBackgroundSession = useBackgroundSession
        self.chunkBytes = max(4096, chunkBytes)
        self.tokenLoader = tokenLoader ?? { ServerUploadKeychain.loadToken() }
        self.tokenSaver = tokenSaver ?? { _ = ServerUploadKeychain.saveToken($0) }
        let defaultCloudLoader: @Sendable () -> ServerUploadCloudPairing? = useBackgroundSession
            ? { @Sendable in ServerUploadCloudKeychain.read() }
            : { @Sendable in nil }
        let defaultCloudSaver: @Sendable (ServerUploadCloudPairing?) -> Void = useBackgroundSession
            ? { @Sendable pairing in
                if let pairing {
                    _ = ServerUploadCloudKeychain.write(pairing)
                } else {
                    ServerUploadCloudKeychain.delete()
                }
            }
            : { @Sendable _ in }
        self.cloudLoader = cloudLoader ?? defaultCloudLoader
        self.cloudSaver = cloudSaver ?? defaultCloudSaver

        let appSupport = queueDirectory ?? (
            FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
        ).appending(path: "WitnessUpload")
        self.queueFileURL = appSupport.appending(path: "queue.json")
        self.stagingDirURL = stagingDirectory ?? FileManager.default.temporaryDirectory.appending(path: "witness-upload-chunks")

        let cfg = ServerUploadConfig.load(from: defaults)
        let tok = self.tokenLoader()
        let savedQueue = Self.loadQueue(from: self.queueFileURL)
        var initialSnap = ServerUploadSnapshot()
        initialSnap.isConfigured = cfg.isConfigured
        initialSnap.pendingCount = savedQueue.count

        self.lock = OSAllocatedUnfairLock(initialState: State(
            config: cfg,
            token: tok,
            queue: savedQueue,
            snapshot: initialSnap
        ))

        let opQueue = OperationQueue()
        opQueue.name = "anomaly.witness.background-upload"
        opQueue.maxConcurrentOperationCount = 1
        self.delegateQueue = opQueue

        let ctrlCfg = URLSessionConfiguration.ephemeral
        ctrlCfg.timeoutIntervalForRequest = 30
        ctrlCfg.timeoutIntervalForResource = 120
        ctrlCfg.waitsForConnectivity = false
        self.controlSession = URLSession(configuration: ctrlCfg)

        super.init()
        self.uploadSession = makeUploadSession(allowCellular: cfg.allowCellular)
        syncFromCloudKeychain()
    }

    private func makeUploadSession(allowCellular: Bool) -> URLSession {
        let cfg: URLSessionConfiguration
        if useBackgroundSession {
            cfg = URLSessionConfiguration.background(withIdentifier: sessionIdentifier)
            cfg.isDiscretionary = false
            cfg.sessionSendsLaunchEvents = true
        } else {
            cfg = URLSessionConfiguration.ephemeral
        }
        cfg.allowsCellularAccess = allowCellular
        cfg.allowsExpensiveNetworkAccess = allowCellular
        cfg.allowsConstrainedNetworkAccess = allowCellular
        cfg.timeoutIntervalForRequest = 60
        cfg.timeoutIntervalForResource = 60 * 60
        return URLSession(configuration: cfg, delegate: self, delegateQueue: delegateQueue)
    }

    // MARK: - Public API

    var config: ServerUploadConfig {
        lock.withLock { $0.config }
    }

    var token: String {
        lock.withLock { $0.token }
    }

    var snapshot: ServerUploadSnapshot {
        lock.withLock { $0.snapshot }
    }

    func updateConfig(_ newConfig: ServerUploadConfig, token newToken: String? = nil, syncToCloud: Bool = true) {
        newConfig.save(to: defaults)
        if let newToken {
            tokenSaver(newToken)
        }
        let (snap, effectiveToken) = lock.withLock { s -> (ServerUploadSnapshot, String) in
            s.config = newConfig
            if let newToken {
                s.token = newToken.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            s.snapshot.isConfigured = newConfig.isConfigured
            if !newConfig.isConfigured {
                s.snapshot.lastError = nil
                s.snapshot.lastStatus = nil
                s.snapshot.isSyncedFromCloudKeychain = false
            }
            return (s.snapshot, s.token)
        }
        if syncToCloud {
            if newConfig.isConfigured {
                let pairing = ServerUploadCloudPairing(
                    serverURL: newConfig.serverURL,
                    token: effectiveToken,
                    autoUpload: newConfig.autoUpload,
                    deleteAfterVerify: newConfig.deleteAfterVerify,
                    autoSendLogsOnError: newConfig.autoSendLogsOnError,
                    allowCellular: newConfig.allowCellular,
                    updatedAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
                )
                cloudSaver(pairing)
                Self.saveLastCloudSync(pairing, to: defaults)
            } else {
                cloudSaver(nil)
                defaults.removeObject(forKey: Self.lastCloudSyncKey)
            }
        }
        onSnapshotChange?(snap)
        if newConfig.isConfigured && newConfig.autoUpload {
            resumePendingIfConfigured()
        }
    }

    /// Reads any paired Server Upload settings from iCloud Keychain and applies them if new or updated.
    /// Returns `true` if local config was updated from iCloud Keychain.
    @discardableResult
    func syncFromCloudKeychain() -> Bool {
        guard let cloud = cloudLoader() else { return false }
        let cloudConfig = cloud.asConfig()
        guard cloudConfig.isConfigured else { return false }

        let lastSynced = Self.loadLastCloudSync(from: defaults)
        let currentLocal = lock.withLock { ($0.config, $0.token) }

        // Apply if never synced before, if local is unconfigured, or if the cloud item changed since last sync.
        let cloudChanged = (lastSynced != cloud)
        guard !currentLocal.0.isConfigured || cloudChanged else {
            let changedFlag = lock.withLock { s -> Bool in
                guard !s.snapshot.isSyncedFromCloudKeychain else { return false }
                s.snapshot.isSyncedFromCloudKeychain = true
                return true
            }
            if changedFlag { publishSnapshot() }
            return false
        }

        cloudConfig.save(to: defaults)
        tokenSaver(cloud.token)
        Self.saveLastCloudSync(cloud, to: defaults)

        let snap = lock.withLock { s -> ServerUploadSnapshot in
            s.config = cloudConfig
            s.token = cloud.token.trimmingCharacters(in: .whitespacesAndNewlines)
            s.snapshot.isConfigured = true
            s.snapshot.isSyncedFromCloudKeychain = true
            if s.snapshot.lastStatus == nil {
                s.snapshot.lastStatus = "Synced via iCloud Keychain"
            }
            return s.snapshot
        }
        AppLogger.info("upload", "synced server upload config from iCloud Keychain (autoUpload=\(cloudConfig.autoUpload), deleteAfterVerify=\(cloudConfig.deleteAfterVerify))")
        onSnapshotChange?(snap)
        return true
    }

    private static func loadLastCloudSync(from defaults: UserDefaults) -> ServerUploadCloudPairing? {
        guard let data = defaults.data(forKey: lastCloudSyncKey) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(ServerUploadCloudPairing.self, from: data)
    }

    private static func saveLastCloudSync(_ pairing: ServerUploadCloudPairing, to defaults: UserDefaults) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(pairing) {
            defaults.set(data, forKey: lastCloudSyncKey)
        }
    }

    func handleBackgroundEvents(identifier: String, completionHandler: @escaping () -> Void) {
        guard identifier == sessionIdentifier else {
            completionHandler()
            return
        }
        lock.withLock { s in
            s.backgroundCompletionHandler = completionHandler
        }
        resumePendingIfConfigured()
    }

    /// Tests connectivity and bearer auth against `GET /v1/health`. Returns server free bytes if reported.
    func testConnection(config overrideConfig: ServerUploadConfig? = nil, token overrideToken: String? = nil) async -> Result<Int64?, Error> {
        let (cfg, tok) = lock.withLock { ($0.config, $0.token) }
        let effectiveCfg = overrideConfig ?? cfg
        let effectiveTok = (overrideToken ?? tok).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let base = effectiveCfg.normalizedBaseURL else {
            return .failure(UploadError.notConfigured)
        }
        var req = URLRequest(url: base.appending(path: "v1/health"))
        req.httpMethod = "GET"
        req.timeoutInterval = 15
        applyAuth(&req, token: effectiveTok)
        do {
            let (data, resp) = try await controlSession.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                return .failure(UploadError.invalidResponse("non-HTTP response"))
            }
            if http.statusCode == 401 || http.statusCode == 403 {
                return .failure(UploadError.unauthorized)
            }
            guard (200...299).contains(http.statusCode) else {
                return .failure(UploadError.httpStatus(http.statusCode, Self.snippet(data)))
            }
            let decoded = try JSONDecoder().decode(HealthResponse.self, from: data)
            guard decoded.ok else {
                return .failure(UploadError.invalidResponse("ok=false"))
            }
            return .success(decoded.free_bytes)
        } catch {
            return .failure(error)
        }
    }

    /// Enqueues a finalized `.witness` bundle if Server Upload is configured and `autoUpload` is enabled (or `force == true`).
    func enqueueBundle(at bundleURL: URL, force: Bool = false) {
        let stdURL = bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        let path = stdURL.path
        let name = stdURL.lastPathComponent
        let bundleID = Self.resolveBundleID(at: stdURL)

        let shouldStart: Bool = lock.withLock { s in
            guard s.config.isConfigured, (force || s.config.autoUpload) else { return false }
            if !s.queue.contains(where: { $0.bundlePath == path }) {
                s.queue.append(QueueEntry(
                    bundlePath: path,
                    bundleID: bundleID,
                    bundleName: name,
                    enqueuedAt: Date()
                ))
                Self.saveQueue(s.queue, to: queueFileURL)
            }
            s.snapshot.pendingCount = s.queue.count
            return !s.isPumping
        }
        publishSnapshot()
        if shouldStart {
            startPump()
        }
    }

    /// Enqueues all un-uploaded bundles found in `roots` (manual "Upload Pending Now" button).
    func enqueueAll(in roots: [URL]) {
        let fm = FileManager.default
        var found: [URL] = []
        for root in roots {
            guard let items = try? fm.contentsOfDirectory(
                at: root,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else { continue }
            for url in items where url.pathExtension.lowercased() == "witness" {
                guard (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true else { continue }
                if isBundleActive?(url) == true { continue }
                found.append(url)
            }
        }
        found.sort { $0.lastPathComponent < $1.lastPathComponent }
        for url in found {
            enqueueBundle(at: url, force: true)
        }
        resumePendingIfConfigured()
    }

    func resumePendingIfConfigured() {
        syncFromCloudKeychain()
        let shouldStart = lock.withLock { s -> Bool in
            guard s.config.isConfigured, !s.queue.isEmpty, !s.isPumping else { return false }
            return true
        }
        if shouldStart {
            startPump()
        }
    }

    /// Uploads a snapshot of `Documents/log.txt` to `PUT /v1/logs/{device_id}/log.txt`.
    /// When `force == false`, debounced to at most once every 15 seconds and only runs when configured + `autoSendLogsOnError`.
    @discardableResult
    func uploadDebugLog(reason: String, logURL: URL? = nil, force: Bool = false) async -> Result<Void, Error> {
        let now = Date()
        let (cfg, tok, allowed) = lock.withLock { s -> (ServerUploadConfig, String, Bool) in
            guard s.config.isConfigured else { return (s.config, s.token, false) }
            if !force {
                guard s.config.autoSendLogsOnError else { return (s.config, s.token, false) }
                guard now.timeIntervalSince(s.lastAutoLogUploadAt) >= 15.0 else { return (s.config, s.token, false) }
                s.lastAutoLogUploadAt = now
            }
            return (s.config, s.token, true)
        }
        guard allowed, let base = cfg.normalizedBaseURL else {
            return force ? .failure(UploadError.notConfigured) : .success(())
        }

        await AppLogger.shared.flush()
        let sourceURL = logURL ?? AppLogger.shared.logURL
        guard FileManager.default.fileExists(atPath: sourceURL.path),
              let data = try? Data(contentsOf: sourceURL),
              !data.isEmpty else {
            return .success(())
        }

        let maxBytes = 4 * 1024 * 1024
        let payload: Data = data.count > maxBytes ? Data(data.suffix(maxBytes)) : data
        let deviceID = Self.deviceIdentifier()
        let url = base.appending(path: "v1/logs/\(deviceID)/log.txt")

        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue("text/plain; charset=utf-8", forHTTPHeaderField: "Content-Type")
        req.setValue(Self.sanitizeHeaderValue(reason), forHTTPHeaderField: "X-Witness-Reason")
        req.setValue(Self.sanitizeHeaderValue(Self.deviceModelLabel()), forHTTPHeaderField: "X-Witness-Device")
        applyAuth(&req, token: tok)

        do {
            let tempFile = try writeStagingFile(data: payload, subdir: "logs")
            let (status, _, body) = try await performBackgroundUpload(request: req, fileURL: tempFile)
            if status == 401 || status == 403 {
                return .failure(UploadError.unauthorized)
            }
            guard (200...299).contains(status) else {
                return .failure(UploadError.httpStatus(status, Self.snippet(body)))
            }
            lock.withLock { $0.snapshot.lastLogUploadAt = Date() }
            publishSnapshot()
            AppLogger.info("upload", "uploaded debug log (\(payload.count) B, reason=\(reason))")
            return .success(())
        } catch {
            AppLogger.warn("upload", "debug log upload failed (\(reason)): \(error.localizedDescription)")
            return .failure(error)
        }
    }

    // MARK: - Pump & Upload State Machine

    private func startPump() {
        let started = lock.withLock { s -> Bool in
            guard !s.isPumping else { return false }
            s.isPumping = true
            return true
        }
        guard started else { return }

        Task.detached(priority: .utility) { [weak self] in
            await self?.pumpLoop()
        }
    }

    private func pumpLoop() async {
        defer {
            lock.withLock { s in
                s.isPumping = false
                s.snapshot.isUploading = false
                s.snapshot.activeBundleName = nil
                s.snapshot.pendingCount = s.queue.count
            }
            publishSnapshot()
        }

        while true {
            let next: (entry: QueueEntry, cfg: ServerUploadConfig, tok: String)? = lock.withLock { s in
                guard s.config.isConfigured, let first = s.queue.first else { return nil }
                s.snapshot.isUploading = true
                s.snapshot.activeBundleName = first.bundleName
                s.snapshot.pendingCount = s.queue.count
                s.snapshot.progress = 0
                return (first, s.config, s.token)
            }
            guard let next else { break }
            publishSnapshot()

            guard let bundleURL = resolveLocalBundleURL(for: next.entry) else {
                removeEntry(bundlePath: next.entry.bundlePath)
                continue
            }
            let resolvedEntry: QueueEntry
            if next.entry.bundlePath != bundleURL.path {
                var relocated = next.entry
                relocated.bundlePath = bundleURL.path
                updateEntryPath(oldPath: next.entry.bundlePath, newPath: bundleURL.path)
                resolvedEntry = relocated
            } else {
                resolvedEntry = next.entry
            }
            if isBundleActive?(bundleURL) == true {
                // Skip active bundle for now; it will be re-enqueued on finalize.
                removeEntry(bundlePath: resolvedEntry.bundlePath)
                continue
            }

            do {
                try await uploadSingleBundle(entry: resolvedEntry, config: next.cfg, token: next.tok)
                lock.withLock { s in
                    s.queue.removeAll { $0.bundlePath == resolvedEntry.bundlePath || $0.bundleID == resolvedEntry.bundleID }
                    Self.saveQueue(s.queue, to: queueFileURL)
                    s.snapshot.completedCount += 1
                    s.snapshot.pendingCount = s.queue.count
                    s.snapshot.progress = 1.0
                    s.snapshot.lastError = nil
                    s.snapshot.lastStatus = "Verified \(resolvedEntry.bundleName)"
                }
                publishSnapshot()
            } catch {
                AppLogger.error("upload", "bundle \(resolvedEntry.bundleName) upload failed: \(error.localizedDescription)")
                let shouldBreak = lock.withLock { s -> Bool in
                    if let idx = s.queue.firstIndex(where: { $0.bundlePath == resolvedEntry.bundlePath }) {
                        s.queue[idx].attempts += 1
                        Self.saveQueue(s.queue, to: queueFileURL)
                    }
                    s.snapshot.lastError = error.localizedDescription
                    s.snapshot.lastStatus = "Retrying \(resolvedEntry.bundleName)"
                    return true
                }
                publishSnapshot()
                if shouldBreak { break }
            }
        }
    }

    /// Resolves a queued bundle path cleanly even if an iOS app reinstall changed the sandbox container UUID.
    func resolveLocalBundleURL(for entry: QueueEntry) -> URL? {
        let direct = URL(fileURLWithPath: entry.bundlePath)
        if FileManager.default.fileExists(atPath: direct.path) {
            return direct
        }
        if let docs = documentsDirURL, !entry.bundleName.isEmpty {
            let relocated = docs.appending(path: entry.bundleName)
            if FileManager.default.fileExists(atPath: relocated.path) {
                AppLogger.info("upload", "relocated queued bundle \(entry.bundleName) across app container change")
                return relocated
            }
        }
        return nil
    }

    private func updateEntryPath(oldPath: String, newPath: String) {
        lock.withLock { s in
            for idx in s.queue.indices where s.queue[idx].bundlePath == oldPath {
                s.queue[idx].bundlePath = newPath
            }
            Self.saveQueue(s.queue, to: queueFileURL)
        }
    }

    private func removeEntry(bundlePath: String) {
        lock.withLock { s in
            s.queue.removeAll { $0.bundlePath == bundlePath }
            Self.saveQueue(s.queue, to: queueFileURL)
            s.snapshot.pendingCount = s.queue.count
        }
        publishSnapshot()
    }

    /// Uploads a single `.witness` bundle with full resume and server-side SHA-256 verification.
    /// Exposed internally for deterministic testing.
    func uploadSingleBundle(entry: QueueEntry, config: ServerUploadConfig, token: String) async throws {
        guard let baseURL = config.normalizedBaseURL else { throw UploadError.notConfigured }
        let bundleURL = URL(fileURLWithPath: entry.bundlePath)

        // Ensure manifest exists (recovered bundles have their stale manifest removed by TakeRecovery).
        let manifestURL = bundleURL.appending(path: ManifestEngine.filename)
        if !FileManager.default.fileExists(atPath: manifestURL.path) {
            let gen = await ManifestEngine.generate(for: bundleURL)
            guard gen.state == .valid else { throw UploadError.missingManifest }
        }
        guard let manifestDoc = SafeJSON.readDecodable(ManifestEngine.Document.self, from: manifestURL) else {
            throw UploadError.missingManifest
        }

        let totalBytes = max(Int64(1), manifestDoc.total_bytes)
        let uploadedBox = OSAllocatedUnfairLock<Int64>(initialState: 0)
        let advanceProgress: @Sendable (Int64) -> Void = { [weak self] delta in
            guard delta > 0, let self else { return }
            let nowUploaded = uploadedBox.withLock { v -> Int64 in
                v += delta
                return v
            }
            let frac = min(0.98, Double(nowUploaded) / Double(totalBytes))
            self.lock.withLock { $0.snapshot.progress = frac }
            self.publishSnapshot()
        }

        let orderedEntries = manifestDoc.files
        for attempt in 0..<3 {
            uploadedBox.withLock { $0 = 0 }

            // Separate small metadata files from large media/depth payloads so small files batch
            // concurrently in fewer iOS background URLSession wakeups.
            var smallFiles: [(relPath: String, url: URL, size: Int64)] = []
            var largeFiles: [(relPath: String, url: URL, size: Int64)] = []
            for fileEntry in orderedEntries {
                let fileURL = bundleURL.appending(path: fileEntry.path)
                guard FileManager.default.fileExists(atPath: fileURL.path) else {
                    throw UploadError.invalidResponse("missing local file \(fileEntry.path)")
                }
                let actualSize = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? NSNumber)?.int64Value ?? fileEntry.bytes
                if actualSize <= Self.smallFileBatchThresholdBytes {
                    smallFiles.append((fileEntry.path, fileURL, actualSize))
                } else {
                    largeFiles.append((fileEntry.path, fileURL, actualSize))
                }
            }

            if !smallFiles.isEmpty {
                try await withThrowingTaskGroup(of: Void.self) { group in
                    var idx = 0
                    let limit = min(Self.smallFileMaxConcurrency, smallFiles.count)
                    while idx < limit {
                        let item = smallFiles[idx]
                        idx += 1
                        group.addTask {
                            try await self.uploadFileResumable(
                                baseURL: baseURL,
                                token: token,
                                bundleID: entry.bundleID,
                                relPath: item.relPath,
                                fileURL: item.url,
                                fileSize: item.size,
                                onBytesAdvanced: advanceProgress
                            )
                        }
                    }
                    while try await group.next() != nil {
                        if idx < smallFiles.count {
                            let item = smallFiles[idx]
                            idx += 1
                            group.addTask {
                                try await self.uploadFileResumable(
                                    baseURL: baseURL,
                                    token: token,
                                    bundleID: entry.bundleID,
                                    relPath: item.relPath,
                                    fileURL: item.url,
                                    fileSize: item.size,
                                    onBytesAdvanced: advanceProgress
                                )
                            }
                        }
                    }
                }
            }

            for item in largeFiles {
                try await uploadFileResumable(
                    baseURL: baseURL,
                    token: token,
                    bundleID: entry.bundleID,
                    relPath: item.relPath,
                    fileURL: item.url,
                    fileSize: item.size,
                    onBytesAdvanced: advanceProgress
                )
            }

            // Upload manifest.sha256.json LAST so server never sees a manifest before its payloads.
            let manifestSize = (try? FileManager.default.attributesOfItem(atPath: manifestURL.path)[.size] as? NSNumber)?.int64Value ?? 0
            try await uploadFileResumable(
                baseURL: baseURL,
                token: token,
                bundleID: entry.bundleID,
                relPath: ManifestEngine.filename,
                fileURL: manifestURL,
                fileSize: manifestSize,
                onBytesAdvanced: { _ in }
            )

            // Ask server to verify every SHA-256 and atomically commit the bundle.
            let verify = try await verifyBundleOnServer(
                baseURL: baseURL,
                token: token,
                bundleID: entry.bundleID,
                bundleName: entry.bundleName
            )

            if verify.status == "verified" || verify.status == "replicated" {
                AppLogger.info("upload", "verified \(entry.bundleName) on server (\(verify.files ?? manifestDoc.files.count) files)")
                try await maybeDeleteLocalBundle(
                    bundleURL: bundleURL,
                    manifestURL: manifestURL,
                    serverManifestSHA256: verify.manifest_sha256,
                    config: config
                )
                return
            }

            // Handle 422 mismatch by deleting only the bad/missing remote files and retrying.
            let mismatched = verify.mismatched ?? []
            let missing = verify.missing ?? []
            let extra = verify.extra ?? []
            guard attempt < 2, (!mismatched.isEmpty || !missing.isEmpty) else {
                throw UploadError.verificationMismatch(mismatched: mismatched, missing: missing, extra: extra)
            }
            AppLogger.warn("upload", "verify mismatch for \(entry.bundleName) (attempt \(attempt + 1)); resetting \(mismatched.count) file(s)")
            for badPath in mismatched + [ManifestEngine.filename] {
                try? await deleteRemoteFile(baseURL: baseURL, token: token, bundleID: entry.bundleID, relPath: badPath)
            }
        }
    }

    private func uploadFileResumable(
        baseURL: URL,
        token: String,
        bundleID: String,
        relPath: String,
        fileURL: URL,
        fileSize: Int64,
        onBytesAdvanced: @Sendable (Int64) -> Void
    ) async throws {
        var offset = try await headRemoteOffset(baseURL: baseURL, token: token, bundleID: bundleID, relPath: relPath)
        if offset > fileSize {
            try await deleteRemoteFile(baseURL: baseURL, token: token, bundleID: bundleID, relPath: relPath)
            offset = 0
        }
        if offset > 0 {
            onBytesAdvanced(min(offset, fileSize))
        }
        if fileSize == 0 && offset == 0 {
            // Ensure 0-byte files exist on the server.
            let emptyFile = try writeStagingFile(data: Data(), subdir: bundleID)
            let req = makePatchRequest(baseURL: baseURL, token: token, bundleID: bundleID, relPath: relPath, offset: 0, length: 0)
            let (status, _, body) = try await performBackgroundUpload(request: req, fileURL: emptyFile, deleteFileAfter: true)
            if status == 401 || status == 403 { throw UploadError.unauthorized }
            guard (200...299).contains(status) else {
                throw UploadError.httpStatus(status, Self.snippet(body))
            }
            return
        }

        var conflictRetries = 0
        while offset < fileSize {
            let remaining = fileSize - offset
            let len = Int(min(Int64(chunkBytes), remaining))
            let sendDirect = (offset == 0 && Int64(len) == fileSize)
            let uploadURL: URL
            if sendDirect {
                uploadURL = fileURL
            } else {
                uploadURL = try extractChunkFile(from: fileURL, offset: offset, length: len, subdir: bundleID)
            }
            let req = makePatchRequest(baseURL: baseURL, token: token, bundleID: bundleID, relPath: relPath, offset: offset, length: len)
            let (status, headers, body) = try await performBackgroundUpload(request: req, fileURL: uploadURL, deleteFileAfter: !sendDirect)

            if status == 401 || status == 403 {
                throw UploadError.unauthorized
            }
            if status == 409 {
                conflictRetries += 1
                guard conflictRetries <= 5 else {
                    throw UploadError.httpStatus(409, "Repeated offset conflict for \(relPath)")
                }
                if let serverOffStr = headers["upload-offset"], let serverOff = Int64(serverOffStr), serverOff >= 0 {
                    let prev = offset
                    offset = serverOff
                    if offset > prev { onBytesAdvanced(min(offset, fileSize) - prev) }
                } else {
                    offset = try await headRemoteOffset(baseURL: baseURL, token: token, bundleID: bundleID, relPath: relPath)
                }
                continue
            }
            guard (200...299).contains(status) else {
                throw UploadError.httpStatus(status, Self.snippet(body))
            }
            let expectedNext = offset + Int64(len)
            if let serverOffStr = headers["upload-offset"], let serverOff = Int64(serverOffStr) {
                offset = serverOff
            } else {
                offset = expectedNext
            }
            onBytesAdvanced(Int64(len))
        }
    }

    private func headRemoteOffset(baseURL: URL, token: String, bundleID: String, relPath: String) async throws -> Int64 {
        let url = fileEndpointURL(baseURL: baseURL, bundleID: bundleID, relPath: relPath)
        var req = URLRequest(url: url)
        req.httpMethod = "HEAD"
        req.timeoutInterval = 30
        applyAuth(&req, token: token)
        let (_, resp) = try await controlSession.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw UploadError.invalidResponse("non-HTTP HEAD response")
        }
        if http.statusCode == 401 || http.statusCode == 403 { throw UploadError.unauthorized }
        if http.statusCode == 404 { return 0 }
        guard (200...299).contains(http.statusCode) else {
            throw UploadError.httpStatus(http.statusCode, "HEAD \(relPath)")
        }
        let val = http.value(forHTTPHeaderField: "Upload-Offset") ?? "0"
        return max(0, Int64(val) ?? 0)
    }

    private func deleteRemoteFile(baseURL: URL, token: String, bundleID: String, relPath: String) async throws {
        let url = fileEndpointURL(baseURL: baseURL, bundleID: bundleID, relPath: relPath)
        var req = URLRequest(url: url)
        req.httpMethod = "DELETE"
        req.timeoutInterval = 30
        applyAuth(&req, token: token)
        let (_, resp) = try await controlSession.data(for: req)
        guard let http = resp as? HTTPURLResponse else { return }
        if http.statusCode == 401 || http.statusCode == 403 { throw UploadError.unauthorized }
    }

    private func verifyBundleOnServer(baseURL: URL, token: String, bundleID: String, bundleName: String) async throws -> VerifyResponse {
        let url = baseURL.appending(path: "v1/bundles/\(bundleID)/verify")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 180
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        applyAuth(&req, token: token)
        req.httpBody = try JSONSerialization.data(withJSONObject: ["bundle_name": bundleName])

        let (data, resp) = try await controlSession.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw UploadError.invalidResponse("non-HTTP verify response")
        }
        if http.statusCode == 401 || http.statusCode == 403 { throw UploadError.unauthorized }
        if http.statusCode == 422 {
            if let decoded = try? JSONDecoder().decode(VerifyResponse.self, from: data) {
                return decoded
            }
            throw UploadError.verificationMismatch(mismatched: [], missing: [], extra: [])
        }
        guard (200...299).contains(http.statusCode) else {
            throw UploadError.httpStatus(http.statusCode, Self.snippet(data))
        }
        return try JSONDecoder().decode(VerifyResponse.self, from: data)
    }

    /// Strict deletion gate: deletes the local bundle ONLY when ALL safety invariants hold.
    private func maybeDeleteLocalBundle(
        bundleURL: URL,
        manifestURL: URL,
        serverManifestSHA256: String?,
        config: ServerUploadConfig
    ) async throws {
        // Re-read latest config so toggling deleteAfterVerify OFF mid-upload is respected immediately.
        let latestDeleteFlag = lock.withLock { $0.config.deleteAfterVerify }
        guard config.deleteAfterVerify && latestDeleteFlag else { return }
        guard isBundleActive?(bundleURL) != true else { return }
        guard let serverHex = serverManifestSHA256?.lowercased(), serverHex.count == 64 else {
            throw UploadError.manifestHashMismatch(local: "", server: serverManifestSHA256 ?? "")
        }
        let (localHex, _) = try ManifestEngine.hashFile(at: manifestURL)
        guard localHex.lowercased() == serverHex else {
            AppLogger.error("upload", "refusing to delete \(bundleURL.lastPathComponent): local manifest \(localHex) != server \(serverHex)")
            throw UploadError.manifestHashMismatch(local: localHex, server: serverHex)
        }
        try FileManager.default.removeItem(at: bundleURL)
        AppLogger.info("upload", "deleted local bundle \(bundleURL.lastPathComponent) after server SHA-256 verification")
        onBundleDeleted?(bundleURL)
    }

    // MARK: - Background URLSession Execution

    private func performBackgroundUpload(request: URLRequest, fileURL: URL, deleteFileAfter: Bool = true) async throws -> (Int, [String: String], Data) {
        try await withCheckedThrowingContinuation { cont in
            let task = uploadSession.uploadTask(with: request, fromFile: fileURL)
            lock.withLock { s in
                s.inFlight[task.taskIdentifier] = InFlightTask(tempFileURL: deleteFileAfter ? fileURL : nil, continuation: cont)
            }
            task.resume()
        }
    }

    private func makePatchRequest(
        baseURL: URL,
        token: String,
        bundleID: String,
        relPath: String,
        offset: Int64,
        length: Int
    ) -> URLRequest {
        let url = fileEndpointURL(baseURL: baseURL, bundleID: bundleID, relPath: relPath)
        var req = URLRequest(url: url)
        req.httpMethod = "PATCH"
        req.setValue("\(offset)", forHTTPHeaderField: "Upload-Offset")
        req.setValue("application/offset+octet-stream", forHTTPHeaderField: "Content-Type")
        req.setValue("\(length)", forHTTPHeaderField: "Content-Length")
        applyAuth(&req, token: token)
        return req
    }

    private func fileEndpointURL(baseURL: URL, bundleID: String, relPath: String) -> URL {
        var u = baseURL.appending(path: "v1/bundles/\(bundleID)/files")
        for component in relPath.split(separator: "/") {
            u.append(component: String(component))
        }
        return u
    }

    private func applyAuth(_ request: inout URLRequest, token: String) {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            request.setValue("Bearer \(trimmed)", forHTTPHeaderField: "Authorization")
        }
    }

    // MARK: - Chunk Staging Helpers

    private func extractChunkFile(from sourceURL: URL, offset: Int64, length: Int, subdir: String) throws -> URL {
        let handle = try FileHandle(forReadingFrom: sourceURL)
        defer { try? handle.close() }
        try handle.seek(toOffset: UInt64(offset))
        let data = try handle.read(upToCount: length) ?? Data()
        return try writeStagingFile(data: data, subdir: subdir)
    }

    private func writeStagingFile(data: Data, subdir: String) throws -> URL {
        let dir = stagingDirURL.appending(path: subdir)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let target = dir.appending(path: "\(UUID().uuidString).chunk")
        try data.write(to: target, options: .atomic)
        return target
    }

    // MARK: - Persistence & Identifiers

    private func publishSnapshot() {
        let snap = lock.withLock { $0.snapshot }
        onSnapshotChange?(snap)
    }

    private static func loadQueue(from url: URL) -> [QueueEntry] {
        guard let data = try? Data(contentsOf: url),
              let entries = try? JSONDecoder().decode([QueueEntry].self, from: data) else {
            return []
        }
        return entries
    }

    private static func saveQueue(_ entries: [QueueEntry], to url: URL) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(entries) {
            try? data.write(to: url, options: .atomic)
        }
    }

    static func resolveBundleID(at bundleURL: URL) -> String {
        if let info = SafeJSON.readDictionary(from: bundleURL.appending(path: "info.json")),
           let raw = info["bundle_id"] as? String {
            let cleaned = sanitizeIdentifier(raw)
            if !cleaned.isEmpty { return cleaned }
        }
        // Deterministic fallback derived from folder name so retries always map to the same server ID.
        let name = bundleURL.lastPathComponent
        let cleaned = sanitizeIdentifier(name.replacingOccurrences(of: " ", with: "_"))
        return cleaned.isEmpty ? UUID().uuidString : String(cleaned.prefix(96))
    }

    static func sanitizeIdentifier(_ raw: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        let filtered = raw.unicodeScalars.filter { allowed.contains($0) }
        return String(String.UnicodeScalarView(filtered).prefix(120))
    }

    private static func sanitizeHeaderValue(_ raw: String) -> String {
        raw.replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func deviceIdentifier() -> String {
        let key = "witness.serverUpload.deviceID.v1"
        if let existing = UserDefaults.standard.string(forKey: key), !existing.isEmpty {
            return sanitizeIdentifier(existing)
        }
        let fresh = sanitizeIdentifier(UUID().uuidString)
        UserDefaults.standard.set(fresh, forKey: key)
        return fresh
    }

    private static func deviceModelLabel() -> String {
        var sys = utsname()
        uname(&sys)
        let machine = withUnsafePointer(to: &sys.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) { String(cString: $0) }
        }
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(machine)/iOS-\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }

    private static func snippet(_ data: Data) -> String {
        String(decoding: data.prefix(240), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - URLSessionDataDelegate & URLSessionDelegate

extension BackgroundUploader: URLSessionDataDelegate {
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.withLock { s in
            s.inFlight[dataTask.taskIdentifier]?.responseData.append(data)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let record = lock.withLock { s -> InFlightTask? in
            s.inFlight.removeValue(forKey: task.taskIdentifier)
        }
        if let temp = record?.tempFileURL {
            try? FileManager.default.removeItem(at: temp)
        }
        guard let record else { return }
        if let error {
            record.continuation.resume(throwing: error)
            return
        }
        guard let http = task.response as? HTTPURLResponse else {
            record.continuation.resume(throwing: UploadError.invalidResponse("missing HTTP response"))
            return
        }
        var headers: [String: String] = [:]
        for (k, v) in http.allHeaderFields {
            headers[String(describing: k).lowercased()] = String(describing: v)
        }
        record.continuation.resume(returning: (http.statusCode, headers, record.responseData))
    }

    func urlSessionDidFinishEvents(forBackgroundURLSession session: URLSession) {
        let handler = lock.withLock { s -> (() -> Void)? in
            let h = s.backgroundCompletionHandler
            s.backgroundCompletionHandler = nil
            return h
        }
        if let handler {
            DispatchQueue.main.async {
                handler()
            }
        }
    }
}
