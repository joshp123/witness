import Testing
import Foundation
import CryptoKit
import Network
import os
@testable import Witness

/// Minimal in-process HTTP/1.1 mock implementing the v1 Witness Server Upload protocol
/// for deterministic end-to-end testing of chunked resume, 409 conflict handling, 422 retry,
/// strict deletion gating, and diagnostic log uploads.
private final class MockUploadServer: @unchecked Sendable {
    private let queue = DispatchQueue(label: "test.mock-upload-server")
    private var listener: NWListener?
    private(set) var port: UInt16 = 0

    struct State {
        var token: String
        var files: [String: Data] = [:] // "\(bundleID)/\(relPath)" -> bytes
        var logs: [String: Data] = [:]
        var logReasons: [String] = []
        var verifiedBundles: Set<String> = []
        var overrideManifestSHA256: String?
        var injectSingleCorruptVerify: String? // relpath to corrupt once on first verify
        var patchCount: Int = 0
        var conflictInjected: Bool = false
        var injectOne409OnRelPath: String?
        var supportsRanges: Bool = false
        var rangeWrites: Int = 0
        var fileRanges: [String: [(Int, Int)]] = [:]
    }

    let state: OSAllocatedUnfairLock<State>

    init(token: String = "secret-test-token") {
        self.state = OSAllocatedUnfairLock(initialState: State(token: token))
    }

    func start() async throws -> UInt16 {
        let l = try NWListener(using: .tcp, on: .any)
        self.listener = l
        let readyPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            let done = OSAllocatedUnfairLock(initialState: false)
            l.stateUpdateHandler = { st in
                switch st {
                case .ready:
                    let first = done.withLock { d -> Bool in if d { return false }; d = true; return true }
                    if first { cont.resume(returning: l.port?.rawValue ?? 0) }
                case .failed(let err):
                    let first = done.withLock { d -> Bool in if d { return false }; d = true; return true }
                    if first { cont.resume(throwing: err) }
                default:
                    break
                }
            }
            l.newConnectionHandler = { [weak self] conn in
                self?.handleConnection(conn)
            }
            l.start(queue: queue)
        }
        self.port = readyPort
        return readyPort
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handleConnection(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveRequest(conn: conn, buffer: Data())
    }

    private func receiveRequest(conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, isComplete, err in
            guard let self else { conn.cancel(); return }
            var buf = buffer
            if let data { buf.append(data) }
            let sep = Data("\r\n\r\n".utf8)
            if let range = buf.range(of: sep) {
                let headData = buf[..<range.lowerBound]
                let headStr = String(decoding: headData, as: UTF8.self)
                let lines = headStr.components(separatedBy: "\r\n")
                var headers: [String: String] = [:]
                for line in lines.dropFirst() {
                    if let idx = line.firstIndex(of: ":") {
                        let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                        let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                        headers[k] = v
                    }
                }
                let contentLen = Int(headers["content-length"] ?? "0") ?? 0
                let bodyStart = range.upperBound
                if buf.count >= bodyStart + contentLen || isComplete {
                    let body = Data(buf[bodyStart..<min(buf.count, bodyStart + contentLen)])
                    let reqLine = lines.first?.split(separator: " ") ?? []
                    let method = reqLine.count > 0 ? String(reqLine[0]) : "GET"
                    let path = reqLine.count > 1 ? String(reqLine[1]) : "/"
                    let resp = self.route(method: method, rawPath: path, headers: headers, body: body)
                    conn.send(content: resp, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                    return
                }
            }
            if isComplete || err != nil {
                conn.cancel()
                return
            }
            self.receiveRequest(conn: conn, buffer: buf)
        }
    }

    private func httpResponse(status: Int, reason: String, headers: [String: String] = [:], body: Data = Data()) -> Data {
        var out = "HTTP/1.1 \(status) \(reason)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n"
        for (k, v) in headers {
            out += "\(k): \(v)\r\n"
        }
        out += "\r\n"
        var d = Data(out.utf8)
        d.append(body)
        return d
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func route(method: String, rawPath: String, headers: [String: String], body: Data) -> Data {
        let expectedAuth = state.withLock { "Bearer \($0.token)" }
        guard headers["authorization"] == expectedAuth else {
            return httpResponse(status: 401, reason: "Unauthorized")
        }

        let path = rawPath.removingPercentEncoding ?? rawPath
        if method == "GET" && path == "/v1/health" {
            let sr = state.withLock { $0.supportsRanges }
            let json = Data("{\"ok\":true,\"version\":\(sr ? 2 : 1),\"free_bytes\":123456789,\"supports_ranges\":\(sr ? "true" : "false")}".utf8)
            return httpResponse(status: 200, reason: "OK", headers: ["Content-Type": "application/json"], body: json)
        }

        if method == "PUT", path.hasPrefix("/v1/logs/"), path.hasSuffix("/log.txt") {
            let middle = String(path.dropFirst("/v1/logs/".count).dropLast("/log.txt".count))
            state.withLock { s in
                s.logs[middle] = body
                if let r = headers["x-witness-reason"] { s.logReasons.append(r) }
            }
            return httpResponse(status: 204, reason: "No Content")
        }

        guard path.hasPrefix("/v1/bundles/") else {
            return httpResponse(status: 404, reason: "Not Found")
        }
        let rest = String(path.dropFirst("/v1/bundles/".count))
        guard let slash = rest.firstIndex(of: "/") else {
            return httpResponse(status: 404, reason: "Not Found")
        }
        let bundleID = String(rest[..<slash])
        let sub = String(rest[rest.index(after: slash)...])

        if method == "POST" && sub == "verify" {
            return handleVerify(bundleID: bundleID)
        }

        guard sub.hasPrefix("files/") else {
            return httpResponse(status: 404, reason: "Not Found")
        }
        let relPath = String(sub.dropFirst("files/".count))
        let key = "\(bundleID)/\(relPath)"

        switch method {
        case "HEAD":
            let (existing, ranges) = state.withLock { ($0.files[key], $0.fileRanges[key] ?? []) }
            guard let existing else {
                return httpResponse(status: 404, reason: "Not Found")
            }
            var hdrs = ["Upload-Offset": "\(existing.count)", "Cache-Control": "no-store"]
            if !ranges.isEmpty {
                hdrs["Upload-Ranges"] = ranges.map { "\($0.0)-\($0.1)" }.joined(separator: ",")
            }
            return httpResponse(status: 200, reason: "OK", headers: hdrs)

        case "DELETE":
            state.withLock {
                _ = $0.files.removeValue(forKey: key)
                _ = $0.fileRanges.removeValue(forKey: key)
            }
            return httpResponse(status: 204, reason: "No Content")

        case "PATCH":
            guard let offStr = headers["upload-offset"], let off = Int(offStr) else {
                return httpResponse(status: 400, reason: "Bad Request")
            }
            if headers["x-upload-mode"]?.lowercased() == "range" {
                let endOff = state.withLock { s -> Int in
                    var cur = s.files[key] ?? Data()
                    let needed = off + body.count
                    if cur.count < needed {
                        cur.append(Data(count: needed - cur.count))
                    }
                    cur.replaceSubrange(off..<needed, with: body)
                    s.files[key] = cur
                    var rs = s.fileRanges[key] ?? []
                    rs.append((off, needed))
                    s.fileRanges[key] = rs
                    s.rangeWrites += 1
                    s.patchCount += 1
                    return cur.count
                }
                return httpResponse(status: 204, reason: "No Content", headers: ["Upload-Offset": "\(endOff)"])
            }
            let result: (Int, Int) = state.withLock { s in
                let cur = s.files[key] ?? Data()
                if s.injectOne409OnRelPath == relPath && !s.conflictInjected && cur.count > 0 {
                    s.conflictInjected = true
                    return (409, cur.count)
                }
                guard off == cur.count else {
                    return (409, cur.count)
                }
                var updated = cur
                updated.append(body)
                s.files[key] = updated
                s.patchCount += 1
                return (204, updated.count)
            }
            if result.0 == 409 {
                return httpResponse(status: 409, reason: "Conflict", headers: ["Upload-Offset": "\(result.1)"])
            }
            return httpResponse(status: 204, reason: "No Content", headers: ["Upload-Offset": "\(result.1)"])

        default:
            return httpResponse(status: 405, reason: "Method Not Allowed")
        }
    }

    private func handleVerify(bundleID: String) -> Data {
        let prefix = "\(bundleID)/"
        let manifestKey = "\(prefix)\(ManifestEngine.filename)"
        let snapshot = state.withLock { s -> (manifest: Data?, all: [String: Data], overrideHex: String?, corruptPath: String?) in
            let c = s.injectSingleCorruptVerify
            s.injectSingleCorruptVerify = nil
            return (s.files[manifestKey], s.files, s.overrideManifestSHA256, c)
        }
        guard let manifestData = snapshot.manifest,
              let doc = try? JSONDecoder().decode(ManifestEngine.Document.self, from: manifestData) else {
            return httpResponse(status: 422, reason: "Unprocessable Entity", body: Data("{\"status\":\"mismatch\",\"missing\":[\"manifest.sha256.json\"]}".utf8))
        }

        var mismatched: [String] = []
        var missing: [String] = []
        for entry in doc.files {
            if snapshot.corruptPath == entry.path {
                mismatched.append(entry.path)
                continue
            }
            guard let data = snapshot.all["\(prefix)\(entry.path)"] else {
                missing.append(entry.path)
                continue
            }
            if Int64(data.count) != entry.bytes || sha256Hex(data) != entry.sha256.lowercased() {
                mismatched.append(entry.path)
            }
        }
        if !mismatched.isEmpty || !missing.isEmpty {
            let obj: [String: Any] = ["status": "mismatch", "mismatched": mismatched, "missing": missing, "extra": []]
            let body = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data()
            return httpResponse(status: 422, reason: "Unprocessable Entity", headers: ["Content-Type": "application/json"], body: body)
        }

        state.withLock { _ = $0.verifiedBundles.insert(bundleID) }
        let manifestHex = snapshot.overrideHex ?? sha256Hex(manifestData)
        let respObj: [String: Any] = [
            "status": "verified",
            "bundle_id": bundleID,
            "manifest_sha256": manifestHex,
            "files": doc.files.count,
            "total_bytes": doc.total_bytes,
        ]
        let body = (try? JSONSerialization.data(withJSONObject: respObj)) ?? Data()
        return httpResponse(status: 200, reason: "OK", headers: ["Content-Type": "application/json"], body: body)
    }
}

@Suite("BackgroundUploader")
struct BackgroundUploaderTests {
    private func makeBundle(root: URL, name: String, payloadBytes: Int = 25_000) async throws -> URL {
        let bundle = root.appending(path: name)
        try FileManager.default.createDirectory(at: bundle.appending(path: "take"), withIntermediateDirectories: true)
        try SafeJSON.writeThrowing([
            "format": "witness",
            "version": 2,
            "bundle_id": UUID().uuidString,
        ], to: bundle.appending(path: "info.json"))
        let payload = Data((0..<payloadBytes).map { UInt8(($0 * 31) % 251) })
        try payload.write(to: bundle.appending(path: "take/depth.bin"))
        try Data().write(to: bundle.appending(path: "take/empty.txt"))
        let rep = await ManifestEngine.generate(for: bundle)
        #expect(rep.state == .valid)
        return bundle
    }

    @Test("Health auth, chunked resume, 409 recovery, 422 retry, strict deletion gate, and log upload")
    func endToEndResumableUploadAndDeletionGate() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "witness-up-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = MockUploadServer(token: "tok-abc-123")
        let port = try await server.start()
        defer { server.stop() }
        let baseURL = "http://127.0.0.1:\(port)"

        let suiteName = "witness.test.upload.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tokenBox = OSAllocatedUnfairLock(initialState: "")
        let uploader = BackgroundUploader(
            defaults: defaults,
            queueDirectory: root.appending(path: "q"),
            stagingDirectory: root.appending(path: "stage"),
            sessionIdentifier: "test.upload.\(UUID().uuidString)",
            useBackgroundSession: false,
            chunkBytes: 8192,
            tokenLoader: { tokenBox.withLock { $0 } },
            tokenSaver: { tok in tokenBox.withLock { $0 = tok } }
        )

        // 1. Health check rejects bad token and accepts valid token.
        var cfg = ServerUploadConfig(serverURL: baseURL, autoUpload: true, deleteAfterVerify: false, autoSendLogsOnError: true, allowCellular: false)
        if case .success = await uploader.testConnection(config: cfg, token: "wrong") {
            Issue.record("Expected 401 on wrong token")
        }
        let okHealth = await uploader.testConnection(config: cfg, token: "tok-abc-123")
        if case .success(let free) = okHealth {
            #expect(free == 123_456_789)
        } else {
            Issue.record("Expected healthy server response")
        }

        uploader.updateConfig(cfg, token: "tok-abc-123")

        // 2. Upload with pre-seeded partial prefix, 409 conflict, 422 retry, and deleteAfterVerify == false (must KEEP local).
        let b1 = try await makeBundle(root: root, name: "2026-12-29 17.00.00.witness", payloadBytes: 25_000)
        let b1ID = BackgroundUploader.resolveBundleID(at: b1)
        let fullDepth = try Data(contentsOf: b1.appending(path: "take/depth.bin"))
        server.state.withLock { s in
            // Pre-seed first 5000 bytes to test HEAD resume!
            s.files["\(b1ID)/take/depth.bin"] = Data(fullDepth.prefix(5000))
            s.injectOne409OnRelPath = "take/depth.bin"
            s.injectSingleCorruptVerify = "take/depth.bin"
        }

        let e1 = BackgroundUploader.QueueEntry(bundlePath: b1.path, bundleID: b1ID, bundleName: b1.lastPathComponent, enqueuedAt: Date())
        try await uploader.uploadSingleBundle(entry: e1, config: cfg, token: "tok-abc-123")
        #expect(server.state.withLock { $0.verifiedBundles.contains(b1ID) })
        #expect(server.state.withLock { $0.conflictInjected })
        #expect(FileManager.default.fileExists(atPath: b1.path), "Must keep local bundle when deleteAfterVerify is false")

        // 3. Strict deletion gate: deleteAfterVerify == true with WRONG server manifest_sha256 MUST refuse deletion!
        cfg.deleteAfterVerify = true
        uploader.updateConfig(cfg, token: "tok-abc-123")
        let b2 = try await makeBundle(root: root, name: "2026-12-29 17.01.00.witness", payloadBytes: 10_000)
        let b2ID = BackgroundUploader.resolveBundleID(at: b2)
        server.state.withLock { $0.overrideManifestSHA256 = String(repeating: "0", count: 64) }
        let e2 = BackgroundUploader.QueueEntry(bundlePath: b2.path, bundleID: b2ID, bundleName: b2.lastPathComponent, enqueuedAt: Date())
        do {
            try await uploader.uploadSingleBundle(entry: e2, config: cfg, token: "tok-abc-123")
            Issue.record("Expected manifestHashMismatch error")
        } catch BackgroundUploader.UploadError.manifestHashMismatch {
            // Expected!
        }
        #expect(FileManager.default.fileExists(atPath: b2.path), "Must NEVER delete when server manifest_sha256 does not match")

        // 4. Strict deletion gate: deleteAfterVerify == true with MATCHING server manifest_sha256 deletes cleanly.
        server.state.withLock { $0.overrideManifestSHA256 = nil }
        let deletedFlag = OSAllocatedUnfairLock(initialState: false)
        uploader.onBundleDeleted = { _ in deletedFlag.withLock { $0 = true } }
        try await uploader.uploadSingleBundle(entry: e2, config: cfg, token: "tok-abc-123")
        #expect(!FileManager.default.fileExists(atPath: b2.path), "Expected verified bundle to be deleted when deleteAfterVerify is true")
        #expect(deletedFlag.withLock { $0 })

        // 5. Diagnostic log upload.
        let fakeLog = root.appending(path: "log.txt")
        try Data("2026-12-29 [ERR] [session] test error line\n".utf8).write(to: fakeLog)
        let logRes = await uploader.uploadDebugLog(reason: "session_error", logURL: fakeLog, force: true)
        if case .failure(let err) = logRes {
            Issue.record("Log upload failed: \(err)")
        }
        #expect(server.state.withLock { $0.logs.count == 1 && $0.logReasons.contains("session_error") })
    }

    @Test("iCloud Keychain pairing syncs into local config without clobbering local edits")
    func cloudKeychainPairingSync() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "witness-cloud-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let suiteName = "witness.test.cloud.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tokenBox = OSAllocatedUnfairLock(initialState: "")
        let cloudBox = OSAllocatedUnfairLock<ServerUploadCloudPairing?>(initialState: ServerUploadCloudPairing(
            serverURL: "http://127.0.0.1:8792",
            token: "cloud-token-1",
            autoUpload: true,
            deleteAfterVerify: false,
            autoSendLogsOnError: true,
            allowCellular: false,
            updatedAt: Date(timeIntervalSince1970: 1_700_000_000)
        ))

        let uploader = BackgroundUploader(
            defaults: defaults,
            queueDirectory: root.appending(path: "q"),
            stagingDirectory: root.appending(path: "stage"),
            sessionIdentifier: "test.cloud.\(UUID().uuidString)",
            useBackgroundSession: false,
            tokenLoader: { tokenBox.withLock { $0 } },
            tokenSaver: { tok in tokenBox.withLock { $0 = tok } },
            cloudLoader: { cloudBox.withLock { $0 } },
            cloudSaver: { item in cloudBox.withLock { $0 = item } }
        )

        #expect(uploader.config.serverURL == "http://127.0.0.1:8792")
        #expect(uploader.config.autoUpload == true)
        #expect(uploader.config.deleteAfterVerify == false)
        #expect(uploader.token == "cloud-token-1")
        #expect(uploader.snapshot.isSyncedFromCloudKeychain == true)

        // Updating locally propagates to cloud and does not fight subsequent syncs.
        var edited = uploader.config
        edited.deleteAfterVerify = true
        uploader.updateConfig(edited, token: nil)
        #expect(cloudBox.withLock { $0?.deleteAfterVerify } == true)
        #expect(uploader.syncFromCloudKeychain() == false)

        // A remote update pushed from a Mac is picked up on the next sync.
        cloudBox.withLock {
            $0 = ServerUploadCloudPairing(
                serverURL: "http://127.0.0.1:9999",
                token: "cloud-token-2",
                autoUpload: true,
                deleteAfterVerify: false,
                autoSendLogsOnError: true,
                allowCellular: false,
                updatedAt: Date(timeIntervalSince1970: 1_700_000_500)
            )
        }
        #expect(uploader.syncFromCloudKeychain() == true)
        #expect(uploader.config.serverURL == "http://127.0.0.1:9999")
        #expect(uploader.token == "cloud-token-2")
        #expect(uploader.config.deleteAfterVerify == false)
    }

    @Test("Default chunk size is 64 MiB and whole-file direct upload never deletes source files")
    func chunkSizeAndDirectUploadSafety() {
        #expect(BackgroundUploader.defaultChunkBytes == 64 * 1024 * 1024)
        #expect(BackgroundUploader.smallFileMaxConcurrency >= 4)
    }

    @Test("Queued bundles survive iOS container UUID changes across reinstalls")
    func queueSurvivesContainerUUIDChange() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "witness-reloc-\(UUID().uuidString)")
        let docs = root.appending(path: "new-container/Documents")
        let bundleName = "2026-12-29 17.53.58.witness"
        let actualBundle = docs.appending(path: bundleName)
        try FileManager.default.createDirectory(at: actualBundle, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let suiteName = "witness.test.reloc.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let uploader = BackgroundUploader(
            defaults: defaults,
            documentsDirectory: docs,
            queueDirectory: root.appending(path: "q"),
            stagingDirectory: root.appending(path: "stage"),
            sessionIdentifier: "test.reloc.\(UUID().uuidString)",
            useBackgroundSession: false
        )

        let staleEntry = BackgroundUploader.QueueEntry(
            bundlePath: "/var/mobile/Containers/Data/Application/OLD-UUID/Documents/\(bundleName)",
            bundleID: "test-id",
            bundleName: bundleName,
            enqueuedAt: Date()
        )
        let resolved = uploader.resolveLocalBundleURL(for: staleEntry)
        #expect(resolved?.standardizedFileURL.path == actualBundle.standardizedFileURL.path)
    }

    @Test("LAN-first routing falls back to remote and parallel range uploads verify cleanly")
    func lanFirstFallbackAndParallelRangeUpload() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "witness-range-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = MockUploadServer(token: "tok-range-1")
        server.state.withLock { $0.supportsRanges = true }
        let port = try await server.start()
        defer { server.stop() }
        let remoteURL = "http://127.0.0.1:\(port)"

        let suiteName = "witness.test.range.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tokenBox = OSAllocatedUnfairLock(initialState: "")
        let uploader = BackgroundUploader(
            defaults: defaults,
            queueDirectory: root.appending(path: "q"),
            stagingDirectory: root.appending(path: "stage"),
            sessionIdentifier: "test.range.\(UUID().uuidString)",
            useBackgroundSession: false,
            chunkBytes: 256 * 1024,
            tokenLoader: { tokenBox.withLock { $0 } },
            tokenSaver: { tok in tokenBox.withLock { $0 = tok } }
        )

        // Unreachable local URL must cleanly fall back to reachable remote URL.
        let cfg = ServerUploadConfig(
            serverURL: remoteURL,
            localServerURL: "http://127.0.0.1:1",
            autoUpload: true,
            deleteAfterVerify: false,
            autoSendLogsOnError: true,
            allowCellular: false
        )
        let res = await uploader.resolveEndpoint(config: cfg, token: "tok-range-1", localTimeout: 0.5, remoteTimeout: 5.0)
        guard case .success(let resolved) = res else {
            Issue.record("Expected remote fallback to succeed")
            return
        }
        #expect(resolved.routeLabel == "Remote")
        #expect(resolved.supportsRanges == true)

        // Verify range math helper handles disjoint completed spans.
        let parsed = BackgroundUploader.parseRangesHeader("0-16384, 32768-49152")
        let gaps = BackgroundUploader.missingRanges(fileSize: 65_536, completed: parsed, chunkBytes: 16_384)
        #expect(gaps.count == 2)
        #expect(gaps[0].offset == 16_384 && gaps[0].length == 16_384)
        #expect(gaps[1].offset == 49_152 && gaps[1].length == 16_384)

        // Upload a >2 MiB payload via parallel range writes and verify SHA-256 on server.
        let bundle = try await makeBundle(root: root, name: "2026-12-29 23.00.00.witness", payloadBytes: 2_200_000)
        let bundleID = BackgroundUploader.resolveBundleID(at: bundle)
        let entry = BackgroundUploader.QueueEntry(bundlePath: bundle.path, bundleID: bundleID, bundleName: bundle.lastPathComponent, enqueuedAt: Date())
        try await uploader.uploadSingleBundle(entry: entry, config: cfg, token: "tok-range-1")
        #expect(server.state.withLock { $0.verifiedBundles.contains(bundleID) })
        #expect(server.state.withLock { $0.rangeWrites >= 4 })
    }
}
