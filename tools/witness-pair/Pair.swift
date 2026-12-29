import Foundation
import Security

/// Minimal macOS helper that publishes or removes Witness Server Upload settings
/// in iCloud Keychain so signed Witness builds on the same Apple Account pick them up
/// automatically without manual URL/token entry on the iPhone.
///
/// Build as a signed macOS app bundle with the same `keychain-access-groups` entitlement
/// (`$(AppIdentifierPrefix)<ios-bundle-id>.server-upload`) and `WitnessUploadKeychainGroup`
/// Info.plist key, then pipe JSON to stdin or pass `forget`.
struct ServerUploadCloudPairing: Codable, Equatable {
    var serverURL: String
    var localServerURL: String?
    var token: String
    var autoUpload: Bool
    var deleteAfterVerify: Bool
    var autoSendLogsOnError: Bool
    var allowCellular: Bool
    var updatedAt: Date?
}

@main
enum WitnessPair {
    static func main() {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "WitnessUploadKeychainGroup") as? String,
              !group.isEmpty, !group.contains("$(") else {
            fputs("Missing WitnessUploadKeychainGroup in Info.plist.\n", stderr)
            exit(1)
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: group,
            kSecAttrAccount as String: "server-upload-config",
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: true,
        ]

        if CommandLine.arguments.dropFirst().first == "forget" {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                let msg = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
                fputs("Failed to remove iCloud Keychain item: \(msg) (\(status))\n", stderr)
                exit(1)
            }
            print("Removed Witness server upload pairing from iCloud Keychain (\(group)).")
            return
        }

        do {
            let raw = FileHandle.standardInput.readDataToEndOfFile()
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            var pairing = try decoder.decode(ServerUploadCloudPairing.self, from: raw)
            if let ts = pairing.updatedAt {
                pairing.updatedAt = Date(timeIntervalSince1970: floor(ts.timeIntervalSince1970))
            } else {
                pairing.updatedAt = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
            }
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(pairing)

            var add = query
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            add[kSecValueData as String] = data
            var status = SecItemAdd(add as CFDictionary, nil)
            if status == errSecDuplicateItem {
                status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
            }
            guard status == errSecSuccess else {
                let msg = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
                fputs("Failed to save iCloud Keychain item: \(msg) (\(status))\n", stderr)
                exit(1)
            }

            var verify = query
            verify[kSecReturnData as String] = true
            verify[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let readStatus = SecItemCopyMatching(verify as CFDictionary, &item)
            guard readStatus == errSecSuccess, let readData = item as? Data,
                  let decoded = try? decoder.decode(ServerUploadCloudPairing.self, from: readData),
                  decoded == pairing else {
                fputs("Verification read-back from iCloud Keychain failed (\(readStatus)).\n", stderr)
                exit(1)
            }
            print("Saved Witness server upload config to iCloud Keychain (\(group)).")
        } catch {
            fputs("Pairing failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }
}
