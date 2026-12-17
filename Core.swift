import Foundation
import CryptoKit

enum Algo: String, Codable, CaseIterable {
    case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512"

    init?(text: String) {
        let t = text.uppercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: "HMAC", with: "")
        self.init(rawValue: t)
    }
}

struct Account: Codable, Identifiable, Equatable {
    var id = UUID()
    var issuer = ""
    var name = ""
    var secret = ""
    var digits = 6
    var period = 30
    var algo = Algo.sha1

    var title: String { issuer.isEmpty ? (name.isEmpty ? "Ohne Namen" : name) : issuer }
    var subtitle: String { issuer.isEmpty ? "" : name }
    var isValid: Bool { Base32.decode(secret) != nil && (6...8).contains(digits) && (5...3600).contains(period) }

    func code(at date: Date) -> String {
        guard isValid, let key = Base32.decode(secret) else { return "------" }
        var counter = (UInt64(max(0, date.timeIntervalSince1970)) / UInt64(period)).bigEndian
        let message = Data(bytes: &counter, count: 8)
        let k = SymmetricKey(data: key)
        let mac: [UInt8]
        switch algo {
        case .sha1: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: k))
        case .sha256: mac = Array(HMAC<SHA256>.authenticationCode(for: message, using: k))
        case .sha512: mac = Array(HMAC<SHA512>.authenticationCode(for: message, using: k))
        }
        let o = Int(mac[mac.count - 1] & 0x0f)
        let value = mac[o..<(o + 4)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) } & 0x7fff_ffff
        let modulo: UInt32 = digits == 6 ? 1_000_000 : (digits == 7 ? 10_000_000 : 100_000_000)
        let s = String(value % modulo)
        return String(repeating: "0", count: digits - s.count) + s
    }

    func remaining(at date: Date) -> Int {
        period - Int(date.timeIntervalSince1970) % period
    }
}

enum Base32 {
    static func normalize(_ s: String) -> String {
        s.uppercased().filter { !$0.isWhitespace && $0 != "-" && $0 != "=" }
    }

    static func decode(_ s: String) -> Data? {
        var out = Data(), buffer: UInt32 = 0, bits = 0
        for c in normalize(s).utf8 {
            let v: UInt8
            switch c {
            case 65...90: v = c - 65
            case 50...55: v = c - 24
            default: return nil
            }
            buffer = (buffer << 5 | UInt32(v)) & 0xfff
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
            }
        }
        return out.isEmpty ? nil : out
    }
}

struct ImportError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

struct ImportResult {
    var accounts: [Account] = []
    var skipped: [String] = []
}

enum Importer {
    static func link(_ raw: String) throws -> Account {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = URLComponents(string: text)
            ?? text.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed).flatMap { URLComponents(string: $0) }
        guard let c = parts, c.scheme?.lowercased() == "otpauth" else { throw ImportError("Kein gültiger otpauth-Link") }
        guard c.host?.lowercased() == "totp" else { throw ImportError("Nur zeitbasierte Codes (TOTP) werden unterstützt") }
        var q: [String: String] = [:]
        for item in c.queryItems ?? [] { q[item.name.lowercased()] = item.value ?? "" }
        var label = c.path
        while label.hasPrefix("/") { label.removeFirst() }
        return try make(issuer: q["issuer"] ?? "", name: label, secret: q["secret"] ?? "",
                        digits: q["digits"], period: q["period"], algo: q["algorithm"])
    }

    static func make(issuer: String, name: String, secret: String,
                     digits: String?, period: String?, algo: String?) throws -> Account {
        var a = Account()
        a.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        a.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if let colon = a.name.firstIndex(of: ":") {
            let prefix = a.name[..<colon].trimmingCharacters(in: .whitespaces)
            if a.issuer.isEmpty { a.issuer = prefix }
            if a.issuer.lowercased() == prefix.lowercased() {
                a.name = a.name[a.name.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            }
        }
        if a.name == a.issuer { a.name = "" }
        a.secret = Base32.normalize(secret)
        if let d = digits, !d.isEmpty { a.digits = Int(d) ?? 0 }
        if let p = period, !p.isEmpty { a.period = Int(p) ?? 0 }
        if let t = algo, !t.isEmpty {
            guard let parsed = Algo(text: t) else { throw ImportError("Unbekannter Algorithmus \(t)") }
            a.algo = parsed
        }
        guard Base32.decode(a.secret) != nil else { throw ImportError("Ungültiger Schlüssel") }
        guard a.isValid else { throw ImportError("Stellenzahl oder Intervall nicht unterstützt") }
        return a
    }

    static func json(_ data: Data) throws -> ImportResult {
        guard let root = try? JSONSerialization.jsonObject(with: data) else {
            throw ImportError("Die Datei ist kein gültiges JSON.")
        }
        if let d = root as? [String: Any],
           d["db"] is String || d["servicesEncrypted"] is String || d["encrypted"] as? Bool == true {
            throw ImportError("Die Datei ist verschlüsselt. Bitte unverschlüsselt exportieren.")
        }
        var result = ImportResult()
        walk(root, key: "", into: &result)
        if result.accounts.isEmpty && result.skipped.isEmpty {
            throw ImportError("In der Datei wurden keine 2FA-Schlüssel gefunden.")
        }
        return result
    }

    private static func walk(_ node: Any, key: String, into r: inout ImportResult) {
        if let list = node as? [Any] {
            for item in list { walk(item, key: "", into: &r) }
        } else if let text = node as? String {
            if text.lowercased().hasPrefix("otpauth://") {
                add(key.isEmpty ? "Link" : key, into: &r) { try link(text) }
            }
        } else if let dict = node as? [String: Any] {
            var f: [String: String] = [:]
            func collect(_ d: [String: Any]) {
                for (k, v) in d where f[k.lowercased()] == nil {
                    if let s = v as? String { f[k.lowercased()] = s } else if let n = v as? Int { f[k.lowercased()] = String(n) }
                }
            }
            collect(dict)
            for sub in ["otp", "info", "login"] { if let d = dict[sub] as? [String: Any] { collect(d) } }
            func first(_ keys: String...) -> String? {
                for k in keys { if let v = f[k], !v.isEmpty { return v.removingPercentEncoding ?? v } }
                return nil
            }
            let account = first("account", "remark", "username", "label")
            let service = first("name", "title", "service")
            let issuer = first("issuer") ?? (account != nil ? service : nil) ?? (Int(key) == nil ? key : "")
            let name = account ?? service ?? ""
            let shown = issuer.isEmpty ? (name.isEmpty ? "Eintrag" : name) : issuer
            let url = ["otpauth", "totp", "uri", "url", "secret"].compactMap { f[$0] }
                .first { $0.lowercased().hasPrefix("otpauth://") }

            if let url = url {
                add(shown, into: &r) {
                    var a = try link(url)
                    if a.issuer.isEmpty { a.issuer = issuer }
                    if a.name.isEmpty && name != a.issuer { a.name = name }
                    return a
                }
            } else if let secret = [f["secret"], f["totp"]].compactMap({ $0 }).first(where: { !$0.isEmpty }) ?? f["secret"] {
                add(shown, into: &r) {
                    let type = (f["type"] ?? f["tokentype"] ?? "totp").lowercased()
                    if ["hotp", "steam", "motp", "yandex"].contains(type) { throw ImportError("Typ \(type.uppercased()) nicht unterstützt") }
                    return try make(issuer: issuer, name: name, secret: secret,
                                    digits: f["digits"], period: f["period"] ?? f["timer"], algo: f["algorithm"] ?? f["algo"])
                }
            } else {
                for k in dict.keys.sorted(by: { $0.localizedStandardCompare($1) == .orderedAscending }) {
                    walk(dict[k]!, key: ["services", "items", "entries", "db", "accounts", "tokens"].contains(k) ? "" : k, into: &r)
                }
            }
        }
    }

    private static func add(_ label: String, into r: inout ImportResult, _ build: () throws -> Account) {
        do { r.accounts.append(try build()) } catch { r.skipped.append("\(label): \(error.localizedDescription)") }
    }

    static func export(_ accounts: [Account]) throws -> Data {
        let list: [[String: Any]] = accounts.map {
            ["issuer": $0.issuer, "remark": $0.name, "secret": $0.secret,
             "digits": $0.digits, "period": $0.period, "algorithm": $0.algo.rawValue]
        }
        return try JSONSerialization.data(withJSONObject: list, options: [.prettyPrinted, .sortedKeys])
    }
}
