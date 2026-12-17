import Foundation

let seed = "GEZDGNBVGY3TQOJQ"
let rfc = Account(secret: seed + seed, digits: 8)
let json = """
[{"remark": "GitHub:a%40b.ch", "secret": "\(seed)", "issuer": "GitHub"}]
"""
let mina = try Importer.json(Data(json.utf8)).accounts
let again = try Importer.json(try Importer.export(mina)).accounts
let ok = rfc.code(at: Date(timeIntervalSince1970: 59)) == "94287082"
    && rfc.code(at: Date(timeIntervalSince1970: 1_111_111_109)) == "07081804"
    && mina.count == 1 && mina[0].issuer == "GitHub" && mina[0].name == "a@b.ch"
    && again.count == 1 && again[0].secret == seed
print(ok ? "Selbsttest: ok" : "Selbsttest: FEHLER")
exit(ok ? 0 : 1)
