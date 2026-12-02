import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import hashknock


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signatures = hashknock.load_signatures(ROOT / "signatures.json")
        cls.modes = hashknock.load_modes(ROOT / "hashcat_modes.json")

    def check(self, value, name, mode=None):
        result = hashknock.analyze_hash(value, self.signatures, self.modes)
        names = [m["name"] for m in result["matches"]]
        self.assertIn(name, names, result)
        if mode is not None:
            item = next(m for m in result["matches"] if m["name"] == name)
            self.assertIn(mode, item["hashcat_modes"], result)
        return result

    def test_ambiguous_digest_has_no_command(self):
        result = self.check("5f4dcc3b5aa765d61d8327deb882cf99", "MD5", 0)
        self.assertEqual(result["evidence"], "ambiguous")
        self.assertEqual(result["hashcat_commands"], [])
        self.assertNotIn("PostgreSQL MD5", [m["name"] for m in result["matches"]])

    def test_structured_examples_from_hashcat(self):
        self.check("$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU", "Argon2", 34000)
        self.check("0x010018102152f8f28c8499d8ef263c53f8be369d799f931b2fbe", "MSSQL 2005", 132)
        self.check("0x01002702560500000000000000000000000000000000000000008db43dd9b1972a636ad0c7d4b8c515cb8ce46578", "MSSQL 2000", 131)
        self.check("0x02000102030434ea1b17802fd95ea6316bd61d2c94622ca3812793e8fb1672487b5c904a45a31b2ab4a78890d563d2fcf5663e46fe797d71550494be50cf4915d3f4d55ec375", "MSSQL 2012/2014", 1731)
        self.check("pbkdf2_sha256$20000$H0dPx8NeajVu$GiC4k5kqbbR9qWBlsRgDywNqC2vd9kqfk7zdorEnNas=", "Django PBKDF2-SHA256", 10000)
        self.check("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", "LDAP {SHA}", 101)
        self.check("$apr1$71850310$gh9m4xcAn3MGxogwX/ztb.", "Apache apr1", 1600)
        self.check("$1$ehAsHC4t$4IbK3fHS/H1YGtNYBrIEB1", "MD5-crypt", 500)
        self.check("$2a$08$hashcatohohohohohohohegk6PN.SFkoXxDIkacAGKFN9AF8nx.Hi", "bcrypt", 3200)
        self.check("$8$TnGX/fE4KGHOVU$pEhnEvxrvaynpi8j4f.EMHr6M.FI8yPwktbqKvj8lrU", "Cisco-IOS $8$ (PBKDF2-SHA256)", 9200)
        self.check("$9$2MJBozw/9R3UsU$pEhnEvxrvaynpi8j4f.EMHr6M.FI8yPwktbqKvj8lrU", "Cisco-IOS $9$ (scrypt)", 9300)
        self.check("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ", "JWT (HS256/384/512)", 16500)

    def test_salted_ldap_variants(self):
        import base64 as _b64
        import hashlib as _hl
        salt = b"ldapsalt"
        for tag, algo, name, mode in (("SSHA256", _hl.sha256, "LDAP {SSHA256}", 1411),
                                      ("SSHA512", _hl.sha512, "LDAP {SSHA512}", 1711)):
            digest = algo(b"secret" + salt).digest() + salt
            value = "{%s}%s" % (tag, _b64.b64encode(digest).decode())
            self.check(value, name, mode)
            self.assertEqual(hashknock.analyze_hash(value, self.signatures, self.modes)["evidence"], "format")
        # Çok kısa Base64 gövdesi doğrulamadan geçmemeli.
        self.assertEqual(hashknock.analyze_hash("{SSHA512}" + "AAAA", self.signatures, self.modes)["status"], "no_match")

    def test_false_positives(self):
        for value in ("hello", "{SHA}AAAAAAAAAAAAAAAAAAAAAAAAAAAA", "$2b$99$" + "a" * 53,
                      "0x0100" + "a" * 30, "'5f4dcc3b5aa765d61d8327deb882cf99'"):
            self.assertEqual(hashknock.analyze_hash(value, self.signatures, self.modes)["status"], "no_match", value)
        self.assertFalse(self.check("md5" + "a" * 32, "PostgreSQL MD5")["hashcat_commands"])

    def test_cli_output_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "hashes.txt"
            source.write_text("# ignored\n5f4dcc3b5aa765d61d8327deb882cf99\ninvalid\n", encoding="utf-8")
            for fmt in ("json", "csv"):
                proc = subprocess.run([sys.executable, str(ROOT / "hashknock.py"), "-f", str(source),
                                       "-o", fmt, "-v"], cwd=tmp, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("imza", proc.stdout)
                if fmt == "json":
                    self.assertEqual(len(json.loads(proc.stdout)), 2)
                else:
                    self.assertIn("hash,length,status", proc.stdout)
            bad = subprocess.run([sys.executable, str(ROOT / "hashknock.py"), "-f", str(source) + ".missing"],
                                 cwd=tmp, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("Hata:", bad.stderr)


if __name__ == "__main__":
    unittest.main()
