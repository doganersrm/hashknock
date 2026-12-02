#!/usr/bin/env python3
"""Offline format identification. A matching syntax does not prove an algorithm."""
import argparse
import base64
import binascii
import csv
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "3.1"
FIELDS = ("hash", "length", "status", "evidence", "hash_type", "description", "hashcat_modes")


def load_signatures(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("İmzalar JSON listesi olmalı.")
    seen = set()
    for index, sig in enumerate(data, 1):
        if not isinstance(sig, dict) or not all(isinstance(sig.get(k), str) and sig[k] for k in ("name", "regex", "description")):
            raise ValueError(f"{index}. imzada name, regex veya description eksik.")
        if sig["name"] in seen:
            raise ValueError(f"Tekrarlanan imza adı: {sig['name']}")
        seen.add(sig["name"])
        sig["_compiled"] = re.compile(sig["regex"])
        if sig.get("evidence", "structure") not in ("length", "prefix", "structure", "generic"):
            raise ValueError(f"Geçersiz evidence: {sig['name']}")
    return data


def load_modes(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or any(not isinstance(v, list) or
                                         any(type(x) is not int or x < 0 for x in v) for v in data.values()):
        raise ValueError("Hashcat mode dosyası ad: [pozitif mode] biçiminde olmalı.")
    return data


def valid_ldap(value, validator):
    prefix, min_size, exact = {
        "ldap_sha": ("{SHA}", 20, 20),
        "ldap_ssha": ("{SSHA}", 21, None),
        "ldap_ssha256": ("{SSHA256}", 33, None),
        "ldap_ssha512": ("{SSHA512}", 65, None),
        "ldap_md5": ("{MD5}", 16, 16),
        "ldap_smd5": ("{SMD5}", 17, None),
    }[validator]
    try:
        encoded = value[len(prefix):]
        decoded = base64.b64decode(encoded, validate=True)
        return len(decoded) == exact if exact else len(decoded) >= min_size
    except (ValueError, binascii.Error):
        return False


def analyze_hash(value, signatures, modes):
    raw = value.strip()
    # Shell quotes are consumed by the shell; do not silently remove literal quotes from input.
    matches = []
    for sig in signatures:
        if sig["_compiled"].fullmatch(raw) and (
            not sig.get("validator") or valid_ldap(raw, sig["validator"])
        ):
            matches.append(sig)
    specific = [s for s in matches if s.get("evidence") != "generic"]
    if specific:
        matches = specific
    matches.sort(key=lambda s: ({"structure": 0, "prefix": 1, "length": 2, "generic": 3}
                                [s.get("evidence", "structure")], s["name"]))
    evidence = "unknown"
    if matches:
        evidence = "ambiguous" if len(matches) > 1 or matches[0].get("evidence") in ("length", "generic") else "format"
    candidates = []
    for sig in matches:
        candidates.append({"name": sig["name"], "description": sig["description"],
                           "evidence": sig.get("evidence", "structure"),
                           "hashcat_modes": modes.get(sig.get("hashcat_key", sig["name"]), [])})
    commands = []
    # For ambiguous values a mode list is useful, but selecting a command would imply certainty.
    if evidence == "format":
        for mode in candidates[0]["hashcat_modes"]:
            commands.append(f"hashcat -m {mode} -a 0 hash.txt wordlist.txt")
    return {"original_hash": raw, "hash_length": len(raw),
            "status": "match" if candidates else "no_match",
            "evidence": evidence, "matches": candidates, "hashcat_commands": commands}


def render(result):
    print(f"\nHash: {result['original_hash']}")
    print(f"Uzunluk: {result['hash_length']} | Kanıt: {result['evidence']}")
    if not result["matches"]:
        print("Biçim eşleşmesi bulunamadı.")
        return
    for candidate in result["matches"]:
        modes = ", ".join(map(str, candidate["hashcat_modes"])) or "-"
        print(f"  {candidate['name']} [{candidate['evidence']}] | Hashcat: {modes}")
    if result["evidence"] == "ambiguous":
        print("Algoritma belirlenemedi. Kaynak sistem ve hash formatını doğrula.")
    else:
        print("Biçim eşleşmesi algoritmanın doğrulandığı anlamına gelmez.")
    for command in result["hashcat_commands"]:
        print(f"  Örnek (yalnızca yetkili test): {command}")


def save_output(results, fmt, output_file):
    stream = open(output_file, "w", encoding="utf-8", newline="") if output_file else sys.stdout
    try:
        if fmt == "json":
            json.dump(results, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        else:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for result in results:
                for match in result["matches"] or [None]:
                    writer.writerow({"hash": result["original_hash"], "length": result["hash_length"],
                                     "status": result["status"], "evidence": result["evidence"],
                                     "hash_type": match["name"] if match else "",
                                     "description": match["description"] if match else "",
                                     "hashcat_modes": ",".join(map(str, match["hashcat_modes"])) if match else ""})
    finally:
        if output_file:
            stream.close()


def update():
    install = ROOT
    if not (install / ".git").is_dir():
        raise ValueError(f"Git kurulumu bulunamadı: {install}")
    status = subprocess.run(["git", "-C", str(install), "status", "--porcelain"],
                            capture_output=True, text=True, check=True)
    if status.stdout.strip():
        raise ValueError("Yerel değişiklikler var; önce kaydet veya geri al.")
    subprocess.run(["git", "-C", str(install), "pull", "--ff-only"], check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hash Knock: çevrimdışı hash biçim analizi", add_help=False)
    parser.add_argument("-h", "--hash", dest="hash_value", help="Analiz edilecek değer")
    parser.add_argument("-f", "--file", type=Path, help="Her satırda bir değer bulunan UTF-8 dosya")
    parser.add_argument("-s", "--signatures", type=Path, default=ROOT / "signatures.json")
    parser.add_argument("-m", "--hashcat-modes", type=Path, default=ROOT / "hashcat_modes.json")
    parser.add_argument("-o", "--output", choices=("json", "csv"))
    parser.add_argument("--output-file", type=Path)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--list", action="store_true", dest="list_signatures",
                        help="Yüklü imzaları ve Hashcat modlarını listele")
    parser.add_argument("-H", "--help", action="help", help="Yardımı göster")
    parser.add_argument("-V", "--version", action="version", version=f"hashknock {VERSION}")
    args = parser.parse_args(argv)
    if args.hash_value is not None and args.file:
        parser.error("-h ve -f birlikte kullanılamaz.")
    if args.output_file and not args.output:
        parser.error("--output-file için -o json veya -o csv gerekli.")
    try:
        if args.update:
            update()
            print("Güncelleme tamamlandı.")
            return 0
        signatures = load_signatures(args.signatures)
        modes = load_modes(args.hashcat_modes)
        if args.list_signatures:
            for sig in sorted(signatures, key=lambda s: s["name"]):
                mode_list = modes.get(sig.get("hashcat_key", sig["name"]), [])
                mode_text = ", ".join(map(str, mode_list)) or "-"
                print(f"{sig['name']} [{sig.get('evidence', 'structure')}] | Hashcat: {mode_text}")
            print(f"Toplam {len(signatures)} imza.", file=sys.stderr)
            return 0
        if args.verbose:
            print(f"{len(signatures)} imza, {len(modes)} mode eşlemesi yüklendi.", file=sys.stderr)
        if args.file:
            with args.file.open(encoding="utf-8-sig") as source:
                values = [line.strip() for line in source if line.strip() and not line.lstrip().startswith("#")]
        elif args.hash_value is not None:
            values = [args.hash_value]
        else:
            if args.output:
                parser.error("JSON/CSV için -h veya -f ver.")
            print(f"Hash Knock {VERSION} | Çıkmak için exit, quit veya Ctrl+D")
            while True:
                try:
                    value = input("hashknock> ")
                except (EOFError, KeyboardInterrupt):
                    print()
                    return 0
                if value.strip().lower() in ("exit", "quit", "q"):
                    return 0
                if value.strip():
                    render(analyze_hash(value, signatures, modes))
        results = [analyze_hash(value, signatures, modes) for value in values]
        if args.output:
            save_output(results, args.output, args.output_file)
        elif args.file:
            for result in results:
                names = ", ".join(m["name"] for m in result["matches"]) or "-"
                print(f"{result['original_hash']} | {result['evidence']} | {names}")
            counts = Counter(r["evidence"] for r in results)
            print(f"Toplam {len(results)} | Biçim {counts['format']} | Belirsiz {counts['ambiguous']} | Eşleşmedi {counts['unknown']}")
        else:
            render(results[0])
        return 0
    except (OSError, ValueError, json.JSONDecodeError, re.error, subprocess.CalledProcessError) as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
