"""
pqscan — Post-Quantum Cryptography Inventory Scanner
Scans a codebase for quantum-vulnerable cryptography and generates a
Cryptographic Bill of Materials (CBOM) report with migration priorities.

Vulnerable (NIST IR 8547): RSA, ECDSA, EdDSA, DH, ECDH  -> deprecated after 2030
Safe / PQC:               ML-KEM, ML-DSA, Falcon, SPHINCS+, SHA-2/3, AES, ChaCha20
Usage:
    python pqscan.py scan <path> [--format json|html|console] [--out report]
"""

import argparse, json, os, re, sys, datetime, html

SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build', '.idea', '.vscode'}
MAX_FILE_SIZE = 2 * 1024 * 1024  # 2MB

# severity tiers
VULNERABLE = 'VULNERABLE'   # RSA / ECDSA / EdDSA / DH / ECDH
TRANSITION = 'TRANSITION'   # TLS 1.2 configs, legacy ciphers
SAFE       = 'SAFE'         # PQC algos, symmetric, SHA-2/3

RULES = [
    # ---------- Python ----------
    ('Python', VULNERABLE, r'RSA\.generate|Crypto\.PublicKey\.RSA|rsa\.generate_private_key|import\s+rsa\b'),
    ('Python', VULNERABLE, r'ec\.generate_private_key|EllipticCurvePrivateKey|ECDSA|ecdsa\.SigningKey|from\s+ecdsa\s+import'),
    ('Python', VULNERABLE, r'Ed25519|Ed448|ed25519\.SigningKey|nacl\.signing'),
    ('Python', VULNERABLE, r'DiffieHellman|exchange\(|generate_parameters\(.*dh|ECDH'),
    ('Python', TRANSITION, r'ssl\.PROTOCOL_TLSv1(?:_1|_2)?\b|ssl\.TLSVersion\.TLSv1(?:_1|_2)?\b|SSLContext\([^)]*TLSv1(?:_1|_2)?'),
    ('Python', VULNERABLE, r'X25519(?:Private|Public)Key'),
    ('Python', VULNERABLE, r'X448(?:Private|Public)Key'),
    ('Python', VULNERABLE, r'padding\.PKCS1v15'),
    ('Python', VULNERABLE, r'padding\.PSS'),
    ('Python', VULNERABLE, r'(?:RS|ES|PS)(?:256|384|512)|EdDSA'),
    ('Python', VULNERABLE, r'rsa\.RSA(?:Public|Private)Numbers'),
    ('Python', VULNERABLE, r'ec\.EllipticCurvePublicKey'),
    # ---------- JavaScript / TypeScript ----------
    ('JS/TS', VULNERABLE, r'createSign\(\s*[\'"]RSA|createSign\(\s*[\'"]ECDSA|createSign\(\s*[\'"]ed25519'),
    ('JS/TS', VULNERABLE, r'generateKeyPairSync\(\s*[\'"]rsa|generateKeyPairSync\(\s*[\'"]ec[\'"]|generateKeyPairSync\(\s*[\'"]ed25519'),
    ('JS/TS', VULNERABLE, r'RS256|RS384|RS512|ES256|ES384|ES512|PS256|EdDSA|new\s+jsrsasign'),
    ('JS/TS', VULNERABLE, r'from\s+[\'"]elliptic[\'"]|require\(\s*[\'"]elliptic|tweetnacl'),
    ('JS/TS', VULNERABLE, r'createECDH\s*\('),
    ('JS/TS', VULNERABLE, r'createDiffieHellman\s*\('),
    ('JS/TS', VULNERABLE, r'diffieHellman\s*\('),
    ('JS/TS', VULNERABLE, r'subtle\.(?:generateKey|importKey)\s*\([^)]{0,160}(?:RSA|ECDSA|ECDH)'),
    # ---------- Java ----------
    ('Java', VULNERABLE, r'KeyPairGenerator\.getInstance\(\s*"RSA"|KeyPairGenerator\.getInstance\(\s*"EC"|KeyPairGenerator\.getInstance\(\s*"EdDSA"|KeyPairGenerator\.getInstance\(\s*"Ed25519"|KeyFactory\.getInstance\(\s*"EC"'),
    ('Java', VULNERABLE, r'"SHA256withRSA"|"SHA512withRSA"|"SHA256withECDSA"|"Ed25519"|Signature\.getInstance\(\s*"RSA'),
    ('Java', VULNERABLE, r'KeyAgreement\.getInstance\(\s*"ECDH"|KeyAgreement\.getInstance\(\s*"DH"|KeyAgreement\.getInstance\(\s*"X25519"|KeyAgreement\.getInstance\(\s*"X448"'),
    ('Java', VULNERABLE, r'KeyFactory\.getInstance\(\s*"RSA"'),
    ('Java', VULNERABLE, r'Cipher\.getInstance\(\s*"RSA(?:/[^"]*)?"'),
    ('Java', VULNERABLE, r'AlgorithmParameters\.getInstance\(\s*"EC"'),
    ('Java', VULNERABLE, r'NamedParameterSpec\.(?:X25519|X448|ED25519|ED448)'),
    # ---------- Go ----------
    ('Go', VULNERABLE, r'rsa\.GenerateKey|ecdsa\.GenerateKey|ed25519\.GenerateKey|x509\.ParsePKCS1|x509\.MarshalPKCS1|elliptic\.P256|elliptic\.P384'),
    ('Go', VULNERABLE, r'crypto/dh|crypto/ecdh|ecdh\.|GenerateKey\(rand, \w+\.P256'),
    ('Go', VULNERABLE, r'rsa\.(?:EncryptOAEP|DecryptOAEP|SignPSS|VerifyPSS|SignPKCS1v15|VerifyPKCS1v15)\b'),
    ('Go', TRANSITION, r'tls\.VersionTLS12\b'),
    ('Go', VULNERABLE, r'ecdsa\.(?:SignASN1|VerifyASN1)\b'),
    # ---------- C / C++ ----------
    ('C/C++', VULNERABLE, r'EVP_PKEY_RSA|EVP_PKEY_EC|EVP_PKEY_ED25519|EVP_PKEY_X25519|RSA_generate_key|EC_KEY_new|ECDH_compute_key'),
    ('C/C++', VULNERABLE, r'RSA_(?:new|public_encrypt|private_decrypt|sign|verify)\b'),
    ('C/C++', VULNERABLE, r'ECDSA_(?:sign|verify)\b'),
    ('C/C++', VULNERABLE, r'DH_(?:new|compute_key|generate_parameters_ex)\b'),
    ('C/C++', VULNERABLE, r'EC_KEY_new_by_curve_name\b'),
    # ---------- C# ----------
    ('C#', VULNERABLE, r'\bRSA\.Create\s*\(|\bRSACryptoServiceProvider\b|\bRSAParameters\b'),
    ('C#', VULNERABLE, r'\bECDsa\.Create\s*\(|\bECDiffieHellman(?:Cng)?\b'),
    ('C#', VULNERABLE, r'\bDSA\.Create\s*\(|\bDSACryptoServiceProvider\b'),
    # ---------- Config & infra ----------
    ('Config', VULNERABLE, r'ssl_certificate|ssl_certificate_key|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|-----BEGIN RSA PUBLIC KEY-----'),
    ('Config', TRANSITION, r'TLSv1\.[012]\b|TLSv1_[012]\b|TLSv1(?![._]\d)\b'),
    ('Config', VULNERABLE, r'ECDHE-RSA|ECDHE-ECDSA|DHE-RSA|TLS_ECDHE|TLS_DHE'),
    ('Any', VULNERABLE, r'(?i)(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\s+[^#\r\n]*(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-)'),
    # ---------- PQC (good news) ----------
    ('Any', SAFE, r'ML-KEM|ML-DSA|Kyber|Dilithium|Falcon|SPHINCS|NTRU|BIKE|HQC|liboqs|open-quantum-safe|oqsprovider|pqcrypto'),
]

DEP_RULES = {
    'requirements.txt': [(r'^\s*(rsa|pycryptodome|ecdsa|pyopenssl|paramiko|cryptography|pynacl)', 'PyPI dependency')],
    'package.json':     [(r'"(rsa|elliptic|tweetnacl|jsrsasign|jose|jsonwebtoken|node-forge|eccrypto)"', 'npm dependency')],
    'pom.xml':          [(r'<artifactId>(bcprov-jdk18on|bcpqc|spring-security-rsa|nimbus-jose-jwt)</artifactId>', 'Maven dependency')],
    'go.mod':           [(r'^\s*(golang.org/x/crypto|github.com/decred/dcrd/dcrec)', 'Go module')],
}

FILE_EXT_HINTS = {
    '.pem': 'PEM key/certificate file — inspect algorithm',
    '.key': 'Private key file — inspect algorithm',
    '.crt': 'X.509 certificate — check signature algorithm',
    '.p12': 'PKCS#12 keystore — check algorithms',
    '.pfx': 'PKCS#12 keystore — check algorithms',
    '.jks': 'Java keystore — check algorithms',
    '.pub': 'Public key file',
    '.ppk': 'PuTTY private key',
    '.kdbx': 'KeePass database (KDF-based, review settings)',
}

def classify_line(line, lang):
    hits = []
    for rule_lang, severity, pattern in RULES:
        if rule_lang not in ('Any', lang):
            continue
        if re.search(pattern, line):
            hits.append((severity, pattern))
    return hits

def scan_file(path, rel):
    findings = []
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return findings
        with open(path, 'r', errors='ignore') as f:
            lines = f.readlines()
    except OSError:
        return findings
    ext = os.path.splitext(path)[1].lower()
    lang = {'.py': 'Python', '.js': 'JS/TS', '.ts': 'JS/TS', '.jsx': 'JS/TS', '.tsx': 'JS/TS',
            '.java': 'Java', '.go': 'Go', '.c': 'C/C++', '.cpp': 'C/C++', '.h': 'C/C++',
            '.cs': 'C#', '.csx': 'C#',
            '.conf': 'Config', '.cnf': 'Config', '.yml': 'Config', '.yaml': 'Config',
            '.ini': 'Config', '.env': 'Config'}.get(ext, 'Any')
    base = os.path.basename(path)
    for i, line in enumerate(lines, 1):
        for severity, pattern in classify_line(line, lang):
            findings.append({'file': rel, 'line': i, 'severity': severity,
                             'match': line.strip()[:160], 'rule': pattern[:60]})
    if base in DEP_RULES:
        content = ''.join(lines)
        for pattern, kind in DEP_RULES[base]:
            for m in re.finditer(pattern, content, re.M):
                findings.append({'file': rel, 'line': content[:m.start()].count('\n') + 1,
                                 'severity': VULNERABLE, 'match': m.group(0)[:160],
                                 'rule': f'dependency: {kind}'})
    if ext in FILE_EXT_HINTS:
        try:
            head = open(path, 'rb').read(400).decode('ascii', 'ignore')
        except OSError:
            head = ''
        if 'BEGIN' in head or ext in ('.key', '.pem', '.pub', '.ppk'):
            algo = 'EC' if 'EC PRIVATE KEY' in head else ('RSA' if 'RSA' in head else 'unknown')
            sev = VULNERABLE if algo in ('EC', 'RSA') else TRANSITION
            findings.append({'file': rel, 'line': 1, 'severity': sev,
                             'match': f'{FILE_EXT_HINTS[ext]} (algo: {algo})', 'rule': 'key-file'})
    return findings

def scan(root):
    findings, files_scanned = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            files_scanned += 1
            findings.extend(scan_file(path, rel))
    return findings, files_scanned

def build_cbom(findings, root, files_scanned):
    sev_order = {VULNERABLE: 0, TRANSITION: 1, SAFE: 2}
    findings.sort(key=lambda f: (sev_order[f['severity']], f['file']))
    by_file = {}
    for f in findings:
        by_file.setdefault(f['file'], []).append(f)
    counts = {s: sum(1 for f in findings if f['severity'] == s) for s in (VULNERABLE, TRANSITION, SAFE)}
    priority = 'CRITICAL' if counts[VULNERABLE] >= 20 else 'HIGH' if counts[VULNERABLE] >= 5 else 'MEDIUM' if counts[VULNERABLE] >= 1 else 'LOW'
    return {
        'tool': 'pqscan v0.1', 'scanned_at': datetime.datetime.utcnow().isoformat() + 'Z',
        'target': os.path.abspath(root), 'files_scanned': files_scanned,
        'standard': 'NIST IR 8547 (deprecation after 2030, disallowed after 2035)',
        'summary': {'vulnerable': counts[VULNERABLE], 'transition': counts[TRANSITION],
                    'pqc_or_safe': counts[SAFE], 'files_with_crypto': len(by_file),
                    'migration_priority': priority},
        'recommendation': {
            'CRITICAL': 'Start migration planning immediately — inventory is large.',
            'HIGH': 'Begin inventory review and pilot ML-KEM/ML-DSA replacements.',
            'MEDIUM': 'Schedule migration before 2030 deprecation window.',
            'LOW': 'Monitor; document crypto usage in CI with pqscan.',
        }[priority],
        'pqc_replacements': {'RSA/ECDH key exchange': 'ML-KEM (FIPS 203)', 'ECDH': 'ML-KEM or X25519 hybrid',
                             'RSA/ECDSA/EdDSA signatures': 'ML-DSA (FIPS 204)', 'hash signatures': 'SLH-DSA (FIPS 205)'},
        'findings': findings,
    }

def render_console(cbom):
    s = cbom['summary']
    print(f"\n pqscan — CBOM Report")
    print(f" Target: {cbom['target']}")
    print(f" Files scanned: {s['files_with_crypto']} of {cbom['files_scanned']} contain cryptography")
    print(f" {s['vulnerable']} vulnerable | {s['transition']} transition | {s['pqc_or_safe']} PQC/safe")
    print(f" Migration priority: {s['migration_priority']}")
    print(f" {cbom['recommendation']}\n")
    for f in cbom['findings'][:40]:
        tag = {'VULNERABLE': '[VULN]', 'TRANSITION': '[TRANS]', 'SAFE': '[SAFE] '}[f['severity']]
        print(f" {tag} {f['file']}:{f['line']}  {f['match'][:90]}")
    if len(cbom['findings']) > 40:
        print(f" ... and {len(cbom['findings']) - 40} more (use --format json for full report)")

def render_html(cbom):
    rows = ''.join(
        f"<tr class='{f['severity'].lower()}'><td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['file'])}:{f['line']}</td><td>{html.escape(f['match'])}</td></tr>"
        for f in cbom['findings'])
    s = cbom['summary']
    return f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>pqscan CBOM Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:40px;color:#111}}
h1{{font-size:22px}} .meta{{color:#666;font-size:13px}}
.cards{{display:flex;gap:16px;margin:20px 0}}
.card{{border:1px solid #ddd;border-radius:10px;padding:14px 22px}}
.vuln .num{{color:#c0392b;font-size:32px;font-weight:700}}
.trans .num{{color:#b8860b;font-size:32px;font-weight:700}}
.safe .num{{color:#1e8449;font-size:32px;font-weight:700}}
.priority{{font-size:18px;font-weight:600;margin:10px 0}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin-top:16px}}
td,th{{border-bottom:1px solid #eee;padding:6px 10px;text-align:left}}
tr.vulnerable td:first-child{{color:#c0392b;font-weight:600}}
tr.transition td:first-child{{color:#b8860b;font-weight:600}}
tr.safe td:first-child{{color:#1e8449;font-weight:600}}
</style></head><body>
<h1>pqscan — Cryptographic Bill of Materials</h1>
<div class='meta'>Target: {html.escape(cbom['target'])} &middot; Scanned: {cbom['scanned_at']} &middot; Standard: {html.escape(cbom['standard'])}</div>
<div class='cards'>
<div class='card vuln'><div class='num'>{s['vulnerable']}</div>Vulnerable findings</div>
<div class='card trans'><div class='num'>{s['transition']}</div>Transition items</div>
<div class='card safe'><div class='num'>{s['pqc_or_safe']}</div>PQC / safe</div>
</div>
<div class='priority'>Migration priority: {s['migration_priority']} — {html.escape(cbom['recommendation'])}</div>
<table><tr><th>Severity</th><th>Location</th><th>Evidence</th></tr>{rows}</table>
</body></html>"""

def main():
    ap = argparse.ArgumentParser(prog='pqscan', description='Post-quantum crypto inventory scanner (CBOM generator)')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sp = sub.add_parser('scan', help='scan a directory')
    sp.add_argument('path', help='directory to scan')
    sp.add_argument('--format', choices=['console', 'json', 'html'], default='console')
    sp.add_argument('--out', help='output file for json/html')
    args = ap.parse_args()
    findings, n = scan(args.path)
    cbom = build_cbom(findings, args.path, n)
    if args.format == 'console':
        render_console(cbom)
    elif args.format == 'json':
        out = json.dumps(cbom, indent=2)
        if args.out:
            with open(args.out, 'w', encoding='utf-8') as f:
                f.write(out)
        else:
            print(out)
        if args.out: print(f"CBOM written to {args.out}", file=sys.stderr)
    else:
        out = render_html(cbom)
        with open(args.out or 'cbom-report.html', 'w', encoding='utf-8') as f:
            f.write(out)
        print(f"HTML report written to {args.out or 'cbom-report.html'}", file=sys.stderr)

if __name__ == '__main__':
    main()