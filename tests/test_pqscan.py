import tempfile
import unittest
from pathlib import Path

import PQSCAN


class DetectionRuleTests(unittest.TestCase):
    def test_additional_rules_match_crypto_examples(self):
        cases = [
            ('x25519.X25519PrivateKey.generate()', 'Python', PQSCAN.VULNERABLE),
            ('x448.X448PrivateKey.generate()', 'Python', PQSCAN.VULNERABLE),
            ('padding.PKCS1v15()', 'Python', PQSCAN.VULNERABLE),
            ('padding.PSS(mgf=mgf)', 'Python', PQSCAN.VULNERABLE),
            ('jwt.encode(payload, key, algorithm="RS256")', 'Python', PQSCAN.VULNERABLE),
            ('rsa.RSAPublicNumbers(e, n)', 'Python', PQSCAN.VULNERABLE),
            ('ec.EllipticCurvePublicKey', 'Python', PQSCAN.VULNERABLE),
            ("crypto.createECDH('prime256v1')", 'JS/TS', PQSCAN.VULNERABLE),
            ('crypto.createDiffieHellman(2048)', 'JS/TS', PQSCAN.VULNERABLE),
            ('crypto.diffieHellman({ privateKey, publicKey })', 'JS/TS', PQSCAN.VULNERABLE),
            ("crypto.subtle.generateKey({ name: 'RSA-OAEP' }, true, ['encrypt'])", 'JS/TS', PQSCAN.VULNERABLE),
            ("crypto.subtle.importKey('jwk', data, { name: 'ECDSA' }, true, ['sign'])", 'JS/TS', PQSCAN.VULNERABLE),
            ('KeyFactory.getInstance("RSA")', 'Java', PQSCAN.VULNERABLE),
            ('Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', 'Java', PQSCAN.VULNERABLE),
            ('AlgorithmParameters.getInstance("EC")', 'Java', PQSCAN.VULNERABLE),
            ('NamedParameterSpec.X25519', 'Java', PQSCAN.VULNERABLE),
            ('rsa.EncryptOAEP(sha256, rand.Reader, pub, plaintext, nil)', 'Go', PQSCAN.VULNERABLE),
            ('tls.VersionTLS12', 'Go', PQSCAN.TRANSITION),
            ('ecdsa.SignASN1(rand, key, digest)', 'Go', PQSCAN.VULNERABLE),
            ('RSA_public_encrypt(len, from, to, rsa, padding)', 'C/C++', PQSCAN.VULNERABLE),
            ('ECDSA_sign(type, digest, len, sig, siglen, key)', 'C/C++', PQSCAN.VULNERABLE),
            ('DH_compute_key(secret, peer, dh)', 'C/C++', PQSCAN.VULNERABLE),
            ('EC_KEY_new_by_curve_name(curve)', 'C/C++', PQSCAN.VULNERABLE),
            ('RSA.Create()', 'C#', PQSCAN.VULNERABLE),
            ('ECDiffieHellmanCng()', 'C#', PQSCAN.VULNERABLE),
            ('DSA.Create()', 'C#', PQSCAN.VULNERABLE),
            ('HostKeyAlgorithms ssh-rsa,ssh-ed25519', 'Any', PQSCAN.VULNERABLE),
        ]
        for line, language, expected in cases:
            with self.subTest(line=line, language=language):
                self.assertIn(
                    expected,
                    [severity for severity, _ in PQSCAN.classify_line(line, language)],
                )

    def test_modern_tls_settings_are_not_flagged_as_transition(self):
        self.assertNotIn(
            PQSCAN.TRANSITION,
            [severity for severity, _ in PQSCAN.classify_line('ssl.PROTOCOL_TLS_CLIENT', 'Python')],
        )
        self.assertNotIn(
            PQSCAN.TRANSITION,
            [severity for severity, _ in PQSCAN.classify_line('ssl_protocols TLSv1.3;', 'Config')],
        )
        self.assertIn(
            PQSCAN.TRANSITION,
            [severity for severity, _ in PQSCAN.classify_line('ssl_protocols TLSv1.2;', 'Config')],
        )

    def test_csharp_file_extension_uses_csharp_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'Crypto.cs'
            source.write_text('using RSA = System.Security.Cryptography.RSA;\nRSA.Create();\n', encoding='utf-8')
            findings = PQSCAN.scan_file(str(source), source.name)
        self.assertTrue(any(item['severity'] == PQSCAN.VULNERABLE for item in findings))


if __name__ == '__main__':
    unittest.main()
