from cryptoradar.m1_discovery.models import CycloneDXCBOM

def assess_cbom(cbom: CycloneDXCBOM):
    report = []
    for comp in cbom.components:
        algo = comp.cryptoProperties.algorithmProperties
        name = comp.name
        desc = comp.description

        issues = []
        recommendations = []

        # 1. فحص الأمان الكلاسيكي
        if algo.classicalSecurityLevel < 112:
            issues.append(f"WEAK CLASSICAL SECURITY ({algo.classicalSecurityLevel} bits)")
            if algo.primitive == 'hash':
                recommendations.append("Upgrade immediately to SHA-256 or SHA-3.")
            elif algo.primitive == 'pke':
                recommendations.append("Upgrade immediately to at least RSA-3072 or ECC (e.g., X25519).")

        # 2. فحص الأمان الكمومي
        if algo.nistQuantumSecurityLevel == 0:
            issues.append("NOT QUANTUM SAFE (Vulnerable to Shor's/Grover's Algorithms)")
            if algo.primitive == 'pke':
                recommendations.append("Migrate to NIST PQC Standards: ML-KEM (Kyber) for Key Exchange or ML-DSA (Dilithium) for Signatures.")
            elif algo.primitive == 'hash':
                if algo.classicalSecurityLevel < 256:
                    recommendations.append("For quantum safety, use hash functions with at least 256-bit output (e.g., SHA-384, SHA-512).")

        if issues:
            report.append({
                "component": name,
                "location": desc,
                "issues": issues,
                "recommendations": recommendations
            })

    return report
