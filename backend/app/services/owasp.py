import re

OWASP_BY_CWE = {
    79: "A03 Injection", 89: "A03 Injection", 78: "A03 Injection", 94: "A03 Injection",
    22: "A01 Broken Access Control", 352: "A01 Broken Access Control",
    200: "A01 Broken Access Control", 639: "A01 Broken Access Control",
    327: "A02 Cryptographic Failures", 319: "A02 Cryptographic Failures",
    16: "A05 Security Misconfiguration", 693: "A05 Security Misconfiguration",
    1021: "A05 Security Misconfiguration", 548: "A05 Security Misconfiguration",
    1104: "A06 Vulnerable and Outdated Components",
    287: "A07 Identification and Authentication Failures",
    798: "A07 Identification and Authentication Failures",
    918: "A10 Server-Side Request Forgery",
}

OWASP_BY_TAG = {
    "xss": "A03 Injection", "sqli": "A03 Injection", "rce": "A03 Injection",
    "lfi": "A01 Broken Access Control", "exposure": "A05 Security Misconfiguration",
    "misconfig": "A05 Security Misconfiguration",
    "default-login": "A07 Identification and Authentication Failures",
    "ssrf": "A10 Server-Side Request Forgery",
    "cve": "A06 Vulnerable and Outdated Components",
}


def owasp_for(cwe="", tags=None):
    for n in re.findall(r"\d+", str(cwe or "")):
        if int(n) in OWASP_BY_CWE:
            return OWASP_BY_CWE[int(n)]
    for t in tags or []:
        if str(t).lower() in OWASP_BY_TAG:
            return OWASP_BY_TAG[str(t).lower()]
    return "Uncategorised"
