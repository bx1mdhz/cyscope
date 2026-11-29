"""EN / FR / AR strings for main UI labels."""
STRINGS = {
    "en": {"dashboard": "Dashboard", "assets": "Assets", "vulnerabilities": "Vulnerabilities", "remediation": "Remediation",
           "scans": "Scans", "reports": "Reports", "settings": "Settings", "audit_log": "Audit Log", "clients": "Clients / Workspaces",
           "logout": "Logout", "login": "Login", "posture": "Security Posture", "open_findings": "Open findings",
           "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
           "executive_summary": "Executive Summary", "language": "Language"},
    "fr": {"dashboard": "Tableau de bord", "assets": "Actifs", "vulnerabilities": "Vulnérabilités", "remediation": "Remédiation",
           "scans": "Scans", "reports": "Rapports", "settings": "Paramètres", "audit_log": "Journal d'audit", "clients": "Clients / Espaces",
           "logout": "Déconnexion", "login": "Connexion", "posture": "Posture de sécurité", "open_findings": "Résultats ouverts",
           "critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible",
           "executive_summary": "Résumé exécutif", "language": "Langue"},
    "ar": {"dashboard": "لوحة التحكم", "assets": "الأصول", "vulnerabilities": "الثغرات", "remediation": "الإصلاح",
           "scans": "عمليات الفحص", "reports": "التقارير", "settings": "الإعدادات", "audit_log": "سجل التدقيق", "clients": "العملاء / مساحات العمل",
           "logout": "تسجيل الخروج", "login": "تسجيل الدخول", "posture": "الوضع الأمني", "open_findings": "نتائج مفتوحة",
           "critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة",
           "executive_summary": "ملخص تنفيذي", "language": "اللغة"},
}


def t(lang, key):
    return STRINGS.get(lang, STRINGS["en"]).get(key, key)
