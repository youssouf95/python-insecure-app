#!/usr/bin/env python3
"""Triage automatise des vulnerabilites SCA (challenge 9.4).

Score = Contexte de l'actif (1-3) x Severite CVSS (1-3) x Exploitabilite (0-3)
puis classement P0 a P4 avec le SLA associe.

Utilisation :
  python triage.py cves.json                         # donnees mockees
  python triage.py --trivy trivy.json --context 3    # sortie JSON de Trivy
  python triage.py cves.json --kev kev.json          # statut KEV depuis le catalogue CISA
  python triage.py cves.json --fail-on P0            # code retour 1 si un P0 existe (CI)

Bibliotheque standard uniquement : aucun pip install necessaire.
"""

import argparse
import json
import sys

# --- Matrice de priorisation : (score minimum, priorite, SLA) -----------------
# Lue de haut en bas : la premiere ligne dont le score minimum est atteint gagne.
PRIORITIES = [
    (18, "P0", "< 24h (arret / WAF / patch d'extreme urgence)"),
    (12, "P1", "7 jours (sprint en cours)"),
    (6, "P2", "30 jours (prochaine release)"),
    (2, "P3", "90 jours (backlog technique)"),
    (0, "P4", "Ferme (faux positif ou non atteignable)"),
]


def cvss_factor(cvss):
    """Severite CVSS (0-10) ramenee sur 1-3."""
    if cvss >= 9.0:   # CRITICAL
        return 3
    if cvss >= 7.0:   # HIGH
        return 2
    return 1          # MEDIUM / LOW


def exploit_factor(vuln):
    """Exploitabilite sur 0-3.

    0 : non atteignable / faux positif (analyse d'atteignabilite)
    3 : presente dans le catalogue CISA KEV (exploitee en conditions reelles)
    2 : exploit public / preuve de concept disponible
    1 : theorique, aucun exploit connu
    """
    if not vuln.get("reachable", True):
        return 0
    if vuln.get("in_cisa_kev"):
        return 3
    if vuln.get("public_exploit"):
        return 2
    return 1


def classify(score):
    for minimum, priority, sla in PRIORITIES:
        if score >= minimum:
            return priority, sla
    return PRIORITIES[-1][1], PRIORITIES[-1][2]


def triage(vulns):
    results = []
    for v in vulns:
        context = int(v.get("asset_context", 2))
        if context not in (1, 2, 3):
            raise ValueError(f"{v['cve_id']} : asset_context doit valoir 1, 2 ou 3")
        sev = cvss_factor(float(v.get("cvss", 0)))
        exp = exploit_factor(v)
        score = context * sev * exp
        priority, sla = classify(score)
        results.append({**v, "f_ctx": context, "f_sev": sev, "f_exp": exp,
                        "score": score, "priority": priority, "sla": sla})
    # Tri par priorite decroissante : score le plus haut d'abord, puis CVSS
    results.sort(key=lambda r: (-r["score"], -float(r.get("cvss", 0))))
    return results


# --- Entrees ------------------------------------------------------------------
def load_mock(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def best_cvss(trivy_vuln):
    """Score CVSS v3 de Trivy : NVD en priorite, sinon le premier fournisseur."""
    sources = trivy_vuln.get("CVSS") or {}
    for name in ["nvd"] + list(sources):
        score = (sources.get(name) or {}).get("V3Score")
        if score:
            return float(score)
    # Pas de score : on se rabat sur le libelle de severite de Trivy
    return {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 2.0}.get(
        trivy_vuln.get("Severity", ""), 0.0)


def load_trivy(path, context):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    vulns = []
    for result in report.get("Results") or []:
        for tv in result.get("Vulnerabilities") or []:
            vulns.append({
                "cve_id": tv["VulnerabilityID"],
                "package": tv.get("PkgName", "?"),
                "installed_version": tv.get("InstalledVersion", "?"),
                "fixed_version": tv.get("FixedVersion") or "aucun",
                "cvss": best_cvss(tv),
                "asset": result.get("Target", "?"),
                "asset_context": context,
                # Trivy ne dit rien de l'exploitation : par defaut "theorique".
                # --kev permet d'enrichir avec le catalogue CISA.
                "public_exploit": False,
                "reachable": True,
            })
    return vulns


def apply_kev(vulns, kev_path):
    """Marque in_cisa_kev a partir du catalogue CISA telecharge."""
    with open(kev_path, encoding="utf-8") as f:
        kev_ids = {v["cveID"] for v in json.load(f)["vulnerabilities"]}
    for v in vulns:
        v["in_cisa_kev"] = v["cve_id"] in kev_ids


# --- Sortie -------------------------------------------------------------------
COLORS = {"P0": "\033[1;97;41m", "P1": "\033[1;91m", "P2": "\033[1;93m",
          "P3": "\033[1;94m", "P4": "\033[1;92m"}
RESET = "\033[0m"


def print_table(results, use_color):
    cols = [("Prio", "priority"), ("Score", "score"), ("CVE", "cve_id"),
            ("Paquet", "package"), ("Install.", "installed_version"),
            ("Corrige", "fixed_version"), ("CVSS", "cvss"),
            ("Ctx x Sev x Exp", "calc"), ("Actif", "asset"), ("SLA", "sla")]
    rows = []
    for r in results:
        row = dict(r, calc=f"{r['f_ctx']} x {r['f_sev']} x {r['f_exp']}")
        rows.append([str(row[key]) for _, key in cols])
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, (h, _) in enumerate(cols)]

    def line(cells):
        return " | ".join(c.ljust(w) for c, w in zip(cells, widths))

    print(line([h for h, _ in cols]))
    print("-+-".join("-" * w for w in widths))
    for r, row in zip(results, rows):
        text = line(row)
        if use_color:
            text = COLORS[r["priority"]] + text[:widths[0]] + RESET + text[widths[0]:]
        print(text)

    print()
    counts = {p: 0 for _, p, _ in PRIORITIES}
    for r in results:
        counts[r["priority"]] += 1
    print("Synthese : " + "  ".join(f"{p}={n}" for p, n in counts.items())
          + f"  (total {len(results)})")


def main():
    parser = argparse.ArgumentParser(description="Triage SCA : score de risque et priorite P0-P4")
    parser.add_argument("input", nargs="?", help="fichier JSON de vulnerabilites mockees")
    parser.add_argument("--trivy", help="rapport Trivy au format JSON (trivy fs --format json)")
    parser.add_argument("--context", type=int, choices=(1, 2, 3), default=2,
                        help="contexte de l'actif pour un rapport Trivy (defaut 2)")
    parser.add_argument("--kev", help="catalogue CISA KEV (known_exploited_vulnerabilities.json)")
    parser.add_argument("--fail-on", choices=[p for _, p, _ in PRIORITIES],
                        help="code retour 1 si une vulnerabilite de cette priorite ou plus grave existe")
    parser.add_argument("--no-color", action="store_true", help="desactive les couleurs")
    args = parser.parse_args()

    if bool(args.input) == bool(args.trivy):
        parser.error("donner soit un fichier mocke, soit --trivy")

    vulns = load_trivy(args.trivy, args.context) if args.trivy else load_mock(args.input)
    if args.kev:
        apply_kev(vulns, args.kev)

    results = triage(vulns)
    if not results:
        print("Aucune vulnerabilite a trier.")
        return 0
    print_table(results, use_color=sys.stdout.isatty() and not args.no_color)

    if args.fail_on:
        order = [p for _, p, _ in PRIORITIES]
        threshold = order.index(args.fail_on)
        blocking = [r for r in results if order.index(r["priority"]) <= threshold]
        if blocking:
            print(f"\nQuality Gate : {len(blocking)} vulnerabilite(s) {args.fail_on} ou plus grave -> echec")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
