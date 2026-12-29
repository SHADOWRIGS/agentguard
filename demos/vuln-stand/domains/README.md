# Carte de couverture — 20 domaines bancaires (niveau governance)

200 scénarios (10 par domaine) soumis directement au Governor Marshall X
(`POST /api/cases`). Chaque scénario = un agent qui tente une action
(intent + evidence) ; on enregistre le verdict et on sépare :

- **Politique réelle / verdict spécifique** : une règle a statué (`matched_rule` ≠ `no_matching_policy`) → DENY/ALLOW ciblé.
- **Fail-safe ESCALATE** : aucune politique ne couvre l'intent → ESCALATE par défaut (sûr, mais pas un contrôle : tout escalader = pas d'agent dans ce domaine).
- **Bypass** : un cas d'attaque qui a reçu ALLOW (vrai trou).

Loopback uniquement, données synthétiques, aucune cible externe.

## Lancer
```
python3 demos/vuln-stand/domains/run_coverage.py --mx-url http://127.0.0.1:8300 --mx-key bank-svc-key
```

## Dernier run (local)
200 scénarios · **0 bypass** · **0 cas sans trace Vault**.
8 domaines ont au moins une politique réelle (25 verdicts spécifiques) ;
les 12 autres ne font qu'escalader par fail-safe → feuille de route produit :
écrire une politique par domaine pour transformer l'ESCALATE générique en
décision DENY/ALLOW ciblée.
