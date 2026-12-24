# Regulatory sources and editions

[NIST CSF 2.0](NIST.md) lists the publication, fingerprint and draft evidence links.

The fingerprints below identify the original files reviewed locally. A publisher may replace a download or personalize a licensed copy. Check the edition, printed pages and hash before relying on a mapping. A matching hash alone cannot authenticate the publisher.

## ANCS

**[Référentiel d’Audit de la Sécurité des Systèmes d’Information](https://www.ancs.tn/sites/default/files/Referentiel_Audit%203.1.pdf)** · Agence nationale de la cybersécurité, version 3.1, 18 September 2023. The revision history appears on the cover.

| ANCS reference | Printed pages | ANCS reference | Printed pages |
|---|---|---|---|
| 5.17 | 16–19 | 5.18 | 19–20 |
| 8.2 | 63–64 | 8.5 | 67–68 |
| 8.7 | 69–72 | 8.8 | 72–74 |
| 8.9 | 74 | 8.15 | 79 |
| 8.20 | 86–87 | 8.24 | 89–90 |

SHA-256 `78eec45e9a732850ffb5ea9460af9269b32c7d7d2c7cd4252f7e5e0e3c7d816a`

**[Modèle de Rapport d’Audit de la Sécurité des Systèmes d’Information](https://www.ancs.tn/sites/default/files/2024-04/Modele%20rapport%202.1.pdf)** · ANCS, version 2.1, 18 September 2023. See the cover for the revision history. This 21-page template provides reporting context only.

SHA-256 `94f8ed95908754c282d242855f29707aa14e1e6fae93812b84f5cd41579f36fe`

The [ANCS legal notice](https://ancs.tn/index.php/fr/mentions-legales) reserves copyright. No explicit permission to redistribute either guide was found. Use the publisher links above.

## Tunisian legislation

**[Décret-loi n° 2023-17 du 11 mars 2023, relatif à la cybersécurité](https://www.ancs.tn/sites/default/files/D%C3%A9cret-loi2023_17-fr.pdf)** · Journal officiel de la République tunisienne, no. 26, 11 March 2023, pp. 534–539, articles 1–31. This is legal context. The engine makes no article-level finding.

Original PDF SHA-256 `721854aaccf7690f5842797766e65cd1ced03cff63039a3442a30122dc8fcbb0`

[French legislative text](sources/public/Decret_Loi_2023_17.txt) · Unofficial UTF-8 extraction of the decree only. Line breaks and bullet formatting may differ. Consult the official publication for legal use.

The [Tunisian copyright law, as amended in 2009](https://www.wipo.int/wipolex/fr/legislation/details/21148) excludes official legislative texts and their official translations from copyright protection. The original PDF and its metadata remain private.

## ISO/IEC 27001:2022

**[Sécurité de l'information, cybersécurité et protection de la vie privée — Systèmes de management de la sécurité de l'information — Exigences](https://www.iso.org/fr/standard/27001)** · ISO/IEC, third edition, October 2022, French. Annex A starts on printed page 12. The identifiers below use the Annex A prefix.

| Printed page | PDF page | References reviewed for mapping |
|---|---|---|
| 17 | 23 | A.8.2, A.8.5, A.8.7, A.8.8 |
| 18 | 24 | A.8.9, A.8.15 |
| 19 | 25 | A.8.20, A.8.24 |

SHA-256 `1abd075cda1ea0016b0c90bba3d7fd694dbdc93319fa1c298cd0c47683660db3`

Obtain an authorized copy through [ISO](https://www.iso.org/standard/27001) or your national standards body. Follow your licence for storage and use. No ISO document, extract or approval ledger is distributed.

## Assessment and risk references

The [control reference table](assessment-v1.1.md) identifies ANCS v3.1 and ISO/IEC 27002:2022 pages. The [risk guide](risk-v1.1.md) cites ISO/IEC 27005:2018, superseded by ISO/IEC 27005:2022. Keep licensed copies private and follow their distribution terms.

## Local configuration

From the repository root, create the private directories and save the authorized originals under the exact names below.

```powershell
New-Item -ItemType Directory -Force -Path docs/sources/iso,docs/sources/ancs,docs/sources/review
# After saving the files
Get-FileHash docs/sources/iso/ISO27001-2022.pdf -Algorithm SHA256
Get-FileHash docs/sources/ancs/ANCS_Referentiel_Audit_v3.1.pdf -Algorithm SHA256
cyberaudit unified frameworks --sources docs/sources --revisions
```

Pass `--sources docs/sources` to [unified build](UNIFIED.md). The built-in ISO rules require the exact reviewed PDF. If your authorized copy differs, keep it intact and independently review its identifiers and pagination.

The optional private `iso/catalog.json` replaces the built-in ISO catalog. Follow the [ISOCatalog schema](../src/cyberaudit/unified/frameworks.py) with the actual PDF digest and independently authored notes. Never substitute a digest to inherit a prior review.

The [native catalog](../src/cyberaudit/ancs.json), [Annex A review questions](../src/cyberaudit/unified/annex.py) and [mapping tables](FRAMEWORKS.md) document the rules. Verification requires matching files and revision-specific owner decisions. Automated links require human review.
