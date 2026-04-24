# EUDI ARF: Attestation Provider Roles for Private Companies

Analysis of how a private company (e.g. Mastercard) can participate in the EUDI ecosystem as an attestation provider, with focus on credential re-issuance.

## ARF Attestation Type Hierarchy

| Type | Provider | Trust Requirement | Legal Weight |
|------|----------|-------------------|-------------|
| **QEAA** (Qualified Electronic Attestation of Attributes) | Qualified Trust Service Provider (QTSP) | Must be in QEAA Provider Trusted List (ETSI TS 119 612) | Full legal recognition — RPs must accept |
| **PuB-EAA** (Public Body EAA) | Public sector body or designated agent | Must be in PuB-EAA Provider Trusted List | Equivalent to QEAA legally |
| **EAA** (non-qualified) | Any Trust Service Provider | Per applicable Rulebook — not required to be in ETSI trust list | Contractual/commercial trust |

*Source: ARF v1.5, Sections 3.5–3.7*

## Path 1: QEAA Provider (via QTSP certification)

### Can a private company become a QTSP?

**Yes.** Any entity — public or private — can apply for QTSP status.

### Process

1. **Conformity Assessment** — An accredited Conformity Assessment Body (CAB) audits the organization against eIDAS requirements
2. **National Notification** — The Member State's supervisory body (e.g. ANSSI in France, BSI in Germany) grants "qualified" status
3. **Trusted List Publication** — The QTSP is added to the national Trusted List, which feeds into the EU LOTL (List of Trusted Lists)

*ARF Section 3.11: "Conformity Assessment Bodies (CAB) are accredited public or private bodies that have been accredited to carry out the conformity assessment of a QTSP and the qualified trust services it provides."*

### What a QTSP can do

As a QEAA Provider, the company can:
- Issue **Qualified Electronic Attestations of Attributes** that all EU Relying Parties must accept
- Access **Authentic Source interfaces** mandated by Art.45e (governments must provide these to QEAA Providers)
- Issue attestations about attributes like address, age, gender, civil status, nationality, qualifications, licenses, financial data

*ARF Section 3.9: "Authentic Sources are... required to provide interfaces to QEAA Providers to verify the authenticity of [attributes], either directly or via designated intermediaries recognised at national level."*

### Re-issuance model as QTSP

```
Authentic Source (e.g. Aadhaar/UIDAI)  ──verify attributes──►  QTSP (e.g. Mastercard)
                                                                      │
                                                               issue QEAA to wallet
```

This is not "re-issuing" the original credential — it's issuing a **new qualified attestation** based on verified source data. But the legal effect is equivalent: RPs must accept it under eIDAS.

### Timeline & Investment

- **12–18 months** for audit and certification
- Significant compliance investment (security, processes, auditing)
- Must maintain ongoing conformity (annual assessments)

## Path 2: PuB-EAA Provider

**Not directly available to private companies.**

PuB-EAAs must be "issued by or on behalf of a public body responsible for an authentic source" (ARF Section 3.6).

However, a government could **designate** a private company to act "on behalf of" a public body. This is a contractual/political arrangement. The designated entity would need to meet the same technical requirements.

## Path 3: EAA Provider (non-qualified)

### Available immediately, no certification needed

*ARF Section 3.7: "EAAs can be provided by any Trust Service Provider... other legal or contractual frameworks than eIDAS mostly govern the rules for provision, use and recognition of EAAs. Those other frameworks may cover policy areas such as educational credentials, **digital payments**."*

The ARF **explicitly mentions digital payments** as a domain for non-qualified EAAs.

### What this means for Mastercard

- Can issue EAAs today under existing card scheme rules
- Trust model governed by Mastercard network rules rather than ETSI trust lists
- RPs in the payments ecosystem accept based on commercial trust, not legal mandate
- No QTSP certification required
- Must comply with EUDI Wallet interface specifications (OID4VCI)

### Limitations

- Non-qualified EAAs don't have the legal presumption of correctness
- Relying Parties are not legally required to accept them
- Not listed in ETSI Trusted Lists (but can be in scheme-specific trust lists)
- Each Rulebook defines its own trust requirements

## Strategic Summary

| Path | Timeline | Legal Weight | Fit for Payments Company |
|------|----------|-------------|--------------------------|
| **EAA Provider** | Immediate | Commercial/contractual trust | Strong — payments explicitly mentioned in ARF |
| **QTSP → QEAA Provider** | 12–18 months | Full EU legal recognition | Viable — significant compliance investment |
| **PuB-EAA** | N/A directly | Government-level | Only via government designation |

### Recommended approach

1. **Short-term:** Operate as an EAA Provider for payments domain — issue "Mastercard Verified Identity" attestations based on verified presentations from government wallets. Trust governed by card scheme rules.

2. **Long-term:** Pursue QTSP certification for broader legal acceptance across the EU. This positions the company to access Authentic Source APIs mandated by Art.45e and issue QEAAs that all RPs must accept.

### The bridge pattern maps directly to EAA Provider

The credential sync bridge we designed implements this model:
- Android wallet presents government-issued credential (PID/PuB-EAA) → bridge verifies
- Bridge (Mastercard as EAA Provider) issues its own attestation with the verified claims
- Web wallet holds the EAA, can present to RPs in the payments ecosystem
- Claim enrichment (adding payment-specific attributes) adds value beyond simple re-issuance

## ARF References

- **Section 3.5** — QEAA Providers (QTSP requirements)
- **Section 3.6** — PuB-EAA Providers (public body requirement)
- **Section 3.7** — EAA Providers (any TSP, payments mentioned)
- **Section 3.9** — Authentic Sources (mandatory interfaces for QEAA Providers)
- **Section 3.11** — Conformity Assessment Bodies
- **OIA_13** — RP validation of QEAA signatures via ETSI trust lists
- **OIA_15** — RP validation of EAA signatures per applicable Rulebook
- **BR_11** — Attestation Providers must support re-issuance sessions
- **Topic 12** — Attestation Rulebooks (defines trust requirements per attestation type)
