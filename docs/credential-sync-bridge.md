# Credential Sync: EUDI Android Wallet → Web Wallet

## Problem

The EUDI Android wallet stores credentials with non-extractable private keys (Android StrongBox). Credentials cannot be directly cloned to a web wallet.

## Solution: Re-issuance Bridge

A bridge service verifies credentials from the Android wallet via OpenID4VP, extracts the claims, and re-issues equivalent credentials to the walt.id web wallet via OpenID4VCI — bound to the web wallet's own keys.

```
Android Wallet  ──OpenID4VP──►  verifier-api2 (bridge verifier)
                                      │
                                      │ extract verified claims
                                      ▼
                                issuer-api (bridge issuer tenant)
                                      │
                                      │ credential offer URI
                                      ▼
                                wallet-api (web wallet accepts offer)
```

### Components (all existing walt.id services)

| Component | Role | Endpoint |
|-----------|------|----------|
| **verifier-api2** | Receives and validates OID4VP presentation from Android wallet | `POST /verification-session/create` |
| **issuer-api** | Re-issues credentials with bridge issuer's key | `POST /issuers/{bridge-id}/openid4vc/sd-jwt/issue` |
| **wallet-api** | Accepts credential offer into web wallet | `POST /wallet/{id}/exchange/useOfferRequest` |
| **Bridge script** | Orchestrates the three API calls | `credential-sync.sh` |

### Flow Detail

1. Bridge script creates a verification session on verifier-api2 with a DCQL query requesting India VCTs
2. Displays the `openid4vp://` URL as a QR code for the Android wallet to scan
3. Android wallet presents credentials (standard cross-device OID4VP flow)
4. Bridge script polls until session status = `SUCCESSFUL`
5. Extracts verified claims from `presentedCredentials` in session response
6. POSTs issuance request to issuer-api bridge tenant with extracted claims
7. Receives credential offer URI, pushes it to wallet-api

### Re-issued Credential vs Original

| Aspect | Original credential | Bridge re-issued credential |
|--------|--------------------|-----------------------------|
| **Issuer** | Original authority (e.g. India tenant) | Bridge issuer tenant |
| **Signing key** | Original issuer's key | Bridge tenant's key |
| **Holder binding (`cnf`)** | Android StrongBox key | Web wallet's WebCrypto key |
| **Claim values** | From authentic source | Identical — copied from verified presentation |
| **VCT** | e.g. `urn:in:gov:aadhaar:pid:1` | Same |
| **Format** | `dc+sd-jwt` | Same |

### Claim Enrichment

Since the bridge script controls the issuance request body, it can inject additional claims before re-issuance:

- **Provenance metadata** — `synced_at`, `source_issuer` fields
- **Cross-credential composition** — combine claims from multiple credentials (e.g. Aadhaar + PAN) into one
- **Derived claims** — compute `age_over_18` from `date_of_birth`, normalize formats
- **Enrichment** — add business-specific attributes (e.g. `payment_eligible`, `risk_score`)

### Trust Implications

- The re-issued credential is signed by the bridge issuer, **not** the original issuer
- Verifiers checking ETSI trust lists will **not** find the bridge issuer
- Verifiers that only validate SD-JWT signatures and check claim values will accept it
- For demo: add bridge issuer cert to the verifier's trust config or disable trust list validation

## Key Files

- **Verification session schema:** `waltid-libraries/protocols/waltid-openid4vp-verifier/src/commonMain/kotlin/id/walt/openid4vp/verifier/data/VerificationSessionSetupData.kt`
- **Session response schema:** `waltid-libraries/protocols/waltid-openid4vp-verifier/src/commonMain/kotlin/id/walt/openid4vp/verifier/data/Verification2Session.kt`
- **Wallet exchange endpoint:** `waltid-services/waltid-wallet-api/src/main/kotlin/id/walt/webwallet/web/controllers/exchange/ExchangeController.kt`
- **Issuer tenant setup pattern:** `docker-compose/scripts/setup-issuers.sh`
- **Credential config (India VCTs):** `docker-compose/issuer-api/config/credential-issuer-metadata.conf`
