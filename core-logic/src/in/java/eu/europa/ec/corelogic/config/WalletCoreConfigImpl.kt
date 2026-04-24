package eu.europa.ec.corelogic.config

import android.content.Context
import eu.europa.ec.corelogic.BuildConfig
import eu.europa.ec.corelogic.model.DocumentIdentifier
import eu.europa.ec.eudi.wallet.EudiWalletConfig
import eu.europa.ec.eudi.wallet.document.CreateDocumentSettings.CredentialPolicy
import eu.europa.ec.eudi.wallet.issue.openid4vci.OpenId4VciManager
import eu.europa.ec.eudi.wallet.transfer.openId4vp.ClientIdScheme
import eu.europa.ec.eudi.wallet.transfer.openId4vp.Format
import eu.europa.ec.resourceslogic.R
import kotlin.time.Duration.Companion.seconds

internal class WalletCoreConfigImpl(
    private val context: Context
) : WalletCoreConfig {

    private var _config: EudiWalletConfig? = null

    override val config: EudiWalletConfig
        get() {
            if (_config == null) {
                _config = EudiWalletConfig {
                    configureDocumentKeyCreation(
                        userAuthenticationRequired = false,
                        userAuthenticationTimeout = 30.seconds,
                        useStrongBoxForKeys = true
                    )
                    configureOpenId4Vp {
                        withClientIdSchemes(
                            listOf(
                                ClientIdScheme.X509SanDns,
                                ClientIdScheme.X509Hash
                            )
                        )
                        withSchemes(
                            listOf(
                                BuildConfig.OPENID4VP_SCHEME,
                                BuildConfig.EUDI_OPENID4VP_SCHEME,
                                BuildConfig.MDOC_OPENID4VP_SCHEME,
                                BuildConfig.HAIP_OPENID4VP_SCHEME
                            )
                        )
                        withFormats(
                            Format.MsoMdoc.ES256, Format.SdJwtVc.ES256
                        )
                    }

                    configureReaderTrustStore(
                        context,
                        R.raw.pidissuerca02_cz,
                        R.raw.pidissuerca02_ee,
                        R.raw.pidissuerca02_eu,
                        R.raw.pidissuerca02_lu,
                        R.raw.pidissuerca02_nl,
                        R.raw.pidissuerca02_pt,
                        R.raw.pidissuerca02_ut,
                        R.raw.dc4eu,
                        R.raw.r45_staging,
                        R.raw.test_pid_issuer,
                        R.raw.in_issuer_iaca,
                        R.raw.au_issuer_iaca,
                        R.raw.verifier_example_com,
                        R.raw.verifier2_theaustraliahack,
                        R.raw.rp_theaustraliahack,
                        R.raw.in_rp_digilocker,
                        R.raw.de_rp_bsi
                    )
                }
            }
            return _config!!
        }

    override val vciConfig: List<OpenId4VciManager.Config>
        get() = listOf(
            OpenId4VciManager.Config.Builder()
                .withIssuerUrl(issuerUrl = "https://issuer.theaustraliahack.com/issuers/94da79a8-15d2-4060-a4db-69b01a8057d2/draft13")
                .withClientAuthenticationType(OpenId4VciManager.ClientAuthenticationType.None(clientId = "eudi-wallet-in"))
                .withAuthFlowRedirectionURI(BuildConfig.ISSUE_AUTHORIZATION_DEEPLINK)
                .withParUsage(OpenId4VciManager.Config.ParUsage.IF_SUPPORTED)
                .withDPoPUsage(OpenId4VciManager.Config.DPoPUsage.Disabled)
                .build()
        )

    override val documentIssuanceConfig: DocumentIssuanceConfig
        get() = DocumentIssuanceConfig(
            defaultRule = DocumentIssuanceRule(
                policy = CredentialPolicy.RotateUse,
                numberOfCredentials = 100
            ),
            documentSpecificRules = mapOf(
                DocumentIdentifier.MdocPid to DocumentIssuanceRule(
                    policy = CredentialPolicy.RotateUse,
                    numberOfCredentials = 100
                ),
                DocumentIdentifier.SdJwtPid to DocumentIssuanceRule(
                    policy = CredentialPolicy.RotateUse,
                    numberOfCredentials = 100
                ),
                DocumentIdentifier.SdJwtAadhaarPid to DocumentIssuanceRule(
                    policy = CredentialPolicy.RotateUse,
                    numberOfCredentials = 100
                ),
                DocumentIdentifier.SdJwtPanCard to DocumentIssuanceRule(
                    policy = CredentialPolicy.RotateUse,
                    numberOfCredentials = 100
                ),
                DocumentIdentifier.SdJwtDrivingLicence to DocumentIssuanceRule(
                    policy = CredentialPolicy.RotateUse,
                    numberOfCredentials = 100
                ),
            )
        )

    override val rpCertificatesUrl: String
        get() = "https://verifier2.theaustraliahack.com/.well-known/rp-certificates"

    override val walletProviderHost: String
        get() = "https://dev.wallet-provider.eudiw.dev"
}
