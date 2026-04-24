package eu.europa.ec.businesslogic.config

import android.content.Context
import eu.europa.ec.eudi.rqesui.infrastructure.config.EudiRQESUiConfig

class ConfigLogicImpl(val context: Context) : ConfigLogic {
    override val appFlavor: AppFlavor
        get() = AppFlavor.AU

    override val rqesConfig: EudiRQESUiConfig
        get() = RQESConfigImpl(context)

    override val changelogUrl: String?
        get() = null
}
