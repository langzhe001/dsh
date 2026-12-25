package io.github.ccch1mneyyy.dsh_app.diagnostics

import android.app.Activity
import io.flutter.plugin.common.MethodChannel

/**
 * System-IME evidence used to be collected over the privileged phone-control channel.
 * Stage C excluded that channel, so collection reports unsupported; the rest of the
 * diagnostics bundle is unaffected.
 */
internal class SystemImePrompt {
    fun attach(activity: Activity) {}
    fun detach() {}
    fun cancel() {}
    fun collect(result: MethodChannel.Result) {
        result.success(SystemImeEvidence.result("unsupported"))
    }
}
