package io.github.ccch1mneyyy.dsh_app.account_agents

import androidx.webkit.ProfileStore
import androidx.webkit.WebViewFeature
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * ProfileStore 桥(期1b 诚实改标):仅原生 ProfileStore 方法通道,
 * 未绑定 WebView、未实现登录面。每账号独占 profile,不支持
 * MULTI_PROFILE 的设备 fail-closed 整功能关闭(D-9),禁止共享
 * 默认 profile 兜底。cookie 只经 per-profile CookieManager 读,
 * Dart 侧 captureCookieToVault 是唯一出口(绑门/渠道/域)。
 */
class AccountProfilePlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private lateinit var methods: MethodChannel

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methods = MethodChannel(binding.binaryMessenger, CHANNEL).also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methods.setMethodCallHandler(null)
    }

    private val supported: Boolean
        get() = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isSupported" -> result.success(supported)
            "createProfile", "deleteProfile", "listProfiles", "getCookies" -> {
                if (!supported) {
                    result.error("MULTI_PROFILE_UNSUPPORTED", "device webview lacks multi-profile", null)
                    return
                }
                try {
                    val store = ProfileStore.getInstance()
                    when (call.method) {
                        "createProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            if (store.getProfile(name) == null) store.getOrCreateProfile(name)
                            result.success(true)
                        }
                        "deleteProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            result.success(store.deleteProfile(name))
                        }
                        "listProfiles" -> result.success(store.allProfileNames.toList())
                        "getCookies" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val url = call.argument<String>("url") ?: return result.error("BAD_ARG", null, null)
                            val profile = store.getProfile(name)
                                ?: return result.error("PROFILE_MISSING", name, null)
                            result.success(profile.cookieManager.getCookie(url))
                        }
                    }
                } catch (e: Exception) {
                    result.error("PROFILE_ERROR", e.message, null)
                }
            }
            else -> result.notImplemented()
        }
    }

    companion object {
        const val CHANNEL = "dsh/account_profiles"
    }
}
