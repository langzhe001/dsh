package io.github.ccch1mneyyy.dsh_app.account_agents

import androidx.webkit.ProfileStore
import androidx.webkit.WebViewFeature
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import android.content.Context
import java.net.URI

/**
 * ProfileStore 桥(期1b 诚实改标):仅原生 ProfileStore 方法通道,
 * 未绑定 WebView、未实现登录面。每账号独占 profile,不支持
 * MULTI_PROFILE 的设备 fail-closed 整功能关闭(D-9),禁止共享
 * 默认 profile 兜底。cookie 只经 per-profile CookieManager 读,
 * Dart 侧 captureCookieToVault 是唯一出口(绑门/渠道/域)。
 */
class AccountProfilePlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private lateinit var methods: MethodChannel
    private lateinit var appContext: Context

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        methods = MethodChannel(binding.binaryMessenger, CHANNEL).also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methods.setMethodCallHandler(null)
    }

    // 原生绑定:profileId -> channel 建时落盘,getCookies 核对绑定+
    // 渠道域白名单+https,gemini 原生阻断。绕过 Dart 直调也读不到。
    private val channelDomains = mapOf(
        "muse" to listOf("muse.ai", "meta.ai"),
        "hark" to listOf("hark.com"),
        "cue" to listOf("cue.im", "manus.im"),
        "xiaodou" to listOf("doubao.com"),
        "dot" to listOf("chatgpt.com"),
        "instinct" to listOf("instinct.com"),
        "grok" to listOf("x.com", "grok.com"),
        "custom" to emptyList(),
    )
    private fun bindings() = appContext.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)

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
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            if (channel == "gemini" || !channelDomains.containsKey(channel)) {
                                return result.error("CHANNEL_BLOCKED", channel, null)
                            }
                            val bound = bindings().getString(name, null)
                            if (bound != null && bound != channel) {
                                return result.error("PROFILE_CHANNEL_MISMATCH", bound, null)
                            }
                            if (store.getProfile(name) == null) store.getOrCreateProfile(name)
                            if (!bindings().edit().putString(name, channel).commit()) {
                                return result.error("BINDING_PERSIST_FAILED", null, null)
                            }
                            result.success(true)
                        }
                        "deleteProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val deleted = store.deleteProfile(name)
                            if (deleted) bindings().edit().remove(name).commit()
                            result.success(deleted)
                        }
                        "listProfiles" -> result.success(store.allProfileNames.toList())
                        "getCookies" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val url = call.argument<String>("url") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            if (channel == "gemini") return result.error("CHANNEL_BLOCKED", channel, null)
                            if (bindings().getString(name, null) != channel) {
                                return result.error("PROFILE_CHANNEL_MISMATCH", channel, null)
                            }
                            val uri = try { URI(url) } catch (e: Exception) { return result.error("BAD_URL", null, null) }
                            val host = uri.host?.lowercase() ?: return result.error("BAD_URL", null, null)
                            val domains = channelDomains[channel] ?: return result.error("CHANNEL_BLOCKED", channel, null)
                            if (uri.scheme != "https" || domains.none { host == it || host.endsWith(".$it") }) {
                                return result.error("COOKIE_DOMAIN_MISMATCH", host, null)
                            }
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
