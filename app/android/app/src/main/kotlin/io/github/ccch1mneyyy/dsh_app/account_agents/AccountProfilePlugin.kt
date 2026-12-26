package io.github.ccch1mneyyy.dsh_app.account_agents

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewFeature
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.net.URI
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * ProfileStore 桥(期1b 诚实改标):仅原生 ProfileStore 方法通道,
 * 未绑定 WebView、未实现登录面。每账号独占 profile,不支持
 * MULTI_PROFILE 的设备 fail-closed 整功能关闭(D-9),禁止共享
 * 默认 profile 兜底。
 *
 * 绑定 profile->accountId+channel+域白名单(域由 Dart 描述符单源
 * 下发,原生不硬编码第二份)。无绑定既有 profile 收养一律拒绝。
 * cookie 无原始返回:captureCookies 原生 Keystore AES-GCM 加密
 * 落盘,只回 last-4 掩码。删除须账号绑定核实。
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

    private fun bindings() = appContext.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)
    private fun cookieVault() = appContext.getSharedPreferences("account_cookie_vault", Context.MODE_PRIVATE)

    private data class Binding(val accountId: String, val channel: String, val domains: List<String>)

    private fun encodeBinding(b: Binding) =
        listOf(b.accountId, b.channel, b.domains.joinToString(",")).joinToString("\u0000")

    private fun decodeBinding(raw: String?): Binding? {
        if (raw == null) return null
        val parts = raw.split("\u0000")
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty()) return null
        return Binding(parts[0], parts[1], parts[2].split(",").filter { it.isNotEmpty() })
    }

    private fun isPrivateHost(host: String): Boolean {
        val h = host.lowercase().removeSuffix(".")
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
            h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home") ||
            h.endsWith(".corp") || h.endsWith(".invalid") || h.endsWith(".test") ||
            h.endsWith(".home.arpa") || h.endsWith(".onion") || h.endsWith(".alt") || h.contains("xn--")
        ) return true
        val labels = h.split(".")
        // 数字/八进制/十六进制标签全组=IP 伪装(含 127.1、0177.0.0.1)
        if (labels.all { it.matches(Regex("^(0x[0-9a-f]+|\\d+)$")) }) return true
        if (h.contains(":")) return true
        return false
    }

    private val domainPattern = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

    private val supported: Boolean
        get() = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)

    private fun cookieKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(COOKIE_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                COOKIE_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    /** 加密落盘,返回掩码;原始 cookie 不出原生。 */
    private fun storeCookieEncrypted(profileId: String, cookie: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, cookieKey())
        val ct = cipher.doFinal(cookie.toByteArray(Charsets.UTF_8))
        val stored = Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(ct, Base64.NO_WRAP)
        if (!cookieVault().edit().putString(profileId, stored).commit() ||
            cookieVault().getString(profileId, null) != stored
        ) {
            throw IllegalStateException("COOKIE_PERSIST_FAILED")
        }
        return if (cookie.length <= 4) "****" else "****" + cookie.takeLast(4)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isSupported" -> result.success(supported)
            "createProfile", "deleteProfile", "listProfiles", "existsProfile", "captureCookies" -> {
                if (!supported && call.method in setOf("createProfile", "captureCookies")) {
                    result.error("MULTI_PROFILE_UNSUPPORTED", "device webview lacks multi-profile", null)
                    return
                }
                if (!supported) {
                    // 不支持设备无本地 profile 可建:exists/delete/list 只看绑定/cookie 残留,
                    // 无残留即 absent/删除成功,不堵元数据清理。
                    val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                    val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                    val bound = decodeBinding(bindings().getString(name, null))
                    val cookie = cookieVault().getString(name, null)
                    when (call.method) {
                        "listProfiles" -> result.success(emptyList<String>())
                        "existsProfile" -> result.success(
                            if (bound == null && cookie == null) "absent" else "unboundOrMismatch",
                        )
                        "deleteProfile" -> {
                            if (bound != null && bound.accountId != accountId) {
                                result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                            } else {
                                val ok = bindings().edit().remove(name).commit() &&
                                    cookieVault().edit().remove(name).commit() &&
                                    bindings().getString(name, null) == null &&
                                    cookieVault().getString(name, null) == null
                                result.success(ok)
                            }
                        }
                    }
                    return
                }
                try {
                    val store = ProfileStore.getInstance()
                    when (call.method) {
                        "createProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            @Suppress("UNCHECKED_CAST")
                            val domains = (call.argument<List<String>>("domains") ?: emptyList())
                                .map { it.lowercase().trim() }.distinct().sorted()
                            val idPattern = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
                            val channels = setOf("muse", "hark", "cue", "xiaodou", "dot", "custom", "instinct", "grok")
                            // 渠道↔域精确主机绑定:muse+evil.com 之类伪造拒绝,
                            // custom 仅用户声明的单一公开主机。
                            val expectedDomains = mapOf(
                                "muse" to setOf("muse.ai"),
                                "hark" to setOf("app.hark.com"),
                                "cue" to setOf("cue.im"),
                                "xiaodou" to setOf("www.doubao.com"),
                                "dot" to setOf("chatgpt.com"),
                                "instinct" to setOf("app.instinct.com"),
                                "grok" to setOf("x.com"),
                            )
                            if (channel !in channels || !idPattern.matches(name) || !idPattern.matches(accountId) ||
                                domains.isEmpty() || domains.size > 8 ||
                                domains.any { !domainPattern.matches(it) || isPrivateHost(it) } ||
                                (channel != "custom" && domains.toSet() != expectedDomains[channel]) ||
                                (channel == "custom" && domains.size != 1)
                            ) {
                                return result.error("CHANNEL_BLOCKED", channel, null)
                            }
                            val want = Binding(accountId, channel, domains)
                            val bound = decodeBinding(bindings().getString(name, null))
                            if (bound != null) {
                                if (bound != want) return result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                                if (store.getProfile(name) == null) store.getOrCreateProfile(name)
                                return result.success(true)
                            }
                            // 收养拒绝:profile 已存在但无绑定,可能是他人残留 cookie。
                            if (store.getProfile(name) != null) {
                                return result.error("PROFILE_ADOPTION_REJECTED", name, null)
                            }
                            store.getOrCreateProfile(name)
                            if (!bindings().edit().putString(name, encodeBinding(want)).commit() ||
                                decodeBinding(bindings().getString(name, null)) != want ||
                                store.getProfile(name) == null
                            ) {
                                store.deleteProfile(name)
                                bindings().edit().remove(name).commit()
                                return result.error("BINDING_PERSIST_FAILED", null, null)
                            }
                            result.success(true)
                        }
                        "deleteProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            // 删除门控:有绑定须账号一致;无绑定且 profile 存在拒绝盲删。
                            if (bound == null && store.getProfile(name) != null) {
                                return result.error("PROFILE_UNBOUND_DELETE_REJECTED", name, null)
                            }
                            if (bound != null && bound.accountId != accountId) {
                                return result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                            }
                            val deleted = store.deleteProfile(name)
                            if (deleted || store.getProfile(name) == null) {
                                // profile 已不存在时 cookie/binding 残留一并清(上方已核账号绑定)。
                                val bindingCleared = bindings().edit().remove(name).commit() &&
                                    bindings().getString(name, null) == null
                                val cookieCleared = cookieVault().edit().remove(name).commit() &&
                                    cookieVault().getString(name, null) == null
                                if (!bindingCleared || !cookieCleared) {
                                    return result.error("DELETE_COMMIT_VERIFY_FAILED", name, null)
                                }
                                result.success(true)
                            } else {
                                result.success(false)
                            }
                        }
                        "listProfiles", "existsProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            val profile = store.getProfile(name)
                            val ok = bound != null && bound.accountId == accountId && bound.channel == channel &&
                                profile != null
                            if (call.method == "listProfiles") {
                                result.success(if (ok) listOf(name) else emptyList<String>())
                            } else {
                                // 三态:bound/absent/unboundOrMismatch,后者不得当已清。
                                val cookieResidual = cookieVault().getString(name, null) != null
                                result.success(
                                    when {
                                        ok && !cookieResidual -> "bound"
                                        ok -> "bound"
                                        profile == null && bound == null && !cookieResidual -> "absent"
                                        else -> "unboundOrMismatch"
                                    },
                                )
                            }
                        }
                        "captureCookies" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val url = call.argument<String>("url") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            if (channel !in setOf("muse", "hark", "cue", "xiaodou")) return result.error("CHANNEL_BLOCKED", channel, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            if (bound == null || bound.accountId != accountId || bound.channel != channel) {
                                return result.error("PROFILE_BINDING_MISMATCH", channel, null)
                            }
                            val uri = try { URI(url) } catch (e: Exception) { return result.error("BAD_URL", null, null) }
                            val host = uri.host?.lowercase() ?: return result.error("BAD_URL", null, null)
                            if (uri.scheme != "https" || uri.userInfo != null || isPrivateHost(host) || (uri.port != -1 && uri.port != 443) || bound.domains.none { host == it }) {
                                return result.error("COOKIE_DOMAIN_MISMATCH", host, null)
                            }
                            val profile = store.getProfile(name)
                                ?: return result.error("PROFILE_MISSING", name, null)
                            val cookie = profile.cookieManager.getCookie(url)
                            if (cookie.isNullOrEmpty()) {
                                result.success(null)
                            } else {
                                result.success(storeCookieEncrypted(name, cookie))
                            }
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
        private const val COOKIE_KEY_ALIAS = "account_agents_cookie_key_v1"
    }
}
