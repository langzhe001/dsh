package io.github.ccch1mneyyy.dsh_app.account_agents

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Message
import android.view.View
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.ServiceWorkerClient
import android.webkit.ServiceWorkerController
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.StandardMessageCodec
import io.flutter.plugin.platform.PlatformView
import io.flutter.plugin.platform.PlatformViewFactory
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// OAuth IdP 精确主机:只认精确主机,子域一律不通配
// (evil.accounts.google.com 之类拒绝);login.live.com/
// login.microsoft.com/idmsa.apple.com 为微软/苹果 OAuth
// 重定向精确主机,仅登录面放行,DOM 面不放行。Auth0 自定义
// 域 auth.openai.com、api.manus.im 同样只认精确主机。
private val IDP_EXACT_HOSTS = setOf(
    "accounts.google.com", "login.microsoftonline.com", "appleid.apple.com",
    "login.live.com", "login.microsoft.com", "idmsa.apple.com",
)
private val AUTH_EXACT_HOSTS = IDP_EXACT_HOSTS + setOf("auth.openai.com", "api.manus.im")

/** 主机白名单判定:精确主机集只认精确;其余渠道域认精确或子域。 */
private fun hostAllowed(host: String, allowedHosts: List<String>, includeIdp: Boolean): Boolean {
    val h = host.lowercase()
    if (h in AUTH_EXACT_HOSTS) return h in allowedHosts || (includeIdp && h in IDP_EXACT_HOSTS)
    if (AUTH_EXACT_HOSTS.any { h.endsWith(".$it") }) return false
    return allowedHosts.any { h == it || h.endsWith(".$it") }
}

/**
 * ProfileStore 桥+登录面(期1b 接线):原生 PlatformView WebView
 * 经 WebViewCompat.setProfile 绑定每账号独占 profile,弹窗同
 * profile,导航 https 白名单,不支持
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
        binding.platformViewRegistry.registerViewFactory(
            LOGIN_VIEW_TYPE,
            object : PlatformViewFactory(StandardMessageCodec.INSTANCE) {
                override fun create(context: Context, viewId: Int, args: Any?): PlatformView =
                    AccountLoginView(context, args as? Map<*, *>)
            },
        )
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        methods.setMethodCallHandler(null)
        WebViewScopeRegistry.destroyAll()
    }

    private fun bindings() = appContext.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)

    // 门上下文显式 val 传递:ThreadLocal 只作同线程网络步的便利,
    // 跨线程回调(WebView shouldInterceptRequest 在 IO 线程)必须
    // 闭包捕获 val 传入,否则 ThreadLocal 为空全拦/误判。
    // custom 另带精确 origin,逐 origin opt-in 原生复查。
    private data class GateCtx(val channel: String, val epoch: Long, val origin: String? = null)

    private val gateCtx = ThreadLocal<GateCtx>()
    private fun setGateCtx(call: MethodCall, channel: String, origin: String? = null): GateCtx {
        val epoch = (call.argument<Number>("gateEpoch"))?.toLong() ?: -1L
        val ctx = GateCtx(channel, epoch, origin)
        gateCtx.set(ctx)
        return ctx
    }

    private fun originOf(url: String?): String? {
        val uri = try { URI(url ?: "") } catch (e: Exception) { return null }
        val host = uri.host?.lowercase() ?: return null
        if (uri.scheme != "https" || uri.userInfo != null) return null
        return if (uri.port == -1 || uri.port == 443) "https://$host" else "https://$host:${uri.port}"
    }

    // 门原生步:每网络步前读 Dart gate prefs 复查
    // master/confirmed/channel/epoch,custom 再查 customOrigins
    // 精确 origin(渠道开不等于任意站点开)。
    private fun requireGate(submitted: Boolean = false, ctx: GateCtx? = gateCtx.get()) {
        val closed = if (submitted) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED"
        if (ctx == null) throw IllegalStateException(closed)
        try {
            val prefs = appContext.getSharedPreferences("FlutterSharedPreferences", Context.MODE_PRIVATE)
            val raw = prefs.getString("flutter.account_agents.gate.v2", null)
                ?: throw IllegalStateException(closed)
            val o = org.json.JSONObject(raw)
            val channels = o.optJSONArray("channels")
            var open = o.opt("master") == true && o.opt("confirmed") == true && o.has("epoch") &&
                o.optLong("epoch", -1) >= 0 && o.optLong("epoch", -1) == ctx.epoch && ctx.epoch >= 0
            if (open) {
                open = false
                if (channels != null) {
                    for (i in 0 until channels.length()) if (channels.optString(i) == ctx.channel) open = true
                }
            }
            if (open && ctx.channel == "custom") {
                open = false
                val origins = o.optJSONArray("customOrigins")
                if (ctx.origin != null && origins != null) {
                    for (i in 0 until origins.length()) if (origins.optString(i) == ctx.origin) open = true
                }
            }
            if (!open) throw IllegalStateException(closed)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            throw IllegalStateException(closed)
        }
    }

    // 已提交后任何 PRE_ 一律升 POST_(门关/结构停/协议停同理),
    // 防 Dart 按 PRE_ 判未提交而重发;未提交的 POST_(未知受理)
    // 不降级。GATE_CLOSED 按 submitted 定阶段。
    private fun stageCode(msg: String, submitted: Boolean, fallbackPre: String, fallbackPost: String): String = when {
        msg.contains("GATE_CLOSED") -> if (submitted) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED"
        submitted && msg.startsWith("PRE_") -> "POST_" + msg.removePrefix("PRE_")
        msg.startsWith("PRE_") || msg.startsWith("POST_") -> msg
        submitted -> fallbackPost
        else -> fallbackPre
    }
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

    private val idPattern = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    private fun validId(id: String?) =
        id != null && idPattern.matches(id) && !id.contains("..") && !id.endsWith(".") &&
            !id.contains("/") && !id.contains("\\")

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
            "harkRequest" -> harkRequest(call, result)
            "cueSend" -> cueSend(call, result)
            "xiaodouSend" -> xiaodouSend(call, result)
            "xiaodouRecent" -> xiaodouRecent(call, result)
            "museSend" -> museSend(call, result)
            "domSend" -> domSend(call, result)
            "quotaFetch" -> quotaFetch(call, result)
            "destroyWebViews" -> {
                val kind = call.argument<String>("kind") ?: ""
                val channel = call.argument<String>("channel") ?: ""
                val accountId = call.argument<String>("accountId") ?: ""
                val profileId = call.argument<String>("profileId") ?: ""
                val epoch = (call.argument<Number>("gateEpoch"))?.toLong() ?: -1L
                val origin = call.argument<String>("origin")
                result.success(
                    WebViewScopeRegistry.destroyMatching(kind, channel, accountId, profileId, epoch, origin),
                )
            }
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
                    if (!validId(name) || !validId(accountId)) {
                        return result.error("BAD_ARG", null, null)
                    }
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
                            if (channel !in channels || !validId(name) || !validId(accountId) ||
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
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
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
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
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
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
                            if (channel !in setOf("muse", "hark", "cue", "xiaodou", "instinct", "grok", "custom")) return result.error("CHANNEL_BLOCKED", channel, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            if (bound == null || bound.accountId != accountId || bound.channel != channel) {
                                return result.error("PROFILE_BINDING_MISMATCH", channel, null)
                            }
                            val uri = try { URI(url) } catch (e: Exception) { return result.error("BAD_URL", null, null) }
                            val host = uri.host?.lowercase() ?: return result.error("BAD_URL", null, null)
                            // 原生查门(含 custom 精确 origin):门关零捕获,
                            // 不读 profile cookie、不落盘。custom 允许
                            // opt-in origin 的非 443 端口,否则死路。
                            try {
                                requireGate(false, setGateCtx(call, channel, originOf(url)))
                            } catch (e: Exception) {
                                return result.error("PRE_GATE_CLOSED", channel, null)
                            }
                            val portOk = if (channel == "custom") {
                                uri.port == -1 || uri.port in 1..65535
                            } else {
                                uri.port == -1 || uri.port == 443
                            }
                            if (uri.scheme != "https" || uri.userInfo != null || isPrivateHost(host) || !portOk || bound.domains.none { host == it }) {
                                return result.error("COOKIE_DOMAIN_MISMATCH", host, null)
                            }
                            val profile = store.getProfile(name)
                                ?: return result.error("PROFILE_MISSING", name, null)
                            val cookie = profile.cookieManager.getCookie(url)
                            // verified 会话 cookie 名核实:任意 cookie
                            // (统计/访客/cf)不算登录。已知渠道认会话名,
                            // 其余认 session/auth/token 名形态且值非空。
                            if (cookie.isNullOrEmpty() || !hasSessionCookie(channel, cookie)) {
                                result.success(null)
                            } else {
                                result.success(storeCookieEncrypted(name, cookieHeader(cookie)))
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

    private fun hasSessionCookie(channel: String, cookie: String): Boolean {
        // 精确 cookie:名精确匹配且值非占位(0/null/deleted/空),
        // 子串形态(x-session-foo/auth_hint/token_count)不算登录。
        // 名大小写敏感精确匹配;重复名取最后值;访客/占位/过短值不算会话。
        val byName = linkedMapOf<String, String>()
        for (part in cookie.split(";")) {
            val kv = part.trim().split("=", limit = 2)
            if (kv.size != 2) continue
            byName[kv[0].trim()] = kv[1].trim().trim('"')
        }
        val names = byName.entries.filter { (_, value) ->
            value.length >= 8 && value.lowercase() !in setOf("0", "null", "undefined", "deleted", "false", "guest", "anonymous")
        }.map { it.key }.toSet()
        val exact = when (channel) {
            "xiaodou" -> setOf("sessionid", "sid_tt", "sessionid_ss")
            "cue" -> setOf("cue_session_id")
            "grok" -> setOf("auth_token", "sso", "sso-rw")
            "hark" -> setOf("better-auth.session_token", "__secure-better-auth.session_token")
            "muse" -> setOf("session", "session_id", "sessionid", "auth_session", "muse_session", "__secure-session", "__host-session")
            "instinct" -> setOf("session", "session_id", "sessionid", "auth_session", "__secure-session", "__host-session")
            // custom 站点会话名未知:认常见框架精确名(仍精确匹配+
            // 值核实),否则多数自建站捕获恒空成死路。
            "custom" -> setOf(
                "session", "session_id", "sessionid", "auth_session", "auth_token", "access_token",
                "__secure-session", "__host-session", "connect.sid", "PHPSESSID", "JSESSIONID",
                "ASP.NET_SessionId", "laravel_session", "_session", "session_token", "authjs.session-token",
                "__Secure-authjs.session-token", "next-auth.session-token", "__Secure-next-auth.session-token",
                "better-auth.session_token", "__Secure-better-auth.session_token",
            )
            else -> emptySet()
        }
        return names.any { it in exact }
    }

    private fun decryptCookie(profileId: String): String? {
        val stored = cookieVault().getString(profileId, null) ?: return null
        val parts = stored.split(":", limit = 2)
        if (parts.size != 2) return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE, cookieKey(),
            GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)),
        )
        return String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), Charsets.UTF_8)
    }

    /**
     * Hark 协议请求:cookie 只在此解密注入请求头,永不回 Dart。
     * 只许 app.hark.com 白名单路径,绑定 account+channel=hark 核实,
     * 不跟随重定向,响应体封顶。代理未接线由 Dart 侧拒绝发送。
     */
    private fun harkRequest(call: MethodCall, result: MethodChannel.Result) {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val method = call.argument<String>("method")
        val path = call.argument<String>("path")
        @Suppress("UNCHECKED_CAST")
        val query = call.argument<Map<String, String>>("query") ?: emptyMap()
        val body = call.argument<String>("body")
        val allowedPaths = setOf(
            "/api/auth/get-session", "/api/conversations/main",
            "/api/sync/poll", "/api/messages/send", "/api/billing/summary",
        )
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "hark" ||
            bound.domains != listOf("app.hark.com") ||
            method !in setOf("GET", "POST") || path !in allowedPaths ||
            (body != null && body.length > 65536) || query.size > 16 ||
            query.any { (k, v) -> k.length > 64 || v.length > 512 }
        ) {
            result.error("HARK_REQUEST_REJECTED", path, null)
            return
        }
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !hasSessionCookie("hark", cookie)) {
            result.error("HARK_NEEDS_AUTH", null, null)
            return
        }
        thread { setGateCtx(call, "hark")
            val submitted = java.util.concurrent.atomic.AtomicBoolean(false)
            try { requireGate();
                val qs = query.entries.joinToString("&") { (k, v) ->
                    URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
                }
                val url = URL("https://app.hark.com" + path + if (qs.isEmpty()) "" else "?$qs")
                val conn = url.openConnection() as HttpsURLConnection
                conn.requestMethod = method
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 15000
                conn.readTimeout = 35000
                conn.setRequestProperty("Cookie", cookieHeader(cookie))
                conn.setRequestProperty("Origin", "https://app.hark.com")
                conn.setRequestProperty("Referer", "https://app.hark.com/")
                conn.setRequestProperty("Accept", "application/json")
                if (method == "POST") {
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                }
                // TOCTOU:显式 connect 后、write/response 前复查门,
                // 关门零请求字节出网(cookie 头亦未发)。
                conn.connect()
                requireGate()
                if (method == "POST") {
                    submitted.set(true)
                    conn.outputStream.use { it.write((body ?: "{}").toByteArray(Charsets.UTF_8)) }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.readBytes()?.take(2 * 1024 * 1024)
                    ?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
                conn.disconnect()
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("status" to status, "body" to text))
                }
            } catch (e: Exception) {
                // 门关码透传不吞进 network;阶段按 submitted 定。
                val msg = e.message ?: e.javaClass.simpleName
                val code = stageCode(msg, submitted.get(), "HARK_NETWORK", "POST_HARK_NETWORK")
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, null)
                }
            }
        }
    }


    // ---- 小豆/豆包协议(对照原版 protocol_xiaodou.rs,借方法不抄代码) ----
    // cookie 只在此解密注入,永不回 Dart;只回 SSE 事件/会话消息。
    // 错误码带阶段:PRE_=提交前,POST_=已提交,XIAODOU_NEEDS_AUTH=登录失效。

    private fun xiaodouSessionPresent(cookie: String): Boolean =
        hasSessionCookie("xiaodou", cookie)

    private fun xiaodouPost(cookie: String, path: String, body: String, accept: String, readTimeoutMs: Int): Pair<Int, String> {
        requireGate()
        val url = URL("https://api-normal.doubao.com$path")
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000
        conn.readTimeout = readTimeoutMs
        conn.doOutput = true
        conn.setRequestProperty("Cookie", cookieHeader(cookie))
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", accept)
        conn.setRequestProperty("User-Agent", XIAODOU_UA)
        conn.setRequestProperty("agw-js-conv", "str")
        conn.connect()
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.readBytes()?.take(4 * 1024 * 1024)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return status to text
    }

    /** recent_conv(cmd 3200):返回 (conversationId, sectionId, botId, messages)。 */
    private fun xiaodouPullRecent(cookie: String, limit: Int): org.json.JSONObject {
        val body = org.json.JSONObject()
            .put("cmd", 3200)
            .put("sequence_id", java.util.UUID.randomUUID().toString())
            .put("version", "1")
            .put("channel", 1)
            .put(
                "uplink_body",
                org.json.JSONObject().put(
                    "pull_recent_conv_chain_uplink_body",
                    org.json.JSONObject().put("limit", limit),
                ),
            )
        val (status, text) = xiaodouPost(
            cookie,
            "/im/chain/recent_conv?aid=$XIAODOU_AID&device_platform=android&version_code=$XIAODOU_VERSION_CODE",
            body.toString(), "application/json", 30000,
        )
        // body 先行:429/401 预检不得掩 body 的封号/验证码/WAF 定类。
        structuredStop(status, text, "XIAODOU")?.let { throw IllegalStateException(it) }
        val valObj = try { org.json.JSONObject(text) } catch (e: Exception) {
            throw IllegalStateException("PRE_XIAODOU_RECENT_PARSE")
        }
        val code = listOf(valObj.optLong("status_code"), valObj.optLong("code")).firstOrNull { it != 0L } ?: 0L
        if (code == 710012001L || code == 710012002L) throw IllegalStateException("XIAODOU_NEEDS_AUTH")
        if (code != 0L) throw IllegalStateException("PRE_XIAODOU_PROTOCOL_$code")
        val messages = valObj.optJSONObject("downlink_body")
            ?.optJSONObject("pull_recent_conv_chain_downlink_body")
            ?.optJSONArray("messages") ?: org.json.JSONArray()
        var convId = ""
        var sectionId = ""
        var botId = ""
        fun userTypeOf(msg: org.json.JSONObject): Int = when (val v = msg.opt("user_type")) {
            is Number -> v.toInt()
            is String -> v.trim().toIntOrNull() ?: -1
            else -> -1
        }
        // 会话优先取用户/机器人消息,system 消息不抢会话元组。
        for (i in 0 until messages.length()) {
            val msg = messages.optJSONObject(i) ?: continue
            if (userTypeOf(msg) !in setOf(1, 2)) continue
            val c = msg.optString("conversation_id").trim()
            if (c.isNotEmpty() && c != "0") { convId = c; break }
        }
        // 元组同会话:conv/section/bot 必须同 conversation_id,不跨会话拼;
        // bot 只认 user_type=2(system 的 sender 不是 bot)。
        for (i in 0 until messages.length()) {
            val msg = messages.optJSONObject(i) ?: continue
            val c = msg.optString("conversation_id").trim()
            if (c.isEmpty() || c == "0") continue
            if (convId.isEmpty()) convId = c
            if (c != convId) continue
            if (sectionId.isEmpty()) {
                val sec = msg.optString("section_id").trim()
                if (sec.isNotEmpty() && sec != "0") sectionId = sec
            }
            if (botId.isEmpty() && userTypeOf(msg) == 2) {
                val b = msg.optString("sender_id").trim()
                if (b.isNotEmpty() && b != "0") botId = b
            }
        }
        if (botId.isEmpty()) {
            botId = try {
                val (ls, lt) = xiaodouPost(cookie, "/alice/user/launch/core?aid=$XIAODOU_AID", "{}", "application/json", 15000)
                structuredStop(ls, lt, "XIAODOU")?.let { throw IllegalStateException(it) }
                if (ls !in 200..299) throw IllegalStateException("PRE_XIAODOU_HTTP_$ls")
                org.json.JSONObject(lt).optJSONObject("data")?.optString("assistant_bot_id")?.trim()
                    ?.takeIf { it.isNotEmpty() } ?: throw IllegalStateException("PRE_XIAODOU_PROTOCOL_LAUNCH")
            } catch (e: Exception) {
                // 429/登录失效不得吞掉冒充默认 bot 继续发送撞风控。
                throw e // launch 失败停,不回退默认 bot 续发
            }
        }
        return org.json.JSONObject()
            .put("conversationId", convId)
            .put("sectionId", sectionId)
            .put("botId", botId)
            .put("messages", messages)
    }

    private fun xiaodouBoundCookie(call: MethodCall): Pair<String, String>? {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "xiaodou" ||
            bound.domains != listOf("www.doubao.com")
        ) return null
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !xiaodouSessionPresent(cookie)) {
            throw IllegalStateException("XIAODOU_NEEDS_AUTH")
        }
        return profileId to cookie
    }

    private fun xiaodouRecent(call: MethodCall, result: MethodChannel.Result) {
        val limit = (call.argument<Number>("limit"))?.toInt() ?: 12
        val bound = try { xiaodouBoundCookie(call) } catch (e: Exception) {
            result.error("XIAODOU_NEEDS_AUTH", null, null); return
        }
        if (bound == null || limit !in 1..50) {
            result.error("PRE_XIAODOU_REQUEST_REJECTED", null, null); return
        }
        thread {
            try {
                setGateCtx(call, "xiaodou"); requireGate()
                val snap = xiaodouPullRecent(bound.second, limit)
                val messages = snap.getJSONArray("messages")
                val out = mutableListOf<Map<String, Any?>>()
                for (i in 0 until messages.length()) {
                    val m = messages.optJSONObject(i) ?: continue
                    out.add(jsonToMap(m))
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post { result.success(out) }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(when {
                        msg.contains("XIAODOU_NEEDS_AUTH") -> "XIAODOU_NEEDS_AUTH"
                        msg.contains("GATE_CLOSED") -> "PRE_GATE_CLOSED"
                        else -> "PRE_XIAODOU_RECENT_FAILED"
                    }, msg, null)
                }
            }
        }
    }

    private fun jsonToMap(obj: org.json.JSONObject): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            map[k] = jsonToAny(obj.opt(k))
        }
        return map
    }

    private fun jsonToAny(v: Any?): Any? = when (v) {
        is org.json.JSONObject -> jsonToMap(v)
        is org.json.JSONArray -> List(v.length()) { jsonToAny(v.opt(it)) }
        org.json.JSONObject.NULL -> null
        else -> v
    }

    /**
     * 小豆协议一轮:recent_conv 选会话 -> completion SSE 全程原生。
     * 深度思考显式关(need_deep_think=0),附件未接。未真机联调,实验性。
     */
    private fun xiaodouSend(call: MethodCall, result: MethodChannel.Result) {
        val prompt = call.argument<String>("prompt")
        val clearContext = call.argument<Boolean>("clearContext") ?: false
        val bound = try { xiaodouBoundCookie(call) } catch (e: Exception) {
            result.error("XIAODOU_NEEDS_AUTH", null, null); return
        }
        if (bound == null || prompt.isNullOrEmpty() || prompt.length > 65536) {
            result.error("PRE_XIAODOU_REQUEST_REJECTED", null, null); return
        }
        val cookie = bound.second
        thread { setGateCtx(call, "xiaodou");
            val submitted = java.util.concurrent.atomic.AtomicBoolean(false)
            val events = mutableListOf<List<String>>()
            // pending 事件在 try 外:错误/超时时 flush,不丢完成 payload。
            var curEvent = ""
            val curData = mutableListOf<String>()
            var totalBytes = 0
            fun flush() {
                if (curData.isEmpty() && curEvent.isEmpty()) return
                val data = curData.joinToString("\n")
                events.add(listOf(curEvent, data))
                totalBytes += data.length
                curEvent = ""
                curData.clear()
            }
            fun partialText(): String {
                flush()
                val lines = events.map { it.joinToString("\t") }
                val all = lines.joinToString("\n")
                if (all.length <= 60000) return all
                // 超长保留 ACK(qid/cid)+尾部事件(全文通知在尾),不截头丢完成帧。
                val ack = lines.firstOrNull { it.startsWith("SSE_ACK\t") }
                val tail = mutableListOf<String>()
                var used = (ack?.length ?: 0) + 1
                for (line in lines.asReversed()) {
                    if (line == ack) continue
                    if (used + line.length + 1 > 60000) break
                    tail.add(line); used += line.length + 1
                }
                return (listOfNotNull(ack) + tail.asReversed()).joinToString("\n")
            }
            try {
                val snap = xiaodouPullRecent(cookie, 10)
                val convId = snap.optString("conversationId")
                val sectionId = snap.optString("sectionId")
                // 无 bot 不回退默认 bot 错发:launch 已失败停,此处空=协议停。
                val botId = snap.optString("botId")
                if (botId.isEmpty()) throw IllegalStateException("PRE_XIAODOU_NO_BOT")
                val nowMs = System.currentTimeMillis()
                val localMsgId = java.util.UUID.randomUUID().toString().uppercase()
                val blockId = java.util.UUID.randomUUID().toString()
                val clientMeta = org.json.JSONObject()
                    .put("local_conversation_id", "gateway_source_conversation:xiaodou_chat")
                    .put("bot_id", botId)
                if (convId.isNotEmpty()) clientMeta.put("conversation_id", convId)
                if (sectionId.isNotEmpty()) {
                    clientMeta.put("last_section_id", sectionId)
                    clientMeta.put("section_id", sectionId)
                }
                val option = org.json.JSONObject()
                    .put("send_message_scene", "keyboard")
                    .put("create_time_ms", nowMs)
                    .put("is_audio", false)
                    .put("answer_with_suggest", false)
                    .put("agent_mode", 1)
                    .put("tts_switch", false)
                    .put("need_deep_think", 0)
                    .put("click_clear_context", clearContext)
                    .put("from_suggest", false)
                    .put("is_regen", false)
                    .put("is_replace", false)
                    .put("disable_sse_cache", false)
                    .put("resend_for_regen", false)
                    .put("scene_type", 0)
                    .put("unique_key", localMsgId)
                    .put("need_create_conversation", convId.isEmpty())
                if (convId.isNotEmpty()) option.put("conversation_init_option", org.json.JSONObject())
                val textBlock = org.json.JSONObject()
                    .put("block_type", 10000)
                    .put("content", org.json.JSONObject().put("text_block", org.json.JSONObject().put("text", prompt)))
                    .put("block_id", blockId)
                    .put("parent_id", "")
                    .put("meta_info", org.json.JSONArray())
                    .put("append_fields", org.json.JSONArray())
                val body = org.json.JSONObject()
                    .put("client_meta", clientMeta)
                    .put(
                        "messages",
                        org.json.JSONArray().put(
                            org.json.JSONObject()
                                .put("local_message_id", localMsgId)
                                .put("content_block", org.json.JSONArray().put(textBlock))
                                .put("message_status", 0),
                        ),
                    )
                    .put("option", option)
                    .put("ext", org.json.JSONObject().put("client_report_scene", "gui"))
                val url = URL(
                    "https://api-normal.doubao.com/chat/completion?aid=$XIAODOU_AID" +
                        "&device_platform=android&version_code=$XIAODOU_VERSION_CODE",
                )
                requireGate()
                val conn = url.openConnection() as HttpsURLConnection
                conn.requestMethod = "POST"
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 15000
                conn.readTimeout = 5000 // 切片读:关门/END 宽限/截止均可查
                conn.doOutput = true
                conn.setRequestProperty("Cookie", cookieHeader(cookie))
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("Accept", "text/event-stream")
                conn.setRequestProperty("User-Agent", XIAODOU_UA)
                conn.setRequestProperty("agw-js-conv", "str")
                conn.connect()
                requireGate() // TOCTOU:connect 后 write 前复查,未提交阶段
                submitted.set(true)
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val status = conn.responseCode
                if (status !in 200..299) {
                    val err = conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText().take(8192) } ?: ""
                    conn.disconnect()
                    // 已提交:structuredStop 的 PRE_ 升 POST_,不冒充未提交。
                    structuredStop(status, err, "XIAODOU")?.let {
                        throw IllegalStateException(stageCode(it, true, it, it))
                    }
                    if (status in 300..399) throw IllegalStateException("XIAODOU_NEEDS_AUTH")
                    // 408/409/425 可能已受理=unknown;其余4xx明确拒绝,5xx未知。
                    throw IllegalStateException(if (status in setOf(408,409,425) || status >= 500) "POST_XIAODOU_HTTP_$status" else "PRE_XIAODOU_HTTP_$status")
                }
                val deadline = System.currentTimeMillis() + 180000
                var endAt = 0L
                var lastGate = System.currentTimeMillis()
                try {
                    conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                        while (true) {
                            val now = System.currentTimeMillis()
                            if (totalBytes > 8 * 1024 * 1024) throw IllegalStateException("POST_XIAODOU_TOO_LARGE")
                            if (endAt > 0 && now > endAt + 4000) break
                            if (now > deadline) throw IllegalStateException("POST_XIAODOU_TIMEOUT")
                            val line = try {
                                reader.readLine()
                            } catch (e: java.net.SocketTimeoutException) {
                                requireGate(true) // 已提交:关门 POST_GATE_CLOSED
                                continue
                            } ?: break
                            if (System.currentTimeMillis() - lastGate > 500) {
                                requireGate(true); lastGate = System.currentTimeMillis()
                            }
                            when {
                                line.isEmpty() -> {
                                    val wasEnd = curEvent == "SSE_REPLY_END"
                                    flush()
                                    // END 不即断:宽限 4s 收 FULL_MSG_NOTIFY/
                                    // STREAM_ERROR(常晚于 END),宽限后收尾。
                                    if (wasEnd && endAt == 0L) endAt = System.currentTimeMillis()
                                }
                                line.startsWith("event:") -> curEvent = line.removePrefix("event:").trim()
                                line.startsWith("data:") -> curData.add(line.removePrefix("data:").removePrefix(" "))
                                else -> {} // 注释/心跳/id/retry 行忽略
                            }
                        }
                    }
                } finally {
                    flush()
                    conn.disconnect()
                }
                // ACK 的 cid/qid 优先回传:新建会话时旧 convId 会让
                // Dart 轮询回退错会话/无 qid 精确匹配。
                var ackConvId = ""
                var questionId = ""
                for ((ev, data) in events) {
                    if (ev != "SSE_ACK") continue
                    try {
                        val o = org.json.JSONObject(data)
                        ackConvId = o.optJSONObject("ack_client_meta")?.optString("conversation_id")?.trim() ?: ""
                        questionId = o.optJSONArray("query_list")?.optJSONObject(0)
                            ?.optString("question_id")?.trim() ?: ""
                    } catch (_: Exception) { }
                    if (ackConvId.isNotEmpty() || questionId.isNotEmpty()) break
                }
                val outConvId = ackConvId.ifEmpty { convId }
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(
                        mapOf(
                            "conversationId" to outConvId,
                            "questionId" to questionId,
                            "events" to events,
                        ),
                    )
                }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                val code = if (msg.contains("XIAODOU_NEEDS_AUTH")) "XIAODOU_NEEDS_AUTH"
                    else stageCode(msg, submitted.get(), "PRE_XIAODOU_FAILED", "POST_XIAODOU_FAILED")
                val partial = partialText()
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, partial)
                }
            }
        }
    }

    private fun cueToken(cookie: String): String? {
        // 与 hasSessionCookie 同解析:精确名 cue_session_id、重复取最后、
        // 值长>=8 非占位;不回退 session_id/大小写变体。
        var found: String? = null
        for (part in cookie.split(";")) {
            val kv = part.trim().split("=", limit = 2)
            if (kv.size == 2 && kv[0].trim() == "cue_session_id") {
                found = kv[1].trim().trim('"')
            }
        }
        val v = found ?: return null
        if (v.length < 8 || v.lowercase() in setOf("0", "null", "undefined", "deleted", "false", "guest", "anonymous")) return null
        return try { java.net.URLDecoder.decode(v, "UTF-8") } catch (e: Exception) { v }
    }

    private fun cueRpc(cookie: String, token: String?, serviceMethod: String, body: String): Pair<Int, String> { requireGate()
        val url = URL("https://api.manus.im/$serviceMethod")
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000
        conn.readTimeout = 30000
        conn.doOutput = true
        conn.setRequestProperty("Cookie", cookieHeader(cookie))
        if (!token.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer $token")
        conn.setRequestProperty("Origin", "https://cue.im")
        conn.setRequestProperty("Referer", "https://cue.im/")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("User-Agent", CUE_UA)
        conn.setRequestProperty("connect-protocol-version", "1")
        conn.setRequestProperty("x-product-name", "manus-agents")
        conn.setRequestProperty("x-client-type", "web")
        conn.setRequestProperty("x-client-locale", "zh-CN")
        conn.setRequestProperty("x-client-id", java.util.UUID.randomUUID().toString())
        conn.connect()
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.readBytes()?.take(2 * 1024 * 1024)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return status to text
    }

    /** 最小 WS 客户端(SSLSocket 手写帧):只连 api.manus.im:443。 */
    private class CueWs(cookie: String, timezone: String, private val gateCheck: () -> Unit) {
        private val socket: javax.net.ssl.SSLSocket
        private val input: java.io.BufferedInputStream
        private val output: java.io.OutputStream
        private val random = java.security.SecureRandom()
        @Volatile private var timeoutMs = 30000
        private var pendingText: StringBuilder? = null

        init {
            gateCheck() // 构造第一行查门:关门不连、不发 cookie
            socket = AccountProfilePlugin.verifiedTlsSocket("api.manus.im", gateCheck)
            input = java.io.BufferedInputStream(socket.inputStream)
            output = socket.outputStream
            val keyBytes = ByteArray(16).also { random.nextBytes(it) }
            val key = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
            val tz = URLEncoder.encode(timezone, "UTF-8")
            val req = "GET /socket.io/?EIO=4&transport=websocket&locale=zh-CN&tz=$tz" +
                "&clientType=web&x-product-name=manus-agents&branch=&maxSessionSubscriptions=16" +
                "&sessionViewUpdates=1 HTTP/1.1\r\n" +
                "Host: api.manus.im\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n" +
                "Cookie: ${AccountProfilePlugin.cookieHeader(cookie)}\r\nOrigin: https://cue.im\r\nUser-Agent: $CUE_UA\r\n" +
                "x-client-id: ${java.util.UUID.randomUUID()}\r\n\r\n"
            try {
                gateCheck() // 写升级请求(含 cookie)前再查
                output.write(req.toByteArray(Charsets.UTF_8))
                output.flush()
                // 101 握手有界+查门:切片超时轮询门,总截止 15s,
                // 慢滴/关门不挂;失败关 socket 不漏连。
                socket.soTimeout = 500
                val head = StringBuilder()
                val buf = ByteArray(1)
                val hsDeadline = System.currentTimeMillis() + 15000
                var lastGate = System.currentTimeMillis()
                while (!head.endsWith("\r\n\r\n") && head.length < 16384) {
                    val n = try { input.read(buf) } catch (e: java.net.SocketTimeoutException) {
                        gateCheck()
                        if (System.currentTimeMillis() > hsDeadline) throw IllegalStateException("PRE_WS_HANDSHAKE_TIMEOUT")
                        continue
                    }
                    if (n < 0) break
                    head.append(buf[0].toInt().toChar())
                    if (System.currentTimeMillis() - lastGate > 250) { gateCheck(); lastGate = System.currentTimeMillis() }
                    if (System.currentTimeMillis() > hsDeadline) throw IllegalStateException("PRE_WS_HANDSHAKE_TIMEOUT")
                }
                gateCheck()
                AccountProfilePlugin.verifyWs101(head.toString(), key)
            } catch (e: Exception) {
                try { socket.close() } catch (_: Exception) { }
                throw e
            }
        }

        fun setTimeoutMs(ms: Int) {
            timeoutMs = ms.coerceAtLeast(50)
            // 切片读:阻塞中关门靠切片超时复查,不等整帧/整超时。
            socket.soTimeout = minOf(timeoutMs, 500)
        }

        // 读一字节:帧首空闲超时可重试(SocketTimeout,pending 分片
        // 保留);帧中超时=协议断裂不可重试误解析,抛 FRAME_TIMEOUT。
        private fun readByteGated(frameStarted: Boolean, idleDeadline: Long): Int {
            while (true) {
                try {
                    return input.read()
                } catch (e: java.net.SocketTimeoutException) {
                    gateCheck()
                    if (System.currentTimeMillis() >= idleDeadline) {
                        if (frameStarted) throw IllegalStateException("WS_FRAME_TIMEOUT")
                        throw e
                    }
                }
            }
        }

        fun sendText(text: String) { gateCheck()
            val payload = text.toByteArray(Charsets.UTF_8)
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val head = java.io.ByteArrayOutputStream()
            head.write(0x81)
            when {
                payload.size < 126 -> head.write(0x80 or payload.size)
                payload.size <= 0xFFFF -> {
                    head.write(0x80 or 126)
                    head.write(payload.size shr 8)
                    head.write(payload.size and 0xFF)
                }
                else -> {
                    head.write(0x80 or 127)
                    for (i in 7 downTo 0) head.write((payload.size.toLong() shr (8 * i)).toInt() and 0xFF)
                }
            }
            head.write(mask)
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(head.toByteArray())
                output.write(masked)
                output.flush()
            }
        }

        private fun sendPong(payload: ByteArray) { gateCheck()
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(0x8A)
                output.write(0x80 or payload.size)
                output.write(mask)
                output.write(masked)
                output.flush()
            }
        }

        /** 读一帧文本;ping 自动 pong,close/结束返回 null。
         *  接收全程查门:帧首/分片间/切片超时/慢滴均复查,关门即抛
         *  (阶段由 gateCheck 的 submitted 定),不组装关后分片。 */
        fun readText(): String? { gateCheck()
            var lastGate = System.currentTimeMillis()
            val overallDeadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                gateCheck()
                // ping/分片滴流不无限占读:总截止到帧界抛可重试超时,
                // pending 分片保留,调用方查自身截止后可续读。
                if (System.currentTimeMillis() > overallDeadline) throw java.net.SocketTimeoutException("ws read deadline")
                val idleDeadline = System.currentTimeMillis() + timeoutMs
                val b0 = readByteGated(false, idleDeadline)
                if (b0 < 0) return null
                val b1 = readByteGated(true, idleDeadline)
                if (b1 < 0) return null
                val fin = b0 and 0x80 != 0
                val opcode = b0 and 0x0F
                if (b0 and 0x70 != 0) throw IllegalStateException("WS_FRAME_RSV")
                if (b1 and 0x80 != 0) throw IllegalStateException("WS_FRAME_MASKED_SERVER")
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    val hi = readByteGated(true, idleDeadline); val lo = readByteGated(true, idleDeadline)
                    if (hi < 0 || lo < 0) return null
                    len = ((hi shl 8) or lo).toLong()
                } else if (len == 127L) {
                    len = 0
                    repeat(8) {
                        val x = readByteGated(true, idleDeadline)
                        if (x < 0) return null
                        len = (len shl 8) or x.toLong()
                    }
                }
                if (len < 0 || len > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                if (opcode >= 8 && (!fin || len > 125)) throw IllegalStateException("WS_FRAME_CONTROL")
                val payload = ByteArray(len.toInt())
                var off = 0
                while (off < payload.size) {
                    val n = try {
                        input.read(payload, off, payload.size - off)
                    } catch (e: java.net.SocketTimeoutException) {
                        gateCheck()
                        if (System.currentTimeMillis() >= idleDeadline) throw IllegalStateException("WS_FRAME_TIMEOUT")
                        continue
                    }
                    if (n < 0) return null
                    off += n
                    if (System.currentTimeMillis() - lastGate > 250) { gateCheck(); lastGate = System.currentTimeMillis() }
                }
                when (opcode) {
                    9 -> sendPong(payload)
                    10 -> continue
                    8 -> return null
                    1 -> {
                        if (pendingText != null) throw IllegalStateException("WS_FRAME_INTERLEAVED")
                        val text = String(payload, Charsets.UTF_8)
                        if (fin) return text
                        pendingText = StringBuilder(text)
                        if (pendingText!!.length > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                    }
                    0 -> {
                        val acc = pendingText ?: throw IllegalStateException("WS_FRAME_ORPHAN_CONTINUATION")
                        acc.append(String(payload, Charsets.UTF_8))
                        if (acc.length > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                        if (fin) { pendingText = null; return acc.toString() }
                    }
                    else -> throw IllegalStateException("WS_FRAME_OPCODE_$opcode")
                }
            }
        }

        fun close() {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Cue 协议一轮:RPC 选会话 + Socket.IO WS 全程原生,cookie/token
     * 只在此解密注入,永不回 Dart;只回 WS 文本帧。错误码带阶段:
     * PRE_=提交前(notSubmitted),POST_=已提交,CUE_NEEDS_AUTH=登录失效。
     * 代理未接线由 Dart 侧拒绝发送。未真机联调,实验性。
     */

    // 原生/Dart 统一 200 body 停判:良性 status/code 白名单,
    // 结构错误(error/errors/error_code/status_code/success:false/
    // 数字码)一律停;2xx 非 JSON 协议停,不续撞下一 RPC。
    private fun structuredStop(status: Int, body: String, prefix: String): String? {
        // denied/expired 不良性(权限拒/会话过期须停);loading/ack 良性。
        val benign = setOf("ok","success","successful","succeeded","active","assigned","pending","running","processing","generating","thinking","streaming","in progress","queued","waiting","waiting approval","waiting for approval","created","initialized","not started","completed","complete","done","finished","finish","ended","stopped","ready","idle","none","null","true","1","0","200","201","202","204","open","closed","resolved","approved","dismissed","cancelled","canceled","terminated","aborted","authenticated","enabled","available","provisioning","starting","waking","creating","accepted","sent","delivered","read","archived","loading","loaded","ack","acknowledged","heartbeat","connected","connecting","reconnecting","syncing","fetching","typing","received","seen","unread","draft","online","normal","default","alive","ping","pong","subscribed","trial","")
        fun norm(v: Any?): String = v.toString().trim().lowercase().replace(Regex("[_\\-]+"), " ").replace(Regex("\\s+"), " ")
        // 与 Dart 同表:数值良性码 0/1/10000/2xx(Number 型 200.5
        // 按 Dart _benignValue 区间判良性);字符串数字须整数形态。
        fun benignNumber(d: Double): Boolean =
            d == 0.0 || d == 1.0 || d == 10000.0 || (d >= 200.0 && d < 300.0)
        // 结构分类总工作量预算+深度双帽(与 Dart 8192/12 同表):
        // success/type/wrapper 嵌套重入耗尽预算 fail-closed 判协议。
        var budget = 8192
        fun spend(): Boolean = --budget >= 0
        fun benignValue(v: Any?, depth: Int = 0): Boolean {
            if (depth > 12 || !spend()) return false
            if (v == null || v == org.json.JSONObject.NULL) return true
            // bool 与 Dart 同判:false 非良性(error:false 触发同级
            // message 扫描,不掩盖验证码);type:false 由 type 分支单放。
            if (v is Boolean) return v
            if (v is org.json.JSONArray) {
                if (v.length() > 512) return false
                for (i in 0 until v.length()) if (!benignValue(v.opt(i), depth + 1)) return false
                return true
            }
            if (v is org.json.JSONObject) return v.length() == 0
            if (v is Number) return benignNumber(v.toDouble())
            val t = norm(v)
            val d = t.toDoubleOrNull()
            if (d != null && d == Math.floor(d)) return benignNumber(d)
            return t in benign
        }
        // success/ok 专用:0/"0"/false/"false" 是失败不是成功码;
        // 数值须整数(200.5 非良性,与 Dart 同表);数组非空全良性,
        // 对象非空且内层无结构错误(successCheck 带副作用收集)。
        fun successBenignPure(v: Any?, depth: Int = 0): Boolean {
            if (depth > 12 || !spend()) return false
            return when (v) {
                null, org.json.JSONObject.NULL -> true
                is Boolean -> v
                is Number -> { val d = v.toDouble(); d == Math.floor(d) && (d == 1.0 || (d >= 200.0 && d < 300.0)) }
                is org.json.JSONArray ->
                    v.length() in 1..512 && (0 until v.length()).all { successBenignPure(v.opt(it), depth + 1) }
                is org.json.JSONObject -> v.length() > 0
                else -> {
                    val t = norm(v)
                    val d = t.toDoubleOrNull()
                    if (d != null && d == Math.floor(d)) d == 1.0 || (d >= 200.0 && d < 300.0)
                    else t in setOf("", "true", "1", "ok", "success", "successful", "yes")
                }
            }
        }
        fun hintOf(root: Any?): String {
            val parts = mutableListOf<String>(); var has = false; var errorEvents = 0
            fun mark(part: String? = null) {
                has = true; errorEvents++
                if (!part.isNullOrEmpty()) parts.add(part)
            }
            // error:false(bool)本身不标错但触发同级扫描;字符串
            // "false" 非良性(与 Dart errBenign 同表,不含 false)。
            val errBenign = setOf("", "ok", "success", "none", "null", "true", "0", "1", "200", "201", "202", "204", "loading", "ack", "acknowledged")
            val msgKeys = setOf("message", "detail", "reason", "name", "msg")
            val typeKeys = setOf("type", "errorType", "error_type", "error_kind", "errorKind")
            val wrapperKeys = listOf("error", "errors", "data", "result", "payload", "response", "body", "detail", "details", "cause", "credits", "freeQuota", "free_quota", "err", "exception", "error_info", "errorInfo", "error_detail", "errorDetail", "fault", "failure", "problem", "meta", "items", "list", "value", "records", "info", "extra", "nested", "inner")
            val errorishKeys = setOf("error", "errors", "cause", "err", "exception", "error_info", "errorInfo", "error_detail", "errorDetail", "fault", "failure", "problem")
            val codeKeys = listOf("code", "error_code", "errorCode", "err_code", "ret_code", "retcode", "errno", "status_code", "statusCode", "http_status", "http_code", "status", "state", "errmsg", "error_message", "errorMessage", "error_description", "error_msg", "errorMsg", "err_msg", "errMsg")
            fun typeErr(x: Any?, d: Int = 0): Boolean {
                if (d > 12 || !spend()) return true
                if (x == null || x == org.json.JSONObject.NULL || x == false) return false
                if (x == true) return true
                if (x is org.json.JSONArray) {
                    if (x.length() > 512) return true
                    for (i in 0 until x.length()) if (typeErr(x.opt(i), d + 1)) return true
                    return false
                }
                if (x is org.json.JSONObject) {
                    if (x.length() == 0) return false
                    return listOf("code", "error_code", "errorCode", "err_code", "errno", "status_code", "statusCode")
                        .any { x.has(it) && !benignValue(x.opt(it), d + 1) } ||
                        (x.has("success") && !successBenignPure(x.opt("success"), d + 1)) ||
                        (x.has("ok") && !successBenignPure(x.opt("ok"), d + 1)) ||
                        errorishKeys.any { x.has(it) && !benignValue(x.opt(it), d + 1) } ||
                        typeKeys.any { x.has(it) && typeErr(x.opt(it), d + 1) }
                }
                if (x is Number) {
                    val dv = x.toDouble()
                    // 非整数数值(type:429.5)不是良性 type,协议错误。
                    if (dv != Math.floor(dv)) return true
                    return !benignNumber(dv)
                }
                val raw = x.toString().trim()
                val dv = raw.toDoubleOrNull()
                if (dv != null) {
                    if (dv != Math.floor(dv)) return true
                    return !benignNumber(dv)
                }
                val t = raw.lowercase().replace(Regex("[^a-z]+"), " ")
                val toks = t.split(" ").filter { it.isNotEmpty() }.toSet()
                return toks.intersect(setOf("error", "fail", "failed", "failure", "rate", "captcha", "banned", "quota", "unauth", "risk", "suspend", "suspended", "forbidden", "expired", "limit", "disabled", "auth", "denied", "waf", "blocked", "challenge", "permission", "verification", "verify", "human", "firewall", "cloudflare", "invalid", "exceeded", "exhausted", "insufficient", "overloaded", "throttle", "throttled", "spam", "abuse", "fraud", "locked", "revoked", "unauthorized", "unauthenticated", "authentication", "maintenance", "unavailable", "timeout", "malformed")).isNotEmpty() ||
                    t.contains("rate limit") || t.contains("risk control") ||
                    t.contains("needs auth") || t.contains("login required") ||
                    t.contains("login wall") || t.contains("security check") ||
                    t.contains("invalid token") || t.contains("token expired") ||
                    t.contains("session expired")
            }
            var successCheck: (Any?, Int) -> Boolean = { _, _ -> false }
            // msgOnly 第二遍:已有结构错误时才收 message 类字段定类;
            // 同级错误证据(siblingErr)第一遍即放行 message 扫描。
            fun add(v: Any?, errCtx: Boolean, depth: Int, statusField: Boolean = false, msgOnly: Boolean = false, typeField: Boolean = false) {
                if (depth > 12 || !spend()) { if (!msgOnly) mark("protocol depth"); return }
                if (typeField) {
                    when (v) {
                        null, org.json.JSONObject.NULL, false -> return
                        is org.json.JSONArray -> { for (i in 0 until minOf(v.length(), 512)) add(v.opt(i), true, depth + 1, typeField = true); if (v.length() > 512) mark("protocol breadth"); return }
                        is org.json.JSONObject -> { add(v, true, depth + 1); return }
                        else -> {
                            if (!typeErr(v, depth)) return
                            // 非整数数值/数字串只判协议,不冒充 429 定类。
                            val dv = (v as? Number)?.toDouble() ?: v.toString().trim().toDoubleOrNull()
                            if (dv != null && dv != Math.floor(dv)) { mark("protocol numeric"); return }
                            add(v, true, depth + 1); return
                        }
                    }
                }
                when (v) {
                    null, org.json.JSONObject.NULL -> {}
                    is org.json.JSONObject -> {
                        // 同级错误证据使 message/detail 进错误上下文;
                        // error_detail:null 良性不触发(与 Dart 同表)。
                        val siblingErr = errCtx ||
                            errorishKeys.any { v.has(it) && !benignValue(v.opt(it), depth) } ||
                            (v.has("success") && !successBenignPure(v.opt("success"), depth)) ||
                            (v.has("ok") && !successBenignPure(v.opt("ok"), depth)) ||
                            listOf("code", "error_code", "errorCode", "err_code", "errno", "status_code", "statusCode")
                                .any { v.has(it) && !benignValue(v.opt(it), depth) } ||
                            typeKeys.any { v.has(it) && typeErr(v.opt(it), depth) }
                        if (!msgOnly) {
                            for (k in codeKeys) {
                                if (v.has(k)) add(v.opt(k), true, depth + 1, !errCtx && k in setOf("status", "state", "code", "status_code", "statusCode"))
                            }
                            for (k in typeKeys) if (v.has(k)) add(v.opt(k), true, depth + 1, typeField = true)
                            for (k in listOf("kind", "category")) {
                                if (!v.has(k)) continue
                                val kv = v.opt(k)
                                val kvNum = (kv as? Number)?.toDouble() ?: kv?.toString()?.trim()?.toDoubleOrNull()
                                if (!typeErr(kv, depth) && (benignValue(kv, depth) || kvNum == null)) continue
                                add(kv, true, depth + 1, typeField = true)
                            }
                            for (k in listOf("success", "ok")) if (v.has(k)) successCheck(v.opt(k), depth + 1)
                        }
                        for (k in msgKeys) {
                            if (!v.has(k)) continue
                            if (msgOnly || siblingErr) add(v.opt(k), true, depth + 1)
                        }
                        for (k in wrapperKeys) {
                            if (v.has(k)) add(v.opt(k), siblingErr || k in errorishKeys, depth + 1, msgOnly = msgOnly)
                        }
                    }
                    is org.json.JSONArray -> {
                        if (v.length() > 512) mark("protocol breadth")
                        for (i in 0 until minOf(v.length(), 512)) add(v.opt(i), errCtx, depth + 1, msgOnly = msgOnly)
                    }
                    is Boolean -> if (v && errCtx && !msgOnly) mark()
                    else -> {
                        if (msgOnly && !errCtx) return
                        val b = if (statusField) benignValue(v, depth)
                            else if (errCtx) (norm(v) in errBenign || (v is Number && benignValue(v, depth)))
                            else benignValue(v, depth)
                        if (!b) {
                            // 非整数数值/数字串(code:429.5)只判协议,
                            // 不经 429 子串冒充限流定类(与 Dart 同表)。
                            val dv = (v as? Number)?.toDouble() ?: norm(v).toDoubleOrNull()
                            mark(if (dv != null && dv != Math.floor(dv)) "protocol numeric" else norm(v))
                        }
                    }
                }
            }
            // success/ok 带副作用核查:数组逐项、对象按错误上下文
            // 递归(success:{message:captcha}/success:[false]/
            // success:[] 均停,不假成功);标量失败带原文定类
            // (success:429 判限流,success:"captcha" 判验证码)。
            successCheck = { v, depth ->
                if (depth > 12 || !spend()) { mark("protocol depth"); false } else
                when (v) {
                    null, org.json.JSONObject.NULL -> true
                    is org.json.JSONArray -> {
                        if (v.length() == 0 || v.length() > 512) { mark("success empty"); false }
                        else {
                            var ok = true
                            for (i in 0 until v.length()) if (!successCheck(v.opt(i), depth + 1)) ok = false
                            ok
                        }
                    }
                    is org.json.JSONObject -> {
                        if (v.length() == 0) { mark("success empty"); false }
                        else {
                            val before = errorEvents
                            add(v, true, depth + 1)
                            errorEvents == before
                        }
                    }
                    else -> {
                        if (successBenignPure(v, depth)) true
                        else {
                            // 非整数数值不冒充具体码定类。
                            val dv = (v as? Number)?.toDouble() ?: norm(v).toDoubleOrNull()
                            mark(if (dv != null && dv != Math.floor(dv)) "protocol numeric" else norm(v))
                            false
                        }
                    }
                }
            }
            add(root, false, 0)
            if (has) add(root, false, 0, msgOnly = true)
            return if (has) parts.joinToString(" ").ifEmpty { "protocol" } else ""
        }
        // body 优先:结构递归(对象/顶层数组/包装标量数组),无结构
        // 错误才状态兜底;已解析 JSON 不扫全文(提示词/正文回显抑制),
        // 非 JSON(WAF 挑战页/纯文本)才扫 body 定类。
        val trimmed = body.trim()
        val parsed: Any? = try {
            when {
                trimmed.startsWith("{") -> org.json.JSONObject(trimmed)
                trimmed.startsWith("[") -> org.json.JSONArray(trimmed)
                trimmed.startsWith("\"") || trimmed.firstOrNull()?.isDigit() == true ||
                    trimmed.startsWith("-") || trimmed in setOf("true", "false", "null") ->
                    org.json.JSONTokener(trimmed).nextValue()
                else -> null
            }
        } catch (e: Throwable) { null }
        val hint = when {
            parsed == null -> ""
            parsed == false -> "false"
            else -> hintOf(parsed)
        }
        if (status in 200..299) {
            if (parsed == null) {
                if (trimmed.isEmpty()) return null
                // 2xx 强 WAF 挑战页停风控,不只判协议放行续打。
                val bl = body.lowercase().replace(Regex("[_\\-]+"), " ")
                return if (bl.contains("just a moment") || bl.contains("challenge platform") ||
                    bl.contains("cf ray") || bl.contains("attention required") ||
                    bl.contains("web application firewall")
                ) "PRE_${prefix}_RISK_CONTROL" else "PRE_${prefix}_PROTOCOL"
            }
            if (hint.isEmpty()) return null
        }
        // >=300 body 全扫与结构 hint 合并只升不降(预检不掩 body);
        // 2xx 只认结构 hint,正文/提示词回显不扫。
        val low = (hint + if (status >= 300 || parsed == null) " " + body.lowercase() else "")
            .replace(Regex("[_\\-]+"), " ")
        val num = Regex("(^|[^0-9])(401|403|426|429)([^0-9]|$)").find(low)?.groupValues?.get(2)?.toIntOrNull()
        val waf = Regex("(^|[^a-z])waf([^a-z]|$)").containsMatchIn(low) ||
            low.contains("web application firewall") || low.contains("just a moment") ||
            low.contains("attention required") || low.contains("challenge platform") ||
            low.contains("cf ray") || low.contains("request blocked") ||
            low.contains("blocked by") || low.contains("security check") ||
            (low.contains("cloudflare") && (low.contains("challenge") || low.contains("blocked") || low.contains("ray id") || low.contains("cf ray") || low.contains("denied")))
        // 与 Dart 同优先级:封号>验证码>429>风控(含 WAF)>额度>auth>协议。
        return when {
            low.contains("account disabled") || low.contains("banned") || low.contains("封禁") || low.contains("deactivated") || low.contains("账号已禁用") || low.contains("账户已停用") -> "PRE_${prefix}_BANNED"
            low.contains("captcha") || low.contains("verify you are human") || low.contains("验证码") || low.contains("人机验证") || low.contains("滑块验证") -> "PRE_${prefix}_CAPTCHA"
            status == 429 || num == 429 || low.contains("rate limit") || low.contains("too many") || low.contains("请求过于频繁") || low.contains("操作频繁") || low.contains("限流") || low.contains("稍后再试") -> "PRE_${prefix}_HTTP_429"
            waf || low.contains("risk") || low.contains("风控") || low.contains("风险控制") || low.contains("安全验证") || low.contains("suspended") || low.contains("异常访问") -> "PRE_${prefix}_RISK_CONTROL"
            low.contains("quota exceeded") || low.contains("insufficient quota") || low.contains("quota exhausted") || low.contains("额度不足") || low.contains("用量已达上限") || low.contains("额度已用尽") -> "PRE_${prefix}_QUOTA_EXCEEDED"
            status == 401 || status == 403 || status in 300..399 || num == 401 || num == 403 || low.contains("unauthenticated") || low.contains("permission denied") || low.contains("access denied") || Regex("(^|[^a-z])(denied|expired)([^a-z]|$)").containsMatchIn(low) || low.contains("unauthorized") || low.contains("session expired") || low.contains("needs auth") || low.contains("needs login") || low.contains("login required") || low.contains("login wall") || low.contains("sign in required") || low.contains("not authenticated") || low.contains("authentication required") || low.contains("token expired") || low.contains("session invalid") || low.contains("invalid session") || low.contains("invalid token") || low.contains("forbidden") || low.contains("710012001") || low.contains("710012002") || low.contains("登录失效") || low.contains("登录已过期") || low.contains("未登录") || low.contains("身份验证失败") || low.contains("请先登录") || low.contains("需要登录") -> when(prefix){"QUOTA"->"QUOTA_NEEDS_AUTH";"MUSE"->"MUSE_NEEDS_AUTH";"XIAODOU"->"XIAODOU_NEEDS_AUTH";else->"CUE_NEEDS_AUTH"}
            status == 426 || num == 426 || low.contains("protocol") || low.contains("unsupported version") || low.contains("upgrade required") -> "PRE_${prefix}_PROTOCOL"
            status !in 200..299 -> "PRE_${prefix}_HTTP_$status"
            else -> "PRE_${prefix}_PROTOCOL"
        }
    }

    // Cue RPC 停判:非2xx/auth/风险 payload 一律停,绝不第二 RPC 续撞。
    private fun cueRpcStop(status: Int, body: String, prefix: String): String? = structuredStop(status, body, prefix)

    // Cue 帧结构解析:join 只认明确 ack 结构(回显 join id,或
    // join/joined 类型+本会话 id),子串含 sessionUid/join 不算;
    // stopped 只认本轮 ack(user chat id=msgId)/running 之后。
    private fun cueFramePayload(t: String): Any? {
        val start = t.indexOf('[')
        if (start < 0) return null
        return try { org.json.JSONArray(t.substring(start)) } catch (e: Exception) { null }
    }

    private fun cueJoinAck(t: String, joinId: String, sessionUid: String): Boolean {
        val arr = cueFramePayload(t) as? org.json.JSONArray ?: return false
        if (t.startsWith("42") && (arr.length() < 2 || arr.optString(0) != "message")) return false
        var found = false
        fun walk(v: Any?, depth: Int) {
            if (found || depth > 8) return
            when (v) {
                is org.json.JSONObject -> {
                    val type = v.optString("type").lowercase()
                    val sid = v.optString("sessionId").ifEmpty { v.optString("sessionUid") }
                    val sessionOk = sid == sessionUid
                    if ((v.optString("id") == joinId && (type.contains("join") || sessionOk)) ||
                        (sessionOk && type in setOf(
                            "join_session_ack", "session_joined", "joined", "join_ack", "join_session",
                        )) ||
                        (sessionOk && v.optBoolean("joined"))
                    ) {
                        found = true
                        return
                    }
                    val keys = v.keys()
                    while (keys.hasNext()) walk(v.opt(keys.next()), depth + 1)
                }
                is org.json.JSONArray -> for (i in 0 until v.length()) walk(v.opt(i), depth + 1)
            }
        }
        walk(arr, 0)
        return found
    }

    /** 返回 (本轮ack, running, stopped/error)。陈旧/快照/异会话帧不计。 */
    private fun cueFrameSignals(
        t: String,
        msgId: String,
        sessionUid: String,
        sentAtMs: Long,
    ): Triple<Boolean, Boolean, Boolean> {
        val arr = cueFramePayload(t) as? org.json.JSONArray
            ?: return Triple(false, false, false)
        if (arr.length() < 2 || arr.optString(0) != "message") return Triple(false, false, false)
        var ack = false
        var running = false
        var terminal = false
        fun walk(v: Any?, depth: Int) {
            if (depth > 8) return
            when (v) {
                is org.json.JSONObject -> {
                    val sid = v.optString("sessionId")
                    if (sid.isNotEmpty() && sid != sessionUid) return
                    if (v.optString("id") == msgId && v.optString("sender") == "user") ack = true
                    val tsRaw = v.opt("timestamp")
                    val ts = when (tsRaw) {
                        is Number -> tsRaw.toLong()
                        is String -> tsRaw.toLongOrNull()
                        else -> null
                    }
                    val stale = ts != null && ts < sentAtMs - 2000
                    if (!stale && !v.optBoolean("fromSnapshot")) {
                        when (v.optString("agentStatus").lowercase()) {
                            "running", "thinking", "working", "pending" -> running = true
                            "stopped", "error" -> terminal = true
                        }
                        if (v.optString("type") == "chatDelta" &&
                            v.optString("sender").ifEmpty { "assistant" } == "assistant"
                        ) {
                            running = true
                        }
                    }
                    val keys = v.keys()
                    while (keys.hasNext()) walk(v.opt(keys.next()), depth + 1)
                }
                is org.json.JSONArray -> for (i in 0 until v.length()) walk(v.opt(i), depth + 1)
            }
        }
        walk(arr.opt(1), 0)
        return Triple(ack, running, terminal)
    }

    private fun cueSend(call: MethodCall, result: MethodChannel.Result) {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val prompt = call.argument<String>("prompt")
        val msgId = call.argument<String>("msgId")
        val sentAtMs = (call.argument<Number>("sentAtMs"))?.toLong()
        val timezone = call.argument<String>("timezone") ?: "Asia/Shanghai"
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "cue" ||
            bound.domains != listOf("cue.im") ||
            prompt.isNullOrEmpty() || prompt.length > 65536 ||
            msgId == null || !msgId.matches(Regex("^[A-Za-z0-9]{22}$")) ||
            sentAtMs == null || timezone.length > 64
        ) {
            result.error("PRE_CUE_REQUEST_REJECTED", null, null)
            return
        }
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !hasSessionCookie("cue", cookie)) {
            result.error("CUE_NEEDS_AUTH", "cookie missing", null)
            return
        }
        thread { setGateCtx(call, "cue");
            val submitted = java.util.concurrent.atomic.AtomicBoolean(false)
            val frames = mutableListOf<String>()
            var ws: CueWs? = null
            try {
                val token = cueToken(cookie) ?: throw IllegalStateException("CUE_NEEDS_AUTH")
                // 1) 选会话:ListAgentsV2 优先 isManus,无则 InitManusAgent。
                var sessionUid: String? = null
                val (listStatus, listBody) = cueRpc(
                    cookie, token, "agents.v1.AgentsService/ListAgentsV2",
                    """{"agentsOffset":0,"agentsLimit":100,"channelsOffset":0,"channelsLimit":1}""",
                )
                cueRpcStop(listStatus, listBody, "CUE")?.let { throw IllegalStateException(it) }
                if (listStatus in 200..299) {
                    val agents = org.json.JSONObject(listBody).optJSONArray("agents")
                    if (agents != null) {
                        for (i in 0 until agents.length()) {
                            val a = agents.optJSONObject(i) ?: continue
                            val uid = a.optString("sessionUid").trim()
                            if (uid.isNotEmpty() && a.optBoolean("isManus")) { sessionUid = uid; break }
                        }
                    } // 非 Manus 会话不 fallback 选错会话
                }
                if (sessionUid.isNullOrEmpty()) {
                    val (initStatus, initBody) = cueRpc(
                        cookie, token, "agents.v1.AgentsService/InitManusAgent", "{}",
                    )
                    cueRpcStop(initStatus, initBody, "CUE")?.let { throw IllegalStateException(it) }
                    if (initStatus in 200..299) {
                        sessionUid = org.json.JSONObject(initBody).optJSONObject("agent")
                            ?.optString("sessionUid")?.trim()
                    }
                }
                if (sessionUid.isNullOrEmpty()) throw IllegalStateException("PRE_CUE_NO_SESSION")
                // 2) WS:open -> CONNECT{token} -> join_session。
                ws = CueWs(cookie, timezone) { requireGate(submitted.get()) }
                ws.setTimeoutMs(5000) // 建后即设,open/ack 截止才生效
                val openDeadline = System.currentTimeMillis() + 10000
                while (true) {
                    if (System.currentTimeMillis() > openDeadline) throw IllegalStateException("PRE_CUE_WS_OPEN_TIMEOUT")
                    val t = try { ws.readText() } catch (e: java.net.SocketTimeoutException) { continue }
                        ?: throw IllegalStateException("PRE_CUE_WS_CLOSED")
                    if (t == "2") ws.sendText("3") else if (t.startsWith("0")) break
                    else if (t.startsWith("42")) frames.add(t)
                }
                ws.sendText(if (token.isNullOrEmpty()) "40" else "40" + org.json.JSONObject().put("token", token).toString())
                val ackDeadline = System.currentTimeMillis() + 10000
                while (true) {
                    if (System.currentTimeMillis() > ackDeadline) throw IllegalStateException("PRE_CUE_WS_ACK_TIMEOUT")
                    val t = try { ws.readText() } catch (e: java.net.SocketTimeoutException) { continue }
                        ?: throw IllegalStateException("PRE_CUE_WS_CLOSED")
                    if (t == "2") {
                        ws.sendText("3")
                    } else if (t.startsWith("44")) {
                        throw IllegalStateException("CUE_NEEDS_AUTH")
                    } else if (t.startsWith("40")) {
                        break
                    } else if (t.startsWith("42")) {
                        frames.add(t)
                    }
                }
                val joinId = cueId22()
                val join = org.json.JSONArray()
                    .put("message")
                    .put(
                        org.json.JSONObject()
                            .put("id", joinId)
                            .put("type", "join_session")
                            .put("sessionId", sessionUid)
                            .put("lastMessageId", "new_session")
                            .put("version", 2)
                            .put("timestamp", System.currentTimeMillis()),
                    )
                requireGate()
                ws.sendText("42$join")
                // join 确认:只认明确 ack 结构;期间帧一律入列不丢,
                // 未确认不提交(历史帧含 sessionUid 不算 joined)。
                val joinDeadline = System.currentTimeMillis() + 10000
                var joined = false
                ws.setTimeoutMs(5000)
                while (System.currentTimeMillis() < joinDeadline && !joined) {
                    val t = try { ws.readText() } catch (e: java.net.SocketTimeoutException) { continue } ?: break
                    if (t == "2") { ws.sendText("3"); continue }
                    if (t.startsWith("44")) throw IllegalStateException("CUE_NEEDS_AUTH")
                    if (t.startsWith("42") || t.startsWith("43")) frames.add(t)
                    if (cueJoinAck(t, joinId, sessionUid!!)) joined = true
                }
                if (!joined) throw IllegalStateException("PRE_CUE_JOIN_UNCONFIRMED")
                // 3) user_message:写出即提交,此后失败一律 POST_。
                val userMsg = org.json.JSONArray()
                    .put("message")
                    .put(
                        org.json.JSONObject()
                            .put("id", msgId)
                            .put("type", "user_message")
                            .put("sessionId", sessionUid)
                            .put("timestamp", sentAtMs)
                            .put("agentVersion", "agent")
                            .put("messageType", "text")
                            .put("content", prompt),
                    )
                requireGate()
                submitted.set(true)
                ws.sendText("42$userMsg")
                // 4) 收帧:settled 标记后 800ms 宽限;90s 无活动或 600s 上限收尾。
                var totalBytes = 0
                val totalDeadline = System.currentTimeMillis() + 600000
                var lastActivity = System.currentTimeMillis()
                var settleAt: Long? = null
                var sawAckOrRunning = false
                ws.setTimeoutMs(5000)
                while (System.currentTimeMillis() < totalDeadline) {
                    val now = System.currentTimeMillis()
                    if (settleAt != null && now >= settleAt) break
                    if (now - lastActivity >= 90000) break
                    val t = try {
                        ws.readText()
                    } catch (e: java.net.SocketTimeoutException) {
                        continue
                    } ?: break
                    lastActivity = System.currentTimeMillis()
                    if (t == "2") {
                        ws.sendText("3")
                        continue
                    }
                    if (t.startsWith("44") || t.startsWith("41")) throw IllegalStateException("CUE_NEEDS_AUTH")
                    if (t.startsWith("42")) {
                        frames.add(t)
                        totalBytes += t.length
                        if (totalBytes > 8 * 1024 * 1024) break
                        val (ack, running, terminal) =
                            cueFrameSignals(t, msgId, sessionUid!!, sentAtMs)
                        if (ack || running) sawAckOrRunning = true
                        if (settleAt == null && terminal && sawAckOrRunning) {
                            settleAt = System.currentTimeMillis() + 800
                        }
                    }
                }
                ws.close()
                val uid = sessionUid
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("sessionUid" to uid, "frames" to frames))
                }
            } catch (e: Exception) {
                ws?.close()
                val msg = e.message ?: e.javaClass.simpleName
                val code = if (msg.contains("CUE_NEEDS_AUTH")) "CUE_NEEDS_AUTH"
                    else stageCode(msg, submitted.get(), "PRE_CUE_FAILED", "POST_CUE_FAILED")
                val partial = frames.joinToString("\n").takeLast(60000)
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, partial)
                }
            }
        }
    }

    // ---- Muse 协议(对照原版 protocol_muse.rs,借方法不抄代码) ----
    // auth/check -> wake/lease-vm -> token/notary -> Noise XX WS ->
    // /chat/subscribe + /chat/stream;审批 sentinel GET /approvals
    // 只核实上报,永不自动批准。cookie/token 只在此解密注入,
    // 永不回 Dart/不记日志;只回事件行与审批 JSON。
    // 错误码带阶段:PRE_=提交前,PRE_CVM=CVM 机密实例(唯一回退),
    // POST_=已提交,MUSE_NEEDS_AUTH=登录失效。未真机联调,实验性。

    private fun musePost(cookie: String, path: String, body: String, timeoutMs: Int, userAgent: String? = null): Pair<Int, String> { requireGate()
        val conn = URL("https://muse.ai$path").openConnection() as HttpsURLConnection
        conn.requestMethod = "POST"
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000
        conn.readTimeout = timeoutMs
        conn.doOutput = true
        conn.setRequestProperty("Cookie", cookieHeader(cookie))
        conn.setRequestProperty("Origin", "https://muse.ai")
        conn.setRequestProperty("Referer", "https://muse.ai/")
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("sec-fetch-site", "same-origin")
        conn.setRequestProperty("sec-fetch-mode", "cors")
        conn.setRequestProperty("sec-fetch-dest", "empty")
        if (!userAgent.isNullOrEmpty()) conn.setRequestProperty("User-Agent", userAgent)
        conn.connect()
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.readBytes()?.take(1024 * 1024)?.toByteArray()?.toString(Charsets.UTF_8) ?: ""
        conn.disconnect()
        return status to text
    }

    private fun museWafLike(body: String): Boolean {
        val low = body.trimStart().lowercase()
        return low.startsWith("<") || low.contains("cloudflare") || low.contains("captcha") ||
            low.contains("just a moment") || low.contains("attention required") || low.contains("access denied")
    }

    // X25519 纯 Kotlin(BigInteger Montgomery ladder),minSdk 26 无
    // 平台 XDH 保证;只用于 Noise 握手 DH,不存私钥。
    private object MuseX25519 {
        private val p: java.math.BigInteger =
            java.math.BigInteger.TWO.pow(255).subtract(java.math.BigInteger.valueOf(19))
        private val a24 = java.math.BigInteger.valueOf(121665)

        private fun decodeLE(b: ByteArray): java.math.BigInteger {
            val rev = ByteArray(b.size) { b[b.size - 1 - it] }
            return java.math.BigInteger(1, rev)
        }

        private fun encodeLE(v: java.math.BigInteger): ByteArray {
            val be = v.toByteArray()
            val out = ByteArray(32)
            for (i in 0 until minOf(32, be.size)) out[i] = be[be.size - 1 - i]
            return out
        }

        fun keypair(random: java.security.SecureRandom): Pair<ByteArray, ByteArray> {
            val priv = ByteArray(32).also { random.nextBytes(it) }
            return priv to dh(priv, ByteArray(32).also { it[0] = 9 })
        }

        fun dh(priv: ByteArray, pub: ByteArray): ByteArray {
            val k = priv.copyOf()
            k[0] = (k[0].toInt() and 248).toByte()
            k[31] = ((k[31].toInt() and 127) or 64).toByte()
            val scalar = decodeLE(k)
            val uBytes = pub.copyOf()
            uBytes[31] = (uBytes[31].toInt() and 127).toByte()
            val x1 = decodeLE(uBytes).mod(p)
            var x2 = java.math.BigInteger.ONE
            var z2 = java.math.BigInteger.ZERO
            var x3 = x1
            var z3 = java.math.BigInteger.ONE
            var swap = 0
            for (t in 254 downTo 0) {
                val bit = if (scalar.testBit(t)) 1 else 0
                swap = swap xor bit
                if (swap == 1) {
                    val tx = x2; x2 = x3; x3 = tx
                    val tz = z2; z2 = z3; z3 = tz
                }
                swap = bit
                val a = x2.add(z2).mod(p)
                val aa = a.multiply(a).mod(p)
                val b = x2.subtract(z2).mod(p)
                val bb = b.multiply(b).mod(p)
                val e = aa.subtract(bb).mod(p)
                val c = x3.add(z3).mod(p)
                val d = x3.subtract(z3).mod(p)
                val da = d.multiply(a).mod(p)
                val cb = c.multiply(b).mod(p)
                x3 = da.add(cb).mod(p).let { it.multiply(it).mod(p) }
                z3 = x1.multiply(da.subtract(cb).mod(p).let { it.multiply(it).mod(p) }).mod(p)
                x2 = aa.multiply(bb).mod(p)
                z2 = e.multiply(aa.add(a24.multiply(e)).mod(p)).mod(p)
            }
            if (swap == 1) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            val result = x2.multiply(z2.modPow(p.subtract(java.math.BigInteger.TWO), p)).mod(p)
            return encodeLE(result)
        }
    }

    // Noise_XX_25519_AESGCM_SHA256 手写(SymmetricState/CipherState)。
    // AESGCM nonce:32 位零 + 64 位大端计数(Noise 规范 12.3)。
    private class MuseNoise {
        private var h: ByteArray
        private var ck: ByteArray
        private var k: ByteArray? = null
        private var n = 0L

        init {
            val name = "Noise_XX_25519_AESGCM_SHA256".toByteArray(Charsets.UTF_8)
            h = if (name.size <= 32) name + ByteArray(32 - name.size) else sha256(name)
            ck = h.copyOf()
            mixHash(ByteArray(0)) // 空 prologue
        }

        private fun sha256(data: ByteArray): ByteArray =
            java.security.MessageDigest.getInstance("SHA-256").digest(data)

        private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
            val mac = javax.crypto.Mac.getInstance("HmacSHA256")
            mac.init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }

        private fun hkdf(salt: ByteArray, ikm: ByteArray, outputs: Int): List<ByteArray> {
            val temp = hmac(salt, ikm)
            val out = mutableListOf<ByteArray>()
            var prev = ByteArray(0)
            for (i in 1..outputs) {
                prev = hmac(temp, prev + byteArrayOf(i.toByte()))
                out.add(prev)
            }
            return out
        }

        fun mixHash(data: ByteArray) {
            h = sha256(h + data)
        }

        fun mixKey(ikm: ByteArray) {
            val parts = hkdf(ck, ikm, 2)
            ck = parts[0]
            k = parts[1]
            n = 0
        }

        private fun aesGcm(key: ByteArray, nonce: Long, ad: ByteArray, data: ByteArray, encrypt: Boolean): ByteArray {
            val iv = ByteArray(12)
            for (i in 0 until 8) iv[4 + i] = (nonce shr (56 - 8 * i)).toByte()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, iv),
            )
            if (ad.isNotEmpty()) cipher.updateAAD(ad)
            return cipher.doFinal(data)
        }

        fun encryptAndHash(plain: ByteArray): ByteArray {
            val key = k
            val ct = if (key == null) plain else aesGcm(key, n++, h, plain, true)
            mixHash(ct)
            return ct
        }

        fun decryptAndHash(ct: ByteArray): ByteArray {
            val key = k
            val plain = if (key == null) ct else aesGcm(key, n++, h, ct, false)
            mixHash(ct)
            return plain
        }

        fun split(): Pair<ByteArray, ByteArray> {
            val parts = hkdf(ck, ByteArray(0), 2)
            return parts[0] to parts[1]
        }

        fun transportEncrypt(key: ByteArray, nonce: Long, plain: ByteArray): ByteArray =
            aesGcm(key, nonce, ByteArray(0), plain, true)

        fun transportDecrypt(key: ByteArray, nonce: Long, ct: ByteArray): ByteArray =
            aesGcm(key, nonce, ByteArray(0), ct, false)
    }

    private class MusePbWriter {
        private val out = java.io.ByteArrayOutputStream()
        private fun varint(v0: Long) {
            var v = v0
            while (v > 0x7f) {
                out.write(((v and 0x7f) or 0x80).toInt())
                v = v ushr 7
            }
            out.write(v.toInt())
        }
        fun uint(field: Int, v: Long): MusePbWriter {
            varint((field shl 3).toLong()); varint(v); return this
        }
        fun bytes(field: Int, b: ByteArray): MusePbWriter {
            varint(((field shl 3) or 2).toLong()); varint(b.size.toLong()); out.write(b); return this
        }
        fun string(field: Int, s: String): MusePbWriter = bytes(field, s.toByteArray(Charsets.UTF_8))
        fun bool(field: Int, v: Boolean): MusePbWriter = uint(field, if (v) 1 else 0)
        fun finish(): ByteArray = out.toByteArray()
    }

    private data class MusePbField(val field: Int, val int: Long?, val bytes: ByteArray?)

    private fun musePbDecode(buf: ByteArray): List<MusePbField> {
        val out = mutableListOf<MusePbField>()
        var pos = 0
        fun readVarint(): Long {
            var res = 0L
            var shift = 0
            while (true) {
                if (pos >= buf.size) throw IllegalStateException("pb truncated")
                val b = buf[pos++].toInt() and 0xFF
                res = res or ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) return res
                shift += 7
                if (shift > 63) throw IllegalStateException("pb overflow")
            }
        }
        while (pos < buf.size) {
            val key = readVarint()
            val field = (key ushr 3).toInt()
            when ((key and 7).toInt()) {
                0 -> out.add(MusePbField(field, readVarint(), null))
                2 -> {
                    val len = readVarint().toInt()
                    if (len < 0 || pos + len > buf.size) throw IllegalStateException("pb truncated bytes")
                    out.add(MusePbField(field, null, buf.copyOfRange(pos, pos + len)))
                    pos += len
                }
                1 -> pos = minOf(pos + 8, buf.size)
                5 -> pos = minOf(pos + 4, buf.size)
                else -> throw IllegalStateException("pb wire")
            }
        }
        return out
    }

    /** 最小二进制 WS 客户端(SSLSocket 手写帧):只连网关白名单主机。 */
    private class MuseWs(host: String, pathQuery: String, private val gateCheck: () -> Unit) {
        private val socket: javax.net.ssl.SSLSocket
        private val input: java.io.BufferedInputStream
        private val output: java.io.OutputStream
        private val random = java.security.SecureRandom()
        @Volatile private var timeoutMs = 30000
        private var pendingBinary: java.io.ByteArrayOutputStream? = null

        init {
            gateCheck() // 构造第一行查门:关门不连、不发 token
            socket = AccountProfilePlugin.verifiedTlsSocket(host, gateCheck)
            input = java.io.BufferedInputStream(socket.inputStream)
            output = socket.outputStream
            val key = Base64.encodeToString(ByteArray(16).also { random.nextBytes(it) }, Base64.NO_WRAP)
            val req = "GET $pathQuery HTTP/1.1\r\nHost: $host\r\nUpgrade: websocket\r\n" +
                "Connection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n"
            try {
                gateCheck() // 写升级请求(含 auth_token)前再查
                output.write(req.toByteArray(Charsets.UTF_8))
                output.flush()
                socket.soTimeout = 500
                val head = StringBuilder()
                val buf = ByteArray(1)
                val hsDeadline = System.currentTimeMillis() + 15000
                var lastGate = System.currentTimeMillis()
                while (!head.endsWith("\r\n\r\n") && head.length < 16384) {
                    val n = try { input.read(buf) } catch (e: java.net.SocketTimeoutException) {
                        gateCheck()
                        if (System.currentTimeMillis() > hsDeadline) throw IllegalStateException("PRE_WS_HANDSHAKE_TIMEOUT")
                        continue
                    }
                    if (n < 0) break
                    head.append(buf[0].toInt().toChar())
                    if (System.currentTimeMillis() - lastGate > 250) { gateCheck(); lastGate = System.currentTimeMillis() }
                    if (System.currentTimeMillis() > hsDeadline) throw IllegalStateException("PRE_WS_HANDSHAKE_TIMEOUT")
                }
                gateCheck()
                AccountProfilePlugin.verifyWs101(head.toString(), key)
            } catch (e: Exception) {
                try { socket.close() } catch (_: Exception) { }
                throw e
            }
        }

        fun setTimeoutMs(ms: Int) {
            timeoutMs = ms.coerceAtLeast(50)
            socket.soTimeout = minOf(timeoutMs, 500)
        }

        private fun readByteGated(frameStarted: Boolean, idleDeadline: Long): Int {
            while (true) {
                try {
                    return input.read()
                } catch (e: java.net.SocketTimeoutException) {
                    gateCheck()
                    if (System.currentTimeMillis() >= idleDeadline) {
                        if (frameStarted) throw IllegalStateException("WS_FRAME_TIMEOUT")
                        throw e
                    }
                }
            }
        }

        fun sendBinary(payload: ByteArray) { gateCheck()
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val head = java.io.ByteArrayOutputStream()
            head.write(0x82)
            when {
                payload.size < 126 -> head.write(0x80 or payload.size)
                payload.size <= 0xFFFF -> {
                    head.write(0x80 or 126)
                    head.write(payload.size shr 8)
                    head.write(payload.size and 0xFF)
                }
                else -> {
                    head.write(0x80 or 127)
                    for (i in 7 downTo 0) head.write((payload.size.toLong() shr (8 * i)).toInt() and 0xFF)
                }
            }
            head.write(mask)
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(head.toByteArray())
                output.write(masked)
                output.flush()
            }
        }

        private fun sendPong(payload: ByteArray) { gateCheck()
            val mask = ByteArray(4).also { random.nextBytes(it) }
            val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
            synchronized(output) {
                output.write(0x8A)
                output.write(0x80 or payload.size)
                output.write(mask)
                output.write(masked)
                output.flush()
            }
        }

        fun readBinary(): ByteArray? { gateCheck()
            var lastGate = System.currentTimeMillis()
            val overallDeadline = System.currentTimeMillis() + timeoutMs
            while (true) {
                gateCheck()
                // ping/分片滴流不无限占读:总截止到帧界抛可重试超时,
                // pending 分片保留,调用方查自身截止后可续读。
                if (System.currentTimeMillis() > overallDeadline) throw java.net.SocketTimeoutException("ws read deadline")
                val idleDeadline = System.currentTimeMillis() + timeoutMs
                val b0 = readByteGated(false, idleDeadline)
                if (b0 < 0) return null
                val b1 = readByteGated(true, idleDeadline)
                if (b1 < 0) return null
                val fin = b0 and 0x80 != 0
                val opcode = b0 and 0x0F
                if (b0 and 0x70 != 0) throw IllegalStateException("WS_FRAME_RSV")
                if (b1 and 0x80 != 0) throw IllegalStateException("WS_FRAME_MASKED_SERVER")
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    val hi = readByteGated(true, idleDeadline); val lo = readByteGated(true, idleDeadline)
                    if (hi < 0 || lo < 0) return null
                    len = ((hi shl 8) or lo).toLong()
                } else if (len == 127L) {
                    len = 0
                    repeat(8) {
                        val x = readByteGated(true, idleDeadline)
                        if (x < 0) return null
                        len = (len shl 8) or x.toLong()
                    }
                }
                if (len < 0 || len > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                if (opcode >= 8 && (!fin || len > 125)) throw IllegalStateException("WS_FRAME_CONTROL")
                val payload = ByteArray(len.toInt())
                var off = 0
                while (off < payload.size) {
                    val n = try {
                        input.read(payload, off, payload.size - off)
                    } catch (e: java.net.SocketTimeoutException) {
                        gateCheck()
                        if (System.currentTimeMillis() >= idleDeadline) throw IllegalStateException("WS_FRAME_TIMEOUT")
                        continue
                    }
                    if (n < 0) return null
                    off += n
                    if (System.currentTimeMillis() - lastGate > 250) { gateCheck(); lastGate = System.currentTimeMillis() }
                }
                when (opcode) {
                    9 -> sendPong(payload)
                    10 -> continue
                    8 -> return null
                    2 -> {
                        if (pendingBinary != null) throw IllegalStateException("WS_FRAME_INTERLEAVED")
                        if (fin) return payload
                        pendingBinary = java.io.ByteArrayOutputStream().also { it.write(payload) }
                    }
                    0 -> {
                        val acc = pendingBinary ?: throw IllegalStateException("WS_FRAME_ORPHAN_CONTINUATION")
                        acc.write(payload)
                        if (acc.size() > 8 * 1024 * 1024) throw IllegalStateException("WS_FRAME_TOO_LARGE")
                        if (fin) { pendingBinary = null; return acc.toByteArray() }
                    }
                    else -> throw IllegalStateException("WS_FRAME_OPCODE_$opcode")
                }
            }
        }

        fun close() {
            try { socket.close() } catch (_: Exception) { }
        }
    }

    private fun museSend(call: MethodCall, result: MethodChannel.Result) {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val prompt = call.argument<String>("prompt")
        val nodeId = call.argument<String>("nodeId")
        val userAgent = call.argument<String>("userAgent")?.takeIf { it.length <= 512 && !it.contains("\r") && !it.contains("\n") }
        val bound = if (profileId == null) null else decodeBinding(bindings().getString(profileId, null))
        if (!validId(profileId) || !validId(accountId) || bound == null ||
            bound.accountId != accountId || bound.channel != "muse" ||
            bound.domains != listOf("muse.ai") ||
            prompt.isNullOrEmpty() || prompt.length > 65536 || nodeId.isNullOrEmpty() || nodeId.length > 128
        ) {
            result.error("PRE_MUSE_REQUEST_REJECTED", null, null)
            return
        }
        val cookie = try { decryptCookie(profileId!!) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !hasSessionCookie("muse", cookie)) {
            result.error("MUSE_NEEDS_AUTH", null, null)
            return
        }
        thread {
            setGateCtx(call, "muse")
            var ws: MuseWs? = null
            val submitted = java.util.concurrent.atomic.AtomicBoolean(false)
            val lines = mutableListOf<String>()
            try {
                // 1) auth/check
                val (authStatus, authBody) = musePost(cookie, "/api/auth/check", "{}", 15000, userAgent)
                // body 先行定类;structured 判 auth 但 body 是 WAF
                // 挑战页时升风控停,不判 needsAuth 放行重打撞 WAF。
                structuredStop(authStatus, authBody, "MUSE")?.let {
                    throw IllegalStateException(if (it == "MUSE_NEEDS_AUTH" && museWafLike(authBody)) "PRE_RISK_WAF" else it)
                }
                if (authStatus !in 200..299) throw IllegalStateException("PRE_MUSE_HTTP_$authStatus")
                val authOk = try {
                    val o = org.json.JSONObject(authBody)
                    o.optBoolean("ok", false) || o.optBoolean("authenticated", false) ||
                        o.optBoolean("isAuthenticated", false) || o.optBoolean("loggedIn", false)
                } catch (e: Exception) { throw IllegalStateException("PRE_MUSE_PROTOCOL") }
                if (!authOk) throw IllegalStateException("MUSE_NEEDS_AUTH")

                // 2) wake/lease-vm:50s 截止,每 3 轮 wake,standard/hatch_vm 轮换
                var vmId = ""
                var vmName = ""
                var gatewayUrl = ""
                var fatalStatus: String? = null
                val deadline = System.currentTimeMillis() + 50_000
                var round = 0
                while (round < 14 && vmId.isEmpty()) {
                    val rem = deadline - System.currentTimeMillis()
                    if (rem < 2000) break
                    if (round % 3 == 0) {
                        try {
                            val (ws, wakeBody) = musePost(cookie, "/api/hatch/vm/wake", "{\"retry_count\":$round}", minOf(4000, rem.toInt()), userAgent)
                            structuredStop(ws, wakeBody, "MUSE")?.let { throw IllegalStateException(it) }
                            if (ws !in 200..299) throw IllegalStateException(if (ws == 401 || ws == 403) "MUSE_NEEDS_AUTH" else "PRE_MUSE_HTTP_$ws")
                        } catch (e: Exception) { throw e }
                    }
                    for (vmType in listOf("standard", "hatch_vm")) {
                        val stepRem = deadline - System.currentTimeMillis()
                        if (stepRem < 2000) break
                        val (st, body) = try {
                            musePost(cookie, "/api/hatch/lease-vm", "{\"vmType\":\"$vmType\"}", minOf(15000, stepRem.toInt()), userAgent)
                        } catch (e: Exception) { throw e }
                        structuredStop(st, body, "MUSE")?.let { throw IllegalStateException(it) }
                        if (st !in 200..299) throw IllegalStateException(if (st == 401 || st == 403) "MUSE_NEEDS_AUTH" else "PRE_MUSE_HTTP_$st")
                        val v = try { org.json.JSONObject(body) } catch (e: Exception) { throw IllegalStateException("PRE_MUSE_PROTOCOL") }
                        val status = v.optString("status")
                        val gw = v.optString("gatewayUrl")
                        val name = v.optString("vmName")
                        val id = v.optString("vmId").ifEmpty { name }
                        if (status == "assigned" && gw.isNotEmpty() && id.isNotEmpty()) {
                            vmId = id; vmName = name.ifEmpty { id }; gatewayUrl = gw
                            break
                        }
                        if (status.lowercase() in setOf("error", "failed", "disconnected", "suspended", "banned", "denied", "disabled", "rate_limited", "captcha", "quota_exceeded", "risk_control", "expired", "unauthorized")) {
                            fatalStatus = status
                            break
                        }
                    }
                    if (fatalStatus != null) break
                    round++
                    if (vmId.isEmpty() && round < 14) Thread.sleep(1800 + java.security.SecureRandom().nextInt(1200).toLong()) // 抖动防固定节奏
                }
                if (vmId.isEmpty()) {
                    throw IllegalStateException(
                        when (fatalStatus) {
                            "banned", "denied", "disabled", "suspended" -> "PRE_BANNED_$fatalStatus"
                            "expired", "unauthorized" -> "MUSE_NEEDS_AUTH"
                            else -> "PRE_LEASE_FAILED"
                        },
                    )
                }

                // 3) token + noise-notary-token(delegation.=CVM)
                val tokenBody = org.json.JSONObject().put("vmAddress", gatewayUrl).put("vmName", vmName).toString()
                val (tokStatus, tokBody) = musePost(cookie, "/api/hatch/token", tokenBody, 30000, userAgent)
                structuredStop(tokStatus, tokBody, "MUSE")?.let {
                    throw IllegalStateException(if (it == "MUSE_NEEDS_AUTH" && museWafLike(tokBody)) "PRE_RISK_WAF" else it)
                }
                if (tokStatus !in 200..299) throw IllegalStateException("PRE_TOKEN_HTTP_$tokStatus")
                val tokJson = try { org.json.JSONObject(tokBody) } catch (e: Exception) {
                    throw IllegalStateException("PRE_TOKEN_JSON")
                }
                val authToken = tokJson.optString("token")
                if (authToken.isEmpty()) throw IllegalStateException("PRE_MUSE_PROTOCOL_TOKEN")
                var notaryToken = tokJson.optString("notary_token").ifEmpty { null }
                if (notaryToken == null) {
                    try {
                        val notaryBody = org.json.JSONObject().put("vmName", vmName).toString()
                        val (ns, nb) = musePost(cookie, "/api/hatch/noise-notary-token", notaryBody, 15000, userAgent)
                        structuredStop(ns, nb, "MUSE")?.let { throw IllegalStateException(it) }
                        if (ns !in 200..299) throw IllegalStateException(if (ns == 401 || ns == 403) "MUSE_NEEDS_AUTH" else "PRE_MUSE_HTTP_$ns")
                        if (ns in 200..299) {
                            val nv = org.json.JSONObject(nb)
                            notaryToken = nv.optString("notaryToken").ifEmpty { nv.optString("notary_token") }
                                .ifEmpty { null }
                        }
                    } catch (e: Exception) { throw e }
                }
                if (notaryToken?.startsWith("delegation.") == true) {
                    throw IllegalStateException("PRE_CVM_DELEGATION")
                }

                // 4) Noise WS:网关主机白名单,非白名单回退默认网关
                val gwHost = try {
                    URI(if (gatewayUrl.contains("://")) gatewayUrl else "wss://$gatewayUrl").host?.lowercase()
                } catch (e: Exception) { null }
                val host = if (gwHost != null && (gwHost == "hatch.metaaivm.com" ||
                        gwHost.endsWith(".metaaivm.com") || gwHost.endsWith(".muse.ai") ||
                        gwHost.endsWith(".meta.ai"))
                ) gwHost else "hatch.metaaivm.com"
                val query = StringBuilder("/v1/noise?vm_id=").append(URLEncoder.encode(vmId, "UTF-8"))
                    .append("&auth_token=").append(URLEncoder.encode(authToken, "UTF-8"))
                if (notaryToken != null) {
                    query.append("&notary_token=").append(URLEncoder.encode(notaryToken, "UTF-8"))
                }
                query.append("&app_id=hatch-web&request_id=").append(java.util.UUID.randomUUID())
                val conn = MuseWs(host, query.toString()) { requireGate(submitted.get()) }
                ws = conn
                conn.setTimeoutMs(5000) // 建后即设,握手读不长阻塞

                // Noise XX 握手:-> e ; <- e, ee, s, es ; -> s, se
                val random = java.security.SecureRandom()
                val noise = MuseNoise()
                val (ePriv, ePub) = MuseX25519.keypair(random)
                val (sPriv, sPub) = MuseX25519.keypair(random)
                noise.mixHash(ePub)
                conn.sendBinary(ePub + noise.encryptAndHash(ByteArray(0)))
                conn.setTimeoutMs(15000)
                val msg2 = conn.readBinary() ?: throw IllegalStateException("PRE_NOISE_MSG2")
                if (msg2.size < 32 + 48) throw IllegalStateException("PRE_NOISE_MSG2_SHORT")
                val rePub = msg2.copyOfRange(0, 32)
                noise.mixHash(rePub)
                noise.mixKey(MuseX25519.dh(ePriv, rePub))
                val rsPub = noise.decryptAndHash(msg2.copyOfRange(32, 80))
                noise.mixKey(MuseX25519.dh(ePriv, rsPub))
                val payload2 = noise.decryptAndHash(msg2.copyOfRange(80, msg2.size))
                if (String(payload2, Charsets.UTF_8).contains("confidential")) {
                    throw IllegalStateException("PRE_CVM_CONFIDENTIAL")
                }
                val encStatic = noise.encryptAndHash(sPub)
                noise.mixKey(MuseX25519.dh(sPriv, rePub))
                conn.sendBinary(encStatic + noise.encryptAndHash(ByteArray(0)))
                val (sendKey, recvKey) = noise.split()
                var sendNonce = 0L
                var recvNonce = 0L
                val assemblies = mutableMapOf<Long, MutableMap<Int, ByteArray>>()

                fun sendRequest(streamId: Long, service: Long, verb: String, path: String, body: ByteArray) { requireGate(submitted.get())
                    var app = MusePbWriter().string(1, verb).string(2, path)
                        .bytes(3, MusePbWriter().string(1, "Accept-Encoding").string(2, "identity").finish())
                    if (verb != "GET" || body.isNotEmpty()) {
                        app = app.bytes(3, MusePbWriter().string(1, "content-type").string(2, "application/json").finish())
                    }
                    if (body.isNotEmpty()) app = app.bytes(4, body)
                    val appBytes = app.bool(5, true).finish()
                    val serviceFrame = MusePbWriter().uint(1, streamId).bytes(2, appBytes).finish()
                    var sr = MusePbWriter()
                    if (service != 0L) sr = sr.uint(1, service)
                    val serviceReq = sr.bytes(2, serviceFrame).finish()
                    val total = maxOf(1, (serviceReq.size + 59999) / 60000)
                    val chunkId = random.nextLong()
                    for (i in 0 until total) {
                        val part = serviceReq.copyOfRange(i * 60000, minOf((i + 1) * 60000, serviceReq.size))
                        val plain = MusePbWriter().uint(1, chunkId).uint(2, i.toLong())
                            .uint(3, total.toLong()).bytes(4, part).finish()
                        conn.sendBinary(noise.transportEncrypt(sendKey, sendNonce++, plain))
                    }
                }

                val lineBuf = StringBuilder()
                var approvalJson: String? = null
                var approvalRequested = false
                var approvalComplete = false
                var approvalDeadline = 0L
                var sawDone = false
                var settleAt = 0L

                fun pushBytes(bytes: ByteArray) {
                    lineBuf.append(String(bytes, Charsets.UTF_8))
                    while (true) {
                        val idx = lineBuf.indexOf("\n")
                        if (idx < 0) break
                        val raw = lineBuf.substring(0, idx).trim()
                        lineBuf.delete(0, idx + 1)
                        val line = raw.removePrefix("data:").trim()
                        if (line.isEmpty()) continue
                        val low = line.lowercase()
                        if (low.contains("delta.message_done")) {
                            sawDone = true
                            if (settleAt == 0L) settleAt = System.currentTimeMillis() + 2500
                        }
                        // 审批信号先于 lines 封顶判定:溢出不得吞审批行;
                        // 溢出标记只加一次。事件名或顶层审批键均算信号。
                        val lineObj = try { org.json.JSONObject(line) } catch (e: Exception) { null }
                        val evName = (lineObj?.let { it.optString("event").ifEmpty { it.optString("type") } } ?: "").lowercase()
                        val approvalSignal = evName.contains("approval") || evName.contains("permission") ||
                            evName.contains("review") || evName.contains("requires_action") ||
                            evName.contains("needs_review") ||
                            (lineObj != null && listOf(
                                "approval", "approvals", "pending_approval", "pending_approvals", "approval_id", "approvalId",
                            ).any { lineObj.has(it) })
                        if (lines.size >= 2000) {
                            if (lines.lastOrNull() != "{\"event\":\"approval.malformed_overflow\"}") {
                                lines.add("{\"event\":\"approval.malformed_overflow\"}")
                            }
                            if (!approvalSignal) continue
                        } else {
                            lines.add(line)
                        }
                        if (!approvalRequested && submitted.get() && approvalSignal) {
                            // 审批 sentinel:只 GET 核实上报,永不决策;
                            // 请求前清旧 approvalJson,异流/旧帧不冒充。
                            approvalRequested = true
                            approvalJson = null
                            approvalComplete = false
                            approvalDeadline = System.currentTimeMillis() + 8000
                            try {
                                sendRequest(3, 1, "GET", "/approvals", ByteArray(0))
                            } catch (e: Exception) {
                                if ((e.message ?: "").contains("GATE_CLOSED")) throw e
                                // 核实失败=畸形 sentinel 上报,不假成功。
                                approvalJson = "{\"approval_fetch_failed\":true}"
                                approvalComplete = true
                            }
                        }
                    }
                }

                // 5) subscribe(delta_stream)后 stream(items+node_id)
                sendRequest(1, 0, "POST", "/chat/subscribe", "{\"delta_stream\":true}".toByteArray(Charsets.UTF_8))
                val chatBody = org.json.JSONObject()
                    .put("items", org.json.JSONArray().put(
                        org.json.JSONObject().put("type", "text").put("text", prompt),
                    ))
                    .put("node_id", nodeId)
                    .put("capabilities", org.json.JSONArray().put("delta_stream"))
                    .toString()
                requireGate()
                submitted.set(true)
                sendRequest(2, 0, "POST", "/chat/stream", chatBody.toByteArray(Charsets.UTF_8))

                val hardDeadline = System.currentTimeMillis() + 180_000
                var lastEventAt = System.currentTimeMillis()
                while (System.currentTimeMillis() < hardDeadline) {
                    if (settleAt > 0 && System.currentTimeMillis() >= settleAt) break
                    // 只认完整 response 的 approvalJson 收尾;chunk
                    // 累积中途可解析的半截不得提前收尾漏待审批。
                    if (approvalRequested && approvalComplete && approvalJson != null && try { org.json.JSONObject(approvalJson); true } catch (e: Exception) { try { org.json.JSONArray(approvalJson); true } catch (e2: Exception) { false } }) break
                    if (approvalRequested && System.currentTimeMillis() > approvalDeadline) break
                    if (System.currentTimeMillis() - lastEventAt > 90_000) break
                    conn.setTimeoutMs(1000)
                    val frame = try {
                        conn.readBinary()
                    } catch (e: java.net.SocketTimeoutException) {
                        continue
                    } ?: break
                    lastEventAt = System.currentTimeMillis()
                    val plain = noise.transportDecrypt(recvKey, recvNonce++, frame)
                    val nf = musePbDecode(plain)
                    val chunkId = nf.firstOrNull { it.field == 1 }?.int ?: 0L
                    val idx = (nf.firstOrNull { it.field == 2 }?.int ?: 0L).toInt()
                    val total = (nf.firstOrNull { it.field == 3 }?.int ?: 1L).toInt()
                    val part = nf.firstOrNull { it.field == 4 }?.bytes ?: ByteArray(0)
                    val whole: ByteArray = if (total <= 1) {
                        part
                    } else {
                        val entry = assemblies.getOrPut(chunkId) { mutableMapOf() }
                        entry[idx] = part
                        if (entry.size < total) continue
                        val joined = java.io.ByteArrayOutputStream()
                        for (i in 0 until total) entry[i]?.let { joined.write(it) }
                        assemblies.remove(chunkId)
                        joined.toByteArray()
                    }
                    val sr = musePbDecode(whole)
                    val sfBytes = sr.firstOrNull { it.field == 1 }?.bytes ?: continue
                    val sf = musePbDecode(sfBytes)
                    val streamId = sf.firstOrNull { it.field == 1 }?.int ?: 0L
                    val respBytes = sf.firstOrNull { it.field == 3 }?.bytes
                    val chunkBytes = sf.firstOrNull { it.field == 4 }?.bytes
                    when {
                        respBytes != null -> {
                            val rf = musePbDecode(respBytes)
                            val body = rf.firstOrNull { it.field == 3 }?.bytes ?: ByteArray(0)
                            if (streamId == 3L) {
                                // 未请求审批时 stream3 帧一律丢弃隔离。
                                if (approvalRequested) {
                                    approvalJson = String(body, Charsets.UTF_8)
                                    approvalComplete = true
                                }
                            } else {
                                pushBytes(body)
                            }
                        }
                        chunkBytes != null -> {
                            val bf = musePbDecode(chunkBytes)
                            val data = bf.firstOrNull { it.field == 1 }?.bytes ?: ByteArray(0)
                            if (streamId == 3L) {
                                if (approvalRequested && !approvalComplete) {
                                    approvalJson = (approvalJson ?: "") + String(data, Charsets.UTF_8)
                                }
                            } else {
                                pushBytes(data)
                            }
                        }
                        else -> { /* reset/其他帧:不掩盖已提交事实 */ }
                    }
                }
                if (lineBuf.isNotEmpty()) pushBytes("\n".toByteArray(Charsets.UTF_8))
                conn.close()
                val outLines = lines.toList()
                val outApproval = approvalJson
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.success(mapOf("lines" to outLines, "approvalJson" to outApproval))
                }
            } catch (e: Exception) {
                ws?.close()
                val msg = e.message ?: e.javaClass.simpleName
                // PRE_CVM 只在未提交时透传回退;已提交升 POST_。
                val code = if (msg.contains("MUSE_NEEDS_AUTH")) "MUSE_NEEDS_AUTH"
                    else stageCode(msg, submitted.get(), "PRE_MUSE_FAILED", "POST_MUSE_FAILED")
                val partial = lines.joinToString("\n").takeLast(60000)
                android.os.Handler(android.os.Looper.getMainLooper()).post {
                    result.error(code, msg, partial)
                }
            }
        }
    }

    private fun cueId22(): String {
        val alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        val random = java.security.SecureRandom()
        return buildString { repeat(22) { append(alphabet[random.nextInt(alphabet.length)]) } }
    }

    // ---- DOM 发送(custom/instinct/grok)+额度抓取(cue/xiaodou) ----
    // DOM:独占 profile 无头 WebView 内填 composer 发送,cookie 不出
    // profile。错误码阶段:PRE_=未提交,POST_=已提交,
    // DOM_NEEDS_AUTH=登录墙,PRE_RISK_CAPTCHA=验证码停号。
    // 额度:cookie 只在此解密注入,只回额度 JSON。

    private fun boundFor(call: MethodCall, channels: Set<String>): Pair<String, Binding>? {
        val profileId = call.argument<String>("profileId")
        val accountId = call.argument<String>("accountId")
        val channel = call.argument<String>("channel")
        if (!validId(profileId) || !validId(accountId) || channel !in channels) return null
        val bound = decodeBinding(bindings().getString(profileId, null)) ?: return null
        if (bound.accountId != accountId || bound.channel != channel) return null
        return profileId!! to bound
    }

    private fun quotaFetch(call: MethodCall, result: MethodChannel.Result) {
        val bound = boundFor(call, setOf("cue", "xiaodou"))
        if (bound == null) {
            result.error("PRE_QUOTA_BINDING_MISMATCH", null, null); return
        }
        val (profileId, binding) = bound
        val cookie = try { decryptCookie(profileId) } catch (e: Exception) { null }
        if (cookie.isNullOrEmpty() || !hasSessionCookie(binding.channel, cookie)) {
            result.error("QUOTA_NEEDS_AUTH", null, null); return
        }
        val gateChannel = binding.channel
        thread { setGateCtx(call, gateChannel); try { requireGate();
                val json = if (binding.channel == "cue") {
                    val token = cueToken(cookie)
                    val (st, body) = cueRpc(cookie, token, "user.v1.UserService/GetAvailableCredits", "{}")
                    cueRpcStop(st, body, "QUOTA")?.let { throw IllegalStateException(it) }
                    val credits = org.json.JSONObject(body)
                    // 可算口径与 Dart parseCueUsedPercent 一致:每日
                    // cap/剩余或周期/总量成对且在界内。credits 非空
                    // 但无可算字段时补查 freeQuota 合并回,不让额度
                    // 恒未知;可算则不第二 RPC 撞风控。auth/风险/5xx
                    // 上面 structuredStop 已停,不会走到补查。
                    fun quotaNum(o: org.json.JSONObject, keys: List<String>): Double? {
                        for (k in keys) {
                            when (val v = o.opt(k)) {
                                is Number -> return v.toDouble()
                                is String -> v.trim().replace(",", "").toDoubleOrNull()?.let { return it }
                            }
                        }
                        return null
                    }
                    val capDaily = quotaNum(credits, listOf("maxRefreshCredits", "max_refresh_credits")) ?: 0.0
                    val rem = quotaNum(credits, listOf("refreshCredits", "refresh_credits"))
                    val periodic = quotaNum(
                        credits,
                        listOf("periodicCredits", "periodic_credits", "proMonthlyCredits", "pro_monthly_credits"),
                    )
                    val total = quotaNum(credits, listOf("totalCredits", "total_credits"))
                    val calculable = (capDaily > 0 && rem != null && rem >= 0 && rem <= capDaily) ||
                        (periodic != null && periodic > 0 && total != null && total >= 0 && total <= periodic)
                    if (calculable) {
                        org.json.JSONObject().put("credits", credits).toString()
                    } else {
                        val (st2, body2) = cueRpc(cookie, token, "user.v1.UserService/GetFreeQuota", "{}")
                        cueRpcStop(st2, body2, "QUOTA")?.let { throw IllegalStateException(it) }
                        org.json.JSONObject()
                            .put("credits", credits)
                            .put("freeQuota", org.json.JSONObject(body2))
                            .toString()
                    }
                } else {
                    if (!xiaodouSessionPresent(cookie)) throw IllegalStateException("QUOTA_NEEDS_AUTH")
                    val (st, body) = xiaodouPost(
                        cookie,
                        "/alice/commerce/sale/subscription/quota/summary/?aid=$XIAODOU_AID",
                        "{}", "application/json", 30000,
                    )
                    structuredStop(st, body, "QUOTA")?.let { throw IllegalStateException(it) }
                    val v = org.json.JSONObject(body)
                    val code = listOf(v.optLong("code"), v.optLong("status_code")).firstOrNull { it != 0L } ?: 0L
                    if (code == 710012001L || code == 710012002L) throw IllegalStateException("QUOTA_NEEDS_AUTH")
                    if (code != 0L) throw IllegalStateException("PRE_QUOTA_PROTOCOL_$code")
                    body
                }
                android.os.Handler(android.os.Looper.getMainLooper()).post { result.success(json) }
            } catch (e: Exception) {
                val msg = e.message ?: "PRE_QUOTA_FAILED"
                val code = if (msg.contains("NEEDS_AUTH")) "QUOTA_NEEDS_AUTH" else msg
                android.os.Handler(android.os.Looper.getMainLooper()).post { result.error(code, msg, null) }
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun domSend(call: MethodCall, result: MethodChannel.Result) {
        if (!supported) {
            result.error("PRE_DOM_MULTI_PROFILE_UNSUPPORTED", null, null); return
        }
        val bound = boundFor(call, setOf("custom", "instinct", "grok"))
        val prompt = call.argument<String>("prompt") ?: ""
        val loginUrl = call.argument<String>("loginUrl") ?: ""
        @Suppress("UNCHECKED_CAST")
        val allowedHosts = (call.argument<List<String>>("allowedHosts") ?: emptyList())
            .map { it.lowercase().trim() }.filter { it.isNotEmpty() }.distinct()
        fun selectors(name: String): List<String> {
            @Suppress("UNCHECKED_CAST")
            val raw = call.argument<List<String>>(name) ?: emptyList()
            return raw.filter { it.length in 1..200 && !it.contains("<") }.take(8)
        }
        val composerSel = selectors("composerSelectors")
        val sendSel = selectors("sendButtonSelectors")
        val stopSel = selectors("stopButtonSelectors")
        val assistantSel = selectors("assistantSelectors")
        val uri = try { URI(loginUrl) } catch (e: Exception) { null }
        val host = uri?.host?.lowercase()
        // 渠道↔域绑定:custom 恰绑定域,instinct/grok 认证域集固定。
        val expectedHosts = mapOf(
            "instinct" to setOf("app.instinct.com", "instinct.com"),
            "grok" to setOf("x.com", "twitter.com", "grok.com", "x.ai"),
        )
        val hostsOk = bound != null && if (bound.second.channel == "custom") {
            allowedHosts.toSet() == bound.second.domains.toSet() && bound.second.domains.size == 1
        } else {
            allowedHosts.toSet() == expectedHosts[bound.second.channel]
        }
        // custom 允许 opt-in origin 的非 443 端口且主机精确绑定域;
        // instinct/grok 仍 443+认证域集。
        val portOk = bound != null && if (bound.second.channel == "custom") {
            uri != null && (uri.port == -1 || uri.port in 1..65535) && host == bound.second.domains.singleOrNull()
        } else {
            uri != null && (uri.port == -1 || uri.port == 443)
        }
        if (bound == null || prompt.isBlank() || prompt.length > 20000 || uri == null ||
            uri.scheme != "https" || uri.userInfo != null || !portOk ||
            host == null || isPrivateHost(host) || !hostsOk ||
            !hostAllowed(host, allowedHosts, false) ||
            composerSel.isEmpty() || assistantSel.isEmpty()
        ) {
            result.error("PRE_DOM_REQUEST_REJECTED", null, null); return
        }
        val profileId = bound.first
        // gate ctx 捕获为 val 闭包传入跨线程回调(shouldIntercept
        // 在 IO 线程,ThreadLocal 在彼为空会全拦);custom 带 origin。
        val gate = setGateCtx(call, bound.second.channel, originOf(loginUrl))
        try {
            requireGate(false, gate)
        } catch (e: Exception) {
            result.error("PRE_GATE_CLOSED", bound.second.channel, null); return
        }
        // DOM 发送前精确 cookie 复核:profile 内会话 cookie 须精确名。
        try {
            val profile = androidx.webkit.ProfileStore.getInstance().getProfile(profileId)
            val cookie = profile?.cookieManager?.getCookie(loginUrl)
            if (cookie.isNullOrEmpty() || !hasSessionCookie(bound.second.channel, cookie)) {
                result.error("DOM_NEEDS_AUTH", null, null); return
            }
        } catch (e: Exception) {
            result.error("DOM_NEEDS_AUTH", null, null); return
        }
        val handler = android.os.Handler(android.os.Looper.getMainLooper())
        handler.post {
            val done = java.util.concurrent.atomic.AtomicBoolean(false)
            val submitted = java.util.concurrent.atomic.AtomicBoolean(false)
            var domPartial = ""
            val wv = WebView(appContext)
            var uninstallSw: (() -> Unit)? = null
            var scopeKey: String? = null
            val domDestroyed = java.util.concurrent.atomic.AtomicBoolean(false)
            fun finish(value: String?, error: String?): Boolean {
                if (!done.compareAndSet(false, true)) return domDestroyed.get()
                var ok = true
                try { uninstallSw?.invoke() } catch (_: Exception) { ok = false }
                try { wv.stopLoading(); wv.destroy(); domDestroyed.set(true) } catch (_: Exception) { ok = false }
                if (ok && domDestroyed.get()) WebViewScopeRegistry.markDestroyed(
                    scopeKey, if (bound.second.channel == "custom") originOf(loginUrl) else null,
                ) else WebViewScopeRegistry.unregister(scopeKey)
                if (error != null) result.error(error, error, domPartial.take(20000)) else result.success(value ?: "")
                return ok && domDestroyed.get()
            }
            try {
                WebViewCompat.setProfile(wv, profileId)
            } catch (e: Exception) {
                finish(null, "PRE_DOM_PROFILE_BIND_FAILED"); return@post
            }
            wv.settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                allowFileAccess = false
                allowContentAccess = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                setSupportMultipleWindows(false)
                javaScriptCanOpenWindowsAutomatically = false
                safeBrowsingEnabled = true
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(wv, false)
            wv.setDownloadListener { _, _, _, _, _ -> }
            fun allowed(url: String?): Boolean {
                // data/blob/about 非网络流量放行;其余 custom 只认
                // opt-in 精确 origin(含端口),子域/异端口
                // iframe 与子资源一律拦;其余渠道认证域+子域 443。
                val scheme = try { URI(url ?: "").scheme?.lowercase() } catch (e: Exception) { null }
                if (scheme == "data" || scheme == "blob" || scheme == "about") return true
                if (bound.second.channel == "custom") {
                    return originOf(url) != null && originOf(url) == originOf(loginUrl) &&
                        !isPrivateHost(URI(url ?: "").host?.lowercase() ?: return false)
                }
                val u = try { URI(url ?: "") } catch (e: Exception) { return false }
                val h = u.host?.lowercase() ?: return false
                return u.scheme == "https" && u.userInfo == null &&
                    (u.port == -1 || u.port == 443) && !isPrivateHost(h) &&
                    hostAllowed(h, allowedHosts, false)
            }
            // WS/fetch/SW 逃拦截守卫:document-start 全 frame 注入+
            // SW 客户端同门同白名单;不支持注入的 WebView fail-closed。
            if (!WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                finish(null, "PRE_DOM_GUARD_UNSUPPORTED"); return@post
            }
            val guardJs = trafficGuardJs(
                if (bound.second.channel == "custom") emptyList() else allowedHosts,
                if (bound.second.channel == "custom") originOf(loginUrl) else null,
            )
            try {
                WebViewCompat.addDocumentStartJavaScript(wv, guardJs, setOf("*"))
            } catch (e: Exception) {
                finish(null, "PRE_DOM_GUARD_UNSUPPORTED"); return@post
            }
            uninstallSw = ServiceWorkerGuard.install { url ->
                try { requireGate(submitted.get(), gate); allowed(url) } catch (e: Exception) { false }
            }
            scopeKey = WebViewScopeRegistry.register(
                WebViewScopeRegistry.Entry(
                    "dom", bound.second.channel,
                    call.argument<String>("accountId") ?: "", profileId, gate.epoch,
                    origin = if (bound.second.channel == "custom") originOf(loginUrl) else null,
                ) {
                    if (done.get()) domDestroyed.get() else
                        finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED")
                },
            )
            wv.webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    // 主帧/子帧(iframe)导航同受门+白名单。
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) { return true }
                    return !allowed(request.url.toString())
                }
                override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) {
                        view.stopLoading()
                        finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED")
                        return
                    }
                    if (!allowed(url)) { view.stopLoading(); return }
                    view.evaluateJavascript(guardJs, null)
                }
                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): android.webkit.WebResourceResponse? {
                    // 页面自发流量同受门+主机白名单:关门/异主机一律拦截。
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) {
                        return android.webkit.WebResourceResponse("text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)))
                    }
                    if (!allowed(request.url.toString())) {
                        return android.webkit.WebResourceResponse("text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)))
                    }
                    return null
                }
                override fun onReceivedSslError(view: WebView, handler2: SslErrorHandler, error: SslError) {
                    handler2.cancel()
                    finish(null, if (submitted.get()) "POST_DOM_SSL" else "PRE_DOM_SSL")
                }
            }
            fun jsArray(list: List<String>) =
                list.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
            // 探针可见性:computed style+rect 判 shown,不用 offsetParent
            // (position:fixed/sticky 的 offsetParent 为 null 会误判不可见);
            // first 遍历全部匹配跳过首个隐藏模板/移动端副本。
            // shown 查全祖先链:shadow host 经 getRootNode().host 跨越,
            // iframe 内元素经 frameElement 跨越(矩形换算到父视口坐标);
            // 任一 display:none/visibility:hidden/opacity 乘积 0/hidden/
            // aria-hidden/clip-path 全裁剪(inset 上+下或左+右>=100%)
            // 即不可见;与视口无交集(离屏)、与 overflow 裁剪祖先
            // (hidden/auto/scroll/clip)矩形无交集亦不可见。
            // position:fixed 跳过 overflow 裁剪(固定定位逃出普通
            // 祖先裁剪),不误判;其余祖先样式检查照常。
            val domHelpers = """
                  function alphaOf(color){var m=String(color||'').match(/rgba?\(([^)]+)\)/);if(!m)return 1;var parts=m[1].split(',');if(parts.length<4)return 1;var a=parseFloat(parts[3]);return isNaN(a)?1:a;}
                  function maskFullyTransparent(st){
                    var img=((st.maskImage||st.webkitMaskImage||'')+'').toLowerCase();
                    if(!img||img==='none')return false;
                    var size=((st.maskSize||st.webkitMaskSize||'')+'').toLowerCase();
                    if(size==='0px'||size==='0%'||size==='0px 0px'||size==='0% 0%')return true;
                    if(img.indexOf('gradient')<0)return false;
                    var stops=img.match(/transparent|rgba\([^)]+\)|#[0-9a-f]{3,8}/g);
                    if(!stops||!stops.length)return false;
                    for(var i=0;i<stops.length;i++){
                      var s=stops[i];
                      if(s==='transparent')continue;
                      if(s.indexOf('rgba')===0){if(alphaOf(s)===0)continue;return false;}
                      if(s.length===9&&s.slice(7)==='00')continue;
                      if(s.length===5&&s.charAt(4)==='0')continue;
                      return false;
                    }
                    return true;
                  }
                  function clipFully(st,r){
                    var clip=((st.clipPath||st.webkitClipPath||'')+'').toLowerCase();
                    var im=clip.match(/inset\(\s*([^)]+)\)/);
                    if(im){
                      var toks=im[1].replace(/\s+round[\s\S]*/,'').trim().split(/\s+/);
                      var vals=toks.map(function(tok){
                        var v=parseFloat(tok);
                        if(isNaN(v))return 0;
                        return tok.indexOf('%')>=0?v:null;
                      });
                      var px=toks.map(function(tok){var v=parseFloat(tok);return isNaN(v)?0:v;});
                      var t=vals[0],rt=vals.length>1?vals[1]:t,b=vals.length>2?vals[2]:t,l=vals.length>3?vals[3]:rt;
                      var tp=px[0],rp=px.length>1?px[1]:tp,bp=px.length>2?px[2]:tp,lp=px.length>3?px[3]:rp;
                      var tPx=t===null?tp:t*r.height/100,bPx=b===null?bp:b*r.height/100;
                      var lPx=l===null?lp:l*r.width/100,rPx=rt===null?rp:rt*r.width/100;
                      if(tPx+bPx>=r.height||lPx+rPx>=r.width)return true;
                    }
                    if(/circle\(\s*0(px|%)?[\s)]/.test(clip))return true;
                    if(/ellipse\(\s*0(px|%)?\s/.test(clip))return true;
                    var pm=clip.match(/polygon\(([^)]+)\)/);
                    if(pm){
                      var nums=pm[1].match(/-?[0-9.]+/g);
                      if(nums&&nums.length>=4){
                        var xs=[],ys=[];
                        for(var i=0;i+1<nums.length;i+=2){xs.push(parseFloat(nums[i]));ys.push(parseFloat(nums[i+1]));}
                        if(Math.max.apply(null,xs)<=Math.min.apply(null,xs)||Math.max.apply(null,ys)<=Math.min.apply(null,ys))return true;
                      }
                    }
                    var rm=clip.match(/rect\(\s*([0-9.]+)px[ ,]+([0-9.]+)px[ ,]+([0-9.]+)px[ ,]+([0-9.]+)px\s*\)/);
                    if(rm&&(parseFloat(rm[2])<=parseFloat(rm[4])||parseFloat(rm[3])<=parseFloat(rm[1])))return true;
                    var legacy=((st.clip||'')+'').toLowerCase();
                    var lm=legacy.match(/rect\(\s*([0-9.]+)px[ ,]+([0-9.]+)px[ ,]+([0-9.]+)px[ ,]+([0-9.]+)px\s*\)/);
                    if(lm&&(parseFloat(lm[2])<=parseFloat(lm[4])||parseFloat(lm[3])<=parseFloat(lm[1])))return true;
                    return false;
                  }
                  function shown(e){try{
                    if(!e)return false;
                    var r0=e.getBoundingClientRect();
                    if(r0.width<=0||r0.height<=0)return false;
                    var r={left:r0.left,right:r0.right,top:r0.top,bottom:r0.bottom,width:r0.width,height:r0.height};
                    var epos='';
                    try{epos=((e.ownerDocument&&e.ownerDocument.defaultView)||window).getComputedStyle(e).position||'';}catch(x){}
                    var opacity=1,node=e,guard=0,reachedRoot=false;
                    while(node&&guard++<300){
                      var nwin=(node.ownerDocument&&node.ownerDocument.defaultView)||window;
                      var st=nwin.getComputedStyle(node);
                      if(node.hidden===true||node.inert===true)return false;
                      if(node.getAttribute&&(node.getAttribute('hidden')!==null||node.getAttribute('aria-hidden')==='true'))return false;
                      if(st.display==='none'||st.visibility==='hidden'||st.visibility==='collapse'||st.contentVisibility==='hidden')return false;
                      var op=parseFloat(st.opacity||'1');
                      if(!isNaN(op)){opacity*=op;if(opacity<=0.02)return false;}
                      var fm=((st.filter||'')+'').toLowerCase().match(/opacity\(\s*([0-9.]+)(%?)\s*\)/);
                      if(fm){var fv=parseFloat(fm[1]);if(fm[2]==='%')fv/=100;if(fv<=0.02)return false;}
                      if(maskFullyTransparent(st))return false;
                      if(clipFully(st,r))return false;
                      if(node===e){
                        if(epos==='fixed'&&(r.right<=0||r.bottom<=0||r.left>=nwin.innerWidth||r.top>=nwin.innerHeight))return false;
                        if((epos==='absolute'||epos==='fixed')&&(r.right<=0||r.bottom<=0))return false;
                      }
                      if(node!==e){
                        var ox=st.overflowX||'',oy=st.overflowY||'';
                        var clipX=(ox==='hidden'||ox==='clip'),clipY=(oy==='hidden'||oy==='clip');
                        if(epos==='fixed'){
                          var cb=(st.transform&&st.transform!=='none')||(st.filter&&st.filter!=='none')||
                            (st.perspective&&st.perspective!=='none')||/transform|filter|perspective/.test(st.willChange||'')||
                            /paint|layout|strict|content/.test(st.contain||'');
                          if(!cb){clipX=false;clipY=false;}
                        }
                        if(clipX||clipY){
                          var cr=node.getBoundingClientRect();
                          if(clipX&&(r.right<=cr.left||r.left>=cr.right))return false;
                          if(clipY&&(r.bottom<=cr.top||r.top>=cr.bottom))return false;
                        }
                      }
                      if(node.assignedSlot===null&&node.parentElement&&node.parentElement.shadowRoot)return false;
                      var parent=null;
                      try{parent=node.assignedSlot||null;}catch(x){}
                      if(!parent)parent=node.parentElement||null;
                      if(!parent){
                        var root=null;
                        try{root=node.getRootNode?node.getRootNode():null;}catch(x){}
                        if(root&&root.host){parent=root.host;}
                        else{
                          var fe=null;
                          try{fe=node.ownerDocument&&node.ownerDocument.defaultView?node.ownerDocument.defaultView.frameElement:null;}catch(x){}
                          if(fe){
                            var fr=fe.getBoundingClientRect();
                            r={left:r.left+fr.left,right:r.right+fr.left,top:r.top+fr.top,bottom:r.bottom+fr.top,width:r.width,height:r.height};
                            parent=fe;
                          }else{reachedRoot=true;}
                        }
                      }
                      node=parent;
                    }
                    if(node)return false;
                    return reachedRoot;
                  }catch(x){return false;}}
                  function docs(d,acc,dep){
                    dep=dep||0;
                    if(dep>3||acc.length>16)return acc;
                    if(acc.indexOf(d)<0)acc.push(d);
                    var f=[];
                    try{f=d.querySelectorAll('iframe');}catch(e){}
                    for(var i=0;i<f.length&&acc.length<16;i++){
                      try{
                        var cd=f[i].contentDocument;
                        if(cd&&cd.location&&cd.location.origin===location.origin&&shown(f[i]))docs(cd,acc,dep+1);
                      }catch(e){}
                    }
                    var all=[];
                    try{all=d.querySelectorAll('*');}catch(e){}
                    for(var j=0;j<all.length&&j<3000&&acc.length<16;j++){
                      if(all[j].shadowRoot&&acc.indexOf(all[j].shadowRoot)<0){
                        acc.push(all[j].shadowRoot);
                        docs(all[j].shadowRoot,acc,dep+1);
                      }
                    }
                    return acc;
                  }
                  function allShown(sels){
                    var ds=docs(document,[]),out=[];
                    for(var i=0;i<sels.length;i++){
                      for(var j=0;j<ds.length;j++){
                        var els=[];
                        try{els=ds[j].querySelectorAll(sels[i]);}catch(e){}
                        for(var k=0;k<els.length;k++){
                          if(out.indexOf(els[k])<0&&shown(els[k]))out.push(els[k]);
                        }
                      }
                    }
                    return out;
                  }
                  function first(sels){var a=allShown(sels);return a.length?a[0]:null;}
                  function firstEnabled(sels){var a=allShown(sels);for(var i=0;i<a.length;i++){if(!a[i].disabled&&a[i].getAttribute('aria-disabled')!=='true')return a[i];}return null;}
                  function domId(e){
                    try{
                      if(!window.__dshDomIds){
                        Object.defineProperty(window,'__dshDomIds',{value:new WeakMap(),writable:false,configurable:false});
                      }
                      var m=window.__dshDomIds;
                      if(!m.has(e)){
                        var n=(m.get(window)||0)+1;
                        m.set(window,n);
                        m.set(e,'d'+n);
                      }
                      return m.get(e);
                    }catch(x){return '';}
                  }
                  function captchaShown(){
                    var sels=['iframe[src*="captcha"]','iframe[src*="challenge"]','iframe[src*="arkoselabs"]',
                      'iframe[src*="funcaptcha"]','iframe[src*="geetest"]','iframe[src*="hcaptcha"]',
                      'iframe[src*="recaptcha"]','iframe[src*="turnstile"]',
                      '[class*="captcha"]','[id*="captcha"]','[class*="turnstile"]','[class*="hcaptcha"]',
                      '[class*="recaptcha"]','[class*="arkose"]','[id*="arkose"]','[class*="funcaptcha"]',
                      '[class*="geetest"]','[id*="geetest"]','.cf-turnstile','.g-recaptcha','.h-captcha'];
                    var els=allShown(sels);
                    for(var i=0;i<els.length;i++){
                      var e=els[i],r=e.getBoundingClientRect();
                      var cls=((e.className&&e.className.baseVal!==undefined?e.className.baseVal:e.className)||'')+' '+(e.id||'');
                      if(/grecaptcha-badge|turnstile.*badge|captcha.*badge/i.test(cls))continue;
                      if(r.width<40||r.height<20)continue;
                      var tag=(e.tagName||'').toLowerCase();
                      if(tag==='iframe')return true;
                      if(e.querySelector&&e.querySelector('iframe,input,button,[class*="slider"],[class*="geetest"]'))return true;
                      if(/验证|verify|human|滑块|拖动|drag|slide/i.test(e.innerText||e.textContent||''))return true;
                    }
                    var alerts=allShown(['[role="alert"]','[role="dialog"]','[aria-modal="true"]']);
                    for(var j=0;j<alerts.length;j++){
                      if(/verify you are human|complete the captcha|滑块验证|人机验证|拖动滑块|drag the slider/i.test(alerts[j].innerText||''))return true;
                    }
                    return false;
                  }
                  function loginModalShown(hasComposer){
                    var dialogs=allShown(['[role="dialog"]','[aria-modal="true"]']);
                    var loginText=/log in|sign in|sign up|create account|continue with (google|apple|microsoft|facebook)|continue as guest|guest mode|sso|single sign|登录|登入|注册|游客|访客|单点登录|password|密码/i;
                    var dialogLogin=dialogs.some(function(e){return loginText.test(e.innerText||'');});
                    var pw=allShown(['input[type="password"]']);
                    if(pw.length){
                      if(!hasComposer)return true;
                      for(var i=0;i<pw.length;i++){
                        if(pw[i].closest&&pw[i].closest('[role="dialog"],[aria-modal="true"]'))return true;
                        for(var j=0;j<dialogs.length;j++){if(dialogs[j].contains&&dialogs[j].contains(pw[i]))return true;}
                        var form=pw[i].closest?pw[i].closest('form'):null;
                        if(form&&loginText.test(form.innerText||''))return true;
                      }
                      if(dialogLogin)return true;
                      return false;
                    }
                    return dialogLogin;
                  }
                  function loginCtaShown(){
                    var els=allShown(['a','button','[role="button"]','h1','h2']);
                    for(var i=0;i<els.length&&i<200;i++){
                      var t=((els[i].innerText||els[i].textContent||'')+'').trim();
                      if(t.length>80)continue;
                      var ctas=['log in','sign in','sign up','create account','continue as guest','continue with google','continue with apple','continue with microsoft','continue with facebook','登录','登入','注册','游客登录','访客登录'];
                      if(ctas.indexOf(t.toLowerCase())>=0)return true;
                    }
                    return false;
                  }
            """.trimIndent()
            val probeJs = """
                (function(){
                  var comp=${jsArray(composerSel)}, asst=${jsArray(assistantSel)}, stop=${jsArray(stopSel)};
                  $domHelpers
                  var compEl=first(comp);
                  var texts=[],items=[],truncated=false;
                  for(var i=0;i<asst.length;i++){var els=allShown([asst[i]]);
                    for(var j=0;j<els.length;j++){var t=(els[j].innerText||'').trim();if(t){if(t.length>=24000)truncated=true;var tt=t.slice(0,24000);texts.push(tt);items.push({id:domId(els[j]),text:tt});}}if(texts.length)break;}
                  var body=(document.body?document.body.innerText:'')||'';
                  var alerts=allShown(['[role="alert"]','[role="banner"]']);
                  var alertText=alerts.map(function(e){return e.innerText||'';}).join(' ');
                  var loginModal=loginModalShown(!!compEl);
                  return JSON.stringify({composer:!!compEl,texts:texts.slice(-30),items:items.slice(-30),truncated:truncated,
                    stopping:!!first(stop),
                    captcha:captchaShown(),
                    loginModal:loginModal,ready:document.readyState,
                    rateLimited:/rate limit|too many requests|请求过于频繁/i.test(alertText)||(!compEl&&/rate limit|too many requests|请求过于频繁/i.test(body.slice(0,1000))),
                    banned:/account (has been )?(suspended|disabled|banned)|账号已被封|账号已停用/i.test(alertText)||(!compEl&&/account (has been )?(suspended|disabled|banned)|账号已被封|账号已停用/i.test(body.slice(0,1000))),
                    loginWall:loginModal||(!compEl&&loginCtaShown())});
                })()
            """.trimIndent()
            val fillJs = """
                (function(){
                  var comp=${jsArray(composerSel)}, send=${jsArray(sendSel)};
                  var text=${org.json.JSONObject.quote(prompt)};
                  $domHelpers
                  var el=first(comp);
                  if(loginModalShown(!!el)) return 'login-modal';
                  if(!el) return 'no-composer';
                  var doc=el.ownerDocument||document; var win=doc.defaultView||window;
                  el.focus();
                  if(el.tagName==='TEXTAREA'||el.tagName==='INPUT'){
                    var proto=el.tagName==='TEXTAREA'?win.HTMLTextAreaElement.prototype:win.HTMLInputElement.prototype;
                    var setter=Object.getOwnPropertyDescriptor(proto,'value').set;
                    setter.call(el,text);
                  } else { doc.execCommand('selectAll',false,null); doc.execCommand('insertText',false,text); }
                  el.dispatchEvent(new win.InputEvent('input',{bubbles:true,inputType:'insertText',data:text}));
                  el.dispatchEvent(new win.Event('change',{bubbles:true}));
                  var val=(el.value!==undefined?el.value:el.innerText)||'';
                  if(val.indexOf(text)<0) return 'fill-failed';
                  var btn=firstEnabled(send);
                  if(btn){ btn.click(); return 'clicked'; }
                  el.dispatchEvent(new win.KeyboardEvent('keydown',{key:'Enter',code:'Enter',bubbles:true}));
                  el.dispatchEvent(new win.KeyboardEvent('keyup',{key:'Enter',code:'Enter',bubbles:true}));
                  return 'enter';
                })()
            """.trimIndent()
            var baseline = listOf<String>()
            var baselineItems = mapOf<String, String>()
            var baselineStable = 0
            var lastBaseline = listOf<String>()
            var lastBaselineItems = mapOf<String, String>()
            var phase = 0 // 0 等 composer,1 等回复
            var stable = 0
            var sawStopping = false
            var lastText = ""
            val deadline = System.currentTimeMillis() + 180_000
            fun tick() {
                if (done.get()) return
                if (System.currentTimeMillis() > deadline) {
                    finish(null, if (submitted.get()) "POST_DOM_TIMEOUT" else "PRE_DOM_COMPOSER_TIMEOUT")
                    return
                }
                try { requireGate(submitted.get(), gate) } catch (e: Exception) { finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED"); return }
                wv.evaluateJavascript(probeJs) { raw ->
                    if (done.get()) return@evaluateJavascript
                    val json = try {
                        org.json.JSONObject(org.json.JSONTokener(raw).nextValue().toString())
                    } catch (e: Exception) { null }
                    if (json == null) {
                        handler.postDelayed({ tick() }, 900); return@evaluateJavascript
                    }
                    if (json.optBoolean("captcha")) {
                        finish(null, if (submitted.get()) "POST_DOM_CAPTCHA" else "PRE_RISK_CAPTCHA")
                        return@evaluateJavascript
                    }
                    if (json.optBoolean("banned")) {
                        finish(null, if (submitted.get()) "POST_DOM_BANNED" else "PRE_DOM_BANNED")
                        return@evaluateJavascript
                    }
                    if (json.optBoolean("rateLimited")) {
                        finish(null, if (submitted.get()) "POST_DOM_RATE_LIMIT" else "PRE_DOM_RATE_LIMIT")
                        return@evaluateJavascript
                    }
                    if (phase == 0) {
                        if (json.optBoolean("loginWall")) {
                            finish(null, "DOM_NEEDS_AUTH"); return@evaluateJavascript
                        }
                        if (!json.optBoolean("composer")) {
                            handler.postDelayed({ tick() }, 900); return@evaluateJavascript
                        }
                        val arr = json.optJSONArray("texts")
                        baseline = buildList {
                            if (arr != null) for (i in 0 until arr.length()) add(arr.optString(i))
                        }
                        val itemArr = json.optJSONArray("items")
                        baselineItems = buildMap {
                            if (itemArr != null) for (i in 0 until itemArr.length()) {
                                val o = itemArr.optJSONObject(i) ?: continue
                                val id = o.optString("id")
                                if (id.isNotEmpty()) put(id, o.optString("text"))
                            }
                        }
                        // 基线竞态:ready=complete 后基线稳定(精确相等)
                        // 再填,旧回复未渲染完不抢填误认新回复;未
                        // complete 不计稳定。空基线(旧回复可能尚未
                        // 渲染)稳定轮数加倍:空 <5、非空 <2。
                        if (json.optString("ready") != "complete") baselineStable = 0
                        else if (baseline == lastBaseline && baselineItems == lastBaselineItems) baselineStable++
                        else { baselineStable = 0; lastBaseline = baseline; lastBaselineItems = baselineItems }
                        val baselineNeed = if (baseline.isEmpty()) 5 else 3
                        if (baselineStable < baselineNeed) { handler.postDelayed({ tick() }, 900); return@evaluateJavascript }
                        try { requireGate(false, gate) } catch (e: Exception) { finish(null, "PRE_GATE_CLOSED"); return@evaluateJavascript }
                        wv.evaluateJavascript(fillJs) { fillRaw ->
                            if (done.get()) return@evaluateJavascript
                            val how = fillRaw?.trim('"') ?: ""
                            if (how == "login-modal") {
                                finish(null, "DOM_NEEDS_AUTH")
                            } else if (how == "no-composer" || how == "fill-failed" || how.isEmpty() || how == "null") {
                                finish(null, "PRE_DOM_NO_COMPOSER")
                            } else {
                                submitted.set(true)
                                phase = 1
                                handler.postDelayed({ tick() }, 1200)
                            }
                        }
                    } else {
                        if (json.optBoolean("loginWall")) { finish(null, "POST_DOM_NEEDS_AUTH"); return@evaluateJavascript }
                        val arr = json.optJSONArray("texts")
                        val texts = buildList {
                            if (arr != null) for (i in 0 until arr.length()) add(arr.optString(i))
                        }
                        val itemArr = json.optJSONArray("items")
                        val items = buildList {
                            if (itemArr != null) for (i in 0 until itemArr.length()) {
                                val o = itemArr.optJSONObject(i) ?: continue
                                add(o.optString("id") to o.optString("text"))
                            }
                        }
                        // 基线身份+文本多重集双判:同节点文本变化
                        // (占位节点复用)认新;新节点同文按出现次数
                        // 超基线认新;虚拟列表回收旧文冒充新节点时
                        // 多重集计数抵扣,不误认旧回复为新回复。
                        val counts = baseline.groupingBy { it }.eachCount().toMutableMap()
                        var fresh = ""
                        if (items.isNotEmpty()) {
                            for ((id, t) in items) {
                                if (t.isEmpty()) continue
                                val baseText = if (id.isNotEmpty()) baselineItems[id] else null
                                val c = counts[t] ?: 0
                                when {
                                    baseText != null && t != baseText -> {
                                        if (c > 0) counts[t] = c - 1
                                        // 节点回收换成另一条旧文不误认;
                                        // 占位节点长出新文/续写才认新。
                                        if (t.startsWith(baseText) || baseline.none { it == t }) fresh = t
                                    }
                                    baseText != null -> if (c > 0) counts[t] = c - 1
                                    c > 0 -> counts[t] = c - 1
                                    else -> fresh = t
                                }
                            }
                        } else {
                            for (t in texts) {
                                val c = counts[t] ?: 0
                                if (c > 0) counts[t] = c - 1 else if (t.isNotEmpty()) fresh = t
                            }
                        }
                        if (fresh.isNotEmpty()) domPartial = fresh
                        val stoppingNow = json.optBoolean("stopping")
                        if (stoppingNow) sawStopping = true
                        // 截断:fresh 达 24000 上限且 probe 报 truncated
                        // 时文本被钉在上限、看似稳定实则可能仍在生成,
                        // 未 stopping 也不计 stable;stopping 出现过又
                        // 消失后仍截断 -> POST_DOM_TRUNCATED(domPartial
                        // 保留),不冒充完整回复。未见过 stopping(无
                        // 选择器/生成太快)则继续等,超时兜底。
                        if (fresh.length >= 24000 && json.optBoolean("truncated") && !stoppingNow) {
                            if (sawStopping) {
                                finish(null, "POST_DOM_TRUNCATED"); return@evaluateJavascript
                            }
                            stable = 0
                            lastText = fresh
                            handler.postDelayed({ tick() }, 900); return@evaluateJavascript
                        }
                        // 稳定宽限:见过 stopping 又消失 3 轮收尾;
                        // 有 stop 选择器但从未见过(生成太快/选择器
                        // 失效)8 轮,无选择器 10 轮,流式停顿不截断。
                        val stableNeed = when {
                            sawStopping -> 3
                            stopSel.isNotEmpty() -> 8
                            else -> 10
                        }
                        if (fresh.isNotEmpty() && fresh == lastText && !stoppingNow) {
                            if (++stable >= stableNeed) {
                                finish(fresh.take(24000), null); return@evaluateJavascript
                            }
                        } else {
                            stable = 0
                            lastText = fresh
                        }
                        handler.postDelayed({ tick() }, 900)
                    }
                }
            }
            // 门看门狗:tick 停滞(evaluate 无回调)时关门也销毁页面,
            // 不留页面 WS/fetch 在关门后继续跑。
            fun watchdog() {
                if (done.get()) return
                try { requireGate(submitted.get(), gate) } catch (e: Exception) {
                    finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED"); return
                }
                handler.postDelayed({ watchdog() }, 250)
            }
            try { requireGate(false, gate) } catch (e: Exception) { finish(null, "PRE_GATE_CLOSED"); return@post }
            handler.postDelayed({ watchdog() }, 250)
            handler.postDelayed({ if (!done.get()) finish(null, if (submitted.get()) "POST_DOM_TIMEOUT" else "PRE_DOM_COMPOSER_TIMEOUT") }, 185000)
            wv.loadUrl(loginUrl)
            handler.postDelayed({ tick() }, 1500)
        }
    }

    companion object {
    /** cookie 头去重:同名只留最后值(与 hasSessionCookie/cueToken
     *  同口径),占位值(0/null/deleted/guest 等)与含控制字符的对
     *  一律丢弃,防占位填充引重复 Cookie 头/头注入。 */
    private fun cookieHeader(cookie: String): String {
        val byName = linkedMapOf<String, String>()
        for (part in cookie.split(";")) {
            val kv = part.trim().split("=", limit = 2)
            if (kv.size != 2) continue
            val name = kv[0].trim()
            val value = kv[1].trim()
            if (!name.matches(Regex("^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$"))) continue
            if (value.any { it.code < 0x20 || it.code == 0x7F }) continue
            if (value.trim('"').lowercase() in setOf("", "0", "null", "undefined", "deleted", "false", "guest", "anonymous")) {
                byName.remove(name)
                continue
            }
            byName.remove(name)
            byName[name] = value
        }
        return byName.entries.joinToString("; ") { "${it.key}=${it.value}" }
    }

    /** SSLSocket 主机名核验:手写 WS 无 HttpsURLConnection 自动核验,
     *  必须显式 SNI+HTTPS endpoint identification,否则任意有效
     *  证书(MITM)可冒充网关收 cookie/token。握手前设置。 */
    private fun verifiedTlsSocket(host: String, gateCheck: () -> Unit = {}): javax.net.ssl.SSLSocket {
        gateCheck() // 连前查门:关门不解析/不连
        val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        val plain = java.net.Socket()
        try {
            plain.connect(java.net.InetSocketAddress(host, 443), 15000)
            gateCheck() // TCP 连后、TLS 握手前复查
            // 分层套接字显式绑 peerHost,SNI+HTTPS endpoint identification,
            // 握手后显式 HostnameVerifier 核验,发送凭据前 fail-closed。
            val socket = factory.createSocket(plain, host, 443, true) as javax.net.ssl.SSLSocket
            try {
                val params = socket.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                socket.sslParameters = params
                socket.soTimeout = 15000 // 握手有界,不无限挂
                socket.startHandshake()
                gateCheck() // 握手后、发凭据前复查
                if (!socket.session.isValid ||
                    !javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(host, socket.session)
                ) {
                    throw IllegalStateException("PRE_TLS_HOSTNAME")
                }
                return socket
            } catch (e: Exception) {
                try { socket.close() } catch (_: Exception) { }
                throw e
            }
        } catch (e: Exception) {
            try { plain.close() } catch (_: Exception) { }
            throw e
        }
    }

    /** WS 101 严格核验:状态行精确 101+头完整+Upgrade/Connection+
     *  Sec-WebSocket-Accept 精确匹配;失败抛 PRE_WS_HANDSHAKE_<status>
     *  保状态码(429/401 不丢,供 Dart 停号冷却分类)。 */
    private fun verifyWs101(head: String, key: String) {
        val status = Regex("^HTTP/1\\.[01] (\\d{3})( |$)").find(head)?.groupValues?.get(1)
            ?: throw IllegalStateException("PRE_WS_HANDSHAKE_0")
        if (status != "101" || !head.endsWith("\r\n\r\n")) {
            throw IllegalStateException("PRE_WS_HANDSHAKE_$status")
        }
        val lower = head.lowercase()
        val digest = java.security.MessageDigest.getInstance("SHA-1")
            .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.UTF_8))
        val expect = Base64.encodeToString(digest, Base64.NO_WRAP)
        if (!lower.contains("upgrade: websocket") || !lower.contains("connection:") ||
            !lower.contains("upgrade") || !head.contains("Sec-WebSocket-Accept: $expect", ignoreCase = true)
        ) {
            throw IllegalStateException("PRE_WS_HANDSHAKE_101")
        }
    }

        const val CHANNEL = "dsh/account_profiles"
        const val LOGIN_VIEW_TYPE = "dsh/account_login_webview"
        private const val COOKIE_KEY_ALIAS = "account_agents_cookie_key_v1"
        private const val XIAODOU_AID = "1068172"
        private const val XIAODOU_VERSION_CODE = "16000040"
        private const val XIAODOU_UA = "com.larus.doubaom/16000040 (Linux; U; Android 14; zh_CN)"
        private const val CUE_UA =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
}

/**
 * WebView scope 注册表:login/DOM 面按 kind+账号+profile+门 epoch
 * 登记销毁函数,Dart 关门翻转/dispose 经 destroyWebViews 精确
 * 销毁旧代际面(不误毁新代际/他账号),关门不留页面流量。
 */
private object WebViewScopeRegistry {
    data class Entry(
        val kind: String, val channel: String, val accountId: String,
        val profileId: String, val epoch: Long, val origin: String? = null,
        val destroy: () -> Boolean,
    )
    private val entries = mutableMapOf<String, Entry>()
    // 已确认销毁墓碑:destroyMatching 空匹配时只认墓碑回 true,
    // 无登记又无墓碑回 false 诚实报告,不冒充已销毁。墓碑有界。
    private val destroyedKeys = linkedSetOf<String>()
    private fun key(kind: String, channel: String, accountId: String, profileId: String, epoch: Long) =
        "$kind:$channel:$accountId:$profileId:$epoch"
    private fun key(e: Entry) = key(e.kind, e.channel, e.accountId, e.profileId, e.epoch)

    fun register(entry: Entry): String {
        val stale: List<Entry>
        synchronized(entries) {
            stale = entries.values.filter { it.kind == entry.kind && it.accountId == entry.accountId }
            stale.forEach { entries.remove(key(it)) }
            entries[key(entry)] = entry
            destroyedKeys.removeAll { it.startsWith(key(entry) + "|") }
        }
        stale.forEach {
            try {
                if (it.destroy()) markDestroyed(key(it), it.origin)
            } catch (_: Exception) { }
        }
        return key(entry)
    }
    fun unregister(key: String?): Boolean {
        if (key == null) return false
        return synchronized(entries) { entries.remove(key) != null }
    }
    /** 本地销毁确认后记墓碑(看门狗/dispose 路径)。 */
    fun markDestroyed(key: String?, origin: String? = null) {
        if (key == null) return
        synchronized(entries) {
            entries.remove(key)
            destroyedKeys.add(key + "|" + (origin ?: ""))
            while (destroyedKeys.size > 128) destroyedKeys.remove(destroyedKeys.first())
        }
    }
    fun destroyMatching(
        kind: String, channel: String, accountId: String,
        profileId: String, epoch: Long, origin: String? = null,
    ): Boolean {
        val mine: List<Entry>
        val wantKey = key(kind, channel, accountId, profileId, epoch)
        synchronized(entries) {
            mine = entries.values.filter {
                it.kind == kind && it.channel == channel && it.accountId == accountId &&
                    it.profileId == profileId && it.epoch == epoch &&
                    // custom origin 撤销销毁只毁该 origin 的面;origin
                    // 不符的活面不误毁,回 false 诚实报告未匹配。
                    (origin == null || it.origin == origin)
            }
            if (mine.isEmpty()) {
                // 同 key 仍有活面(origin 不符)不得冒充已销毁。
                if (entries.containsKey(wantKey)) return false
                return destroyedKeys.contains(wantKey + "|" + (origin ?: "")) ||
                    destroyedKeys.contains(wantKey + "|")
            }
            mine.forEach { entries.remove(key(it)) }
        }
        var ok = true
        for (e in mine) {
            try { if (!e.destroy()) ok = false } catch (_: Exception) { ok = false }
        }
        if (ok) markDestroyed(wantKey, origin ?: mine.firstOrNull()?.origin)
        return ok
    }
    fun destroyAll() {
        val all: List<Entry>
        synchronized(entries) { all = entries.values.toList(); entries.clear() }
        all.forEach {
            try { if (it.destroy()) markDestroyed(key(it), it.origin) } catch (_: Exception) { }
        }
    }
}

/**
 * 页面流量守卫(document-start 注入,全 frame):shouldInterceptRequest
 * 拦不住 WebSocket/fetch/XHR/EventSource/beacon/Worker/SW 注册,
 * 页面 wss 可连任意主机。此脚本在页面脚本前包装这些入口,只许
 * 白名单 https/wss(custom 精确 origin),Worker/RTC/SW 注册一律拒,
 * 已有 SW 注册注销。无凭据入脚本,只有主机白名单。
 */
private fun trafficGuardJs(allowedHosts: List<String>, exactOrigin: String?, includeIdp: Boolean = false): String {
    val hosts = allowedHosts.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val exact = AUTH_EXACT_HOSTS.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val idp = IDP_EXACT_HOSTS.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val exactOriginJs = if (exactOrigin == null) "null" else org.json.JSONObject.quote(exactOrigin)
    return """
        (function(){
          var HOSTS=$hosts,EXACT=$exact,IDP=$idp,EXACTORIGIN=$exactOriginJs,INCLUDEIDP=$includeIdp;
          function install(win){
            try{
              if(!win||win.__dshTrafficGuard)return;
              var O=win.Object,U=win.URL,P=win.Promise,DE=win.DOMException||Error;
              function lock(obj,name,value){
                try{O.defineProperty(obj,name,{value:value,writable:false,configurable:false});return true;}
                catch(e){try{obj[name]=value;}catch(x){}return false;}
              }
              lock(win,'__dshTrafficGuard',1);
              function ok(u,ws){
                try{
                  if(u===undefined||u===null||u==='')return !ws;
                  var x=new U(u,win.location.href);
                  if(x.protocol==='data:'||x.protocol==='blob:'||x.protocol==='about:')return !ws;
                  if(ws){if(x.protocol!=='wss:')return false;}
                  else if(x.protocol!=='https:')return false;
                  if(x.username||x.password)return false;
                  if(EXACTORIGIN){var e=new U(EXACTORIGIN);return x.hostname===e.hostname&&((x.port||'443')===(e.port||'443'));}
                  if(x.port&&x.port!=='443')return false;
                  var h=x.hostname.toLowerCase(),i;
                  if(EXACT.indexOf(h)>=0)return HOSTS.indexOf(h)>=0||(INCLUDEIDP&&IDP.indexOf(h)>=0);
                  for(i=0;i<EXACT.length;i++){if(h.endsWith('.'+EXACT[i]))return false;}
                  for(i=0;i<HOSTS.length;i++){if(h===HOSTS[i]||h.endsWith('.'+HOSTS[i]))return true;}
                  return false;
                }catch(e){return false;}
              }
              function blocked(){throw new DE('blocked by traffic guard','SecurityError');}
              try{lock(blocked.prototype,'constructor',blocked);}catch(e){}
              function rejected(){return P.reject(new TypeError('blocked by traffic guard'));}
              // 原型链断裂:包装器 prototype 为 null 原型对象,只拷贝原生
              // 方法描述符(不链到原生 prototype),constructor 锁定为包装器。
              // Object.getPrototypeOf(WebSocket.prototype)===null,拿不到原生构造器。
              function severProto(Native,W){
                var proto=O.create(null),seen={},cur=Native.prototype;
                while(cur&&cur!==O.prototype){
                  var names=O.getOwnPropertyNames(cur);
                  if(O.getOwnPropertySymbols)names=names.concat(O.getOwnPropertySymbols(cur));
                  for(var i=0;i<names.length;i++){
                    var name=names[i];
                    if(name==='constructor'||seen[name])continue;
                    seen[name]=1;
                    try{
                      var d=O.getOwnPropertyDescriptor(cur,name);
                      if(d){if('value' in d)d.writable=false;d.configurable=false;O.defineProperty(proto,name,d);}
                    }catch(e){}
                  }
                  cur=O.getPrototypeOf(cur);
                }
                lock(proto,'constructor',W);
                try{O.defineProperty(W,'prototype',{value:proto,writable:false,configurable:false});}
                catch(e){try{W.prototype=proto;}catch(x){}}
                return proto;
              }
              function wrapCtor(name,ws){
                var Native=win[name];
                if(!Native)return;
                var W=function(u,arg){
                  if(!ok(u,ws))throw new DE('blocked by traffic guard','SecurityError');
                  var inst=arg===undefined?new Native(u):new Native(u,arg);
                  try{O.setPrototypeOf(inst,W.prototype);}catch(e){}
                  return inst;
                };
                severProto(Native,W);
                ['CONNECTING','OPEN','CLOSING','CLOSED'].forEach(function(k){if(k in Native)lock(W,k,Native[k]);});
                lock(win,name,W);
                if(win.Window&&win.Window.prototype&&name in win.Window.prototype)lock(win.Window.prototype,name,W);
              }
              wrapCtor('WebSocket',true);
              wrapCtor('EventSource',false);
              if(win.fetch){
                var OF=win.fetch;
                var NF=function(input,init){
                  var u=(input&&input.url)?input.url:input;
                  if(!ok(u,false))return rejected();
                  try{
                    var merged={},k;
                    if(init)for(k in init)merged[k]=init[k];
                    merged.redirect='error';
                    if(typeof win.Request!=='undefined'&&input instanceof win.Request){
                      return OF.call(win,new win.Request(input,merged));
                    }
                    return OF.call(win,input,merged);
                  }catch(e){return P.reject(e);}
                };
                lock(win,'fetch',NF);
                if(win.Window&&win.Window.prototype)lock(win.Window.prototype,'fetch',NF);
              }
              if(win.XMLHttpRequest&&win.XMLHttpRequest.prototype){
                var OX=win.XMLHttpRequest.prototype.open;
                var NX=function(method,url){
                  if(!ok(url,false))throw new DE('blocked by traffic guard','SecurityError');
                  return OX.apply(this,arguments);
                };
                lock(win.XMLHttpRequest.prototype,'open',NX);
              }
              if(win.navigator&&win.navigator.sendBeacon){
                var OB=win.navigator.sendBeacon.bind(win.navigator);
                var NB=function(u,data){return ok(u,false)?OB(u,data):false;};
                lock(win.navigator,'sendBeacon',NB);
                if(win.Navigator&&win.Navigator.prototype)lock(win.Navigator.prototype,'sendBeacon',NB);
              }
              ['Worker','SharedWorker','RTCPeerConnection','WebTransport','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel'].forEach(function(name){
                if(name in win){
                  lock(win,name,blocked);
                  if(win.Window&&win.Window.prototype&&name in win.Window.prototype)lock(win.Window.prototype,name,blocked);
                }
              });
              if(win.document&&'fetchLater' in win.document){
                lock(win.document,'fetchLater',blocked);
                if(win.Document&&win.Document.prototype)lock(win.Document.prototype,'fetchLater',blocked);
              }
              if('fetchLater' in win)lock(win,'fetchLater',blocked);
              // Cache API:add/addAll/open 可绕 fetch 守卫拉任意 URL,一律拒。
              try{
                if(win.CacheStorage&&win.CacheStorage.prototype)lock(win.CacheStorage.prototype,'open',rejected);
                if(win.Cache&&win.Cache.prototype){
                  lock(win.Cache.prototype,'add',rejected);
                  lock(win.Cache.prototype,'addAll',rejected);
                  lock(win.Cache.prototype,'put',rejected);
                }
              }catch(e){}
              // ServiceWorker:原型 register 锁定(防 ServiceWorkerContainer
              // .prototype.register 绕实例锁),已有注册全注销,update/
              // postMessage 拒,controller 恒 null,持久 SW 不得续跑流量。
              try{
                var swc=win.navigator&&win.navigator.serviceWorker;
                if(swc){
                  var nativeGetRegs=swc.getRegistrations?swc.getRegistrations.bind(swc):null;
                  if(nativeGetRegs){
                    nativeGetRegs().then(function(rs){
                      rs.forEach(function(r){try{r.unregister();}catch(e){}});
                    }).catch(function(){});
                  }
                  lock(swc,'register',rejected);
                  lock(swc,'getRegistration',function(){return P.resolve(undefined);});
                  lock(swc,'getRegistrations',function(){return P.resolve([]);});
                  if(win.ServiceWorkerContainer&&win.ServiceWorkerContainer.prototype){
                    lock(win.ServiceWorkerContainer.prototype,'register',rejected);
                    lock(win.ServiceWorkerContainer.prototype,'getRegistration',function(){return P.resolve(undefined);});
                    lock(win.ServiceWorkerContainer.prototype,'getRegistrations',function(){return P.resolve([]);});
                    try{O.defineProperty(win.ServiceWorkerContainer.prototype,'controller',{get:function(){return null;},configurable:false,enumerable:true});}catch(e){}
                  }
                  if(win.ServiceWorkerRegistration&&win.ServiceWorkerRegistration.prototype){
                    lock(win.ServiceWorkerRegistration.prototype,'update',rejected);
                  }
                  if(win.ServiceWorker&&win.ServiceWorker.prototype){
                    lock(win.ServiceWorker.prototype,'postMessage',blocked);
                  }
                }
              }catch(e){}
              // iframe realm:contentWindow/contentDocument 访问前先注入
              // 守卫;src 只许白名单/about:blank,srcdoc 一律拒;插入 API
              // 同步扫描新 iframe 注入,MutationObserver 兜底解析插入。
              var nativeCW=null,nativeCD=null;
              function installFrame(frame){
                try{
                  if(!frame||!nativeCW)return;
                  var w=nativeCW.call(frame);
                  if(w)install(w);
                }catch(e){}
              }
              function scanFrames(root){
                try{
                  if(!root)return;
                  if(root.tagName&&root.tagName.toLowerCase()==='iframe')installFrame(root);
                  if(root.querySelectorAll){
                    var fs=root.querySelectorAll('iframe');
                    for(var i=0;i<fs.length;i++)installFrame(fs[i]);
                  }
                }catch(e){}
              }
              function htmlBlocked(html){
                try{
                  var s=String(html);
                  if(/<iframe[^>]*\ssrcdoc\s*=/i.test(s))return true;
                  var re=/<iframe[^>]*\ssrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi,m;
                  while((m=re.exec(s))!==null){
                    var src=m[1]||m[2]||m[3]||'';
                    if(src&&src!=='about:blank'&&!ok(src,false))return true;
                  }
                  return false;
                }catch(e){return true;}
              }
              try{
                var IF=win.HTMLIFrameElement;
                if(IF&&IF.prototype){
                  var cwDesc=O.getOwnPropertyDescriptor(IF.prototype,'contentWindow');
                  if(cwDesc&&cwDesc.get){
                    nativeCW=cwDesc.get;
                    try{O.defineProperty(IF.prototype,'contentWindow',{get:function(){var w=nativeCW.call(this);try{install(w);}catch(e){}return w;},configurable:false,enumerable:cwDesc.enumerable});}catch(e){}
                  }
                  var cdDesc=O.getOwnPropertyDescriptor(IF.prototype,'contentDocument');
                  if(cdDesc&&cdDesc.get){
                    nativeCD=cdDesc.get;
                    try{O.defineProperty(IF.prototype,'contentDocument',{get:function(){var d=nativeCD.call(this);try{if(d)install(d.defaultView);}catch(e){}return d;},configurable:false,enumerable:cdDesc.enumerable});}catch(e){}
                  }
                  var srcDesc=O.getOwnPropertyDescriptor(IF.prototype,'src');
                  if(srcDesc&&srcDesc.set){
                    var nativeSrcSet=srcDesc.set,nativeSrcGet=srcDesc.get;
                    try{O.defineProperty(IF.prototype,'src',{get:nativeSrcGet,set:function(v){if(v&&v!=='about:blank'&&!ok(v,false))return;return nativeSrcSet.call(this,v);},configurable:false,enumerable:srcDesc.enumerable});}catch(e){}
                  }
                  var sdDesc=O.getOwnPropertyDescriptor(IF.prototype,'srcdoc');
                  if(sdDesc&&sdDesc.set){
                    try{O.defineProperty(IF.prototype,'srcdoc',{get:sdDesc.get,set:function(v){return;},configurable:false,enumerable:sdDesc.enumerable});}catch(e){}
                  }
                }
                if(win.Element&&win.Element.prototype){
                  var EP=win.Element.prototype;
                  var nativeSetAttr=EP.setAttribute;
                  if(nativeSetAttr){
                    lock(EP,'setAttribute',function(name,value){
                      var n=String(name).toLowerCase();
                      if(this&&this.tagName&&this.tagName.toLowerCase()==='iframe'){
                        if(n==='srcdoc')return;
                        if(n==='src'&&value&&value!=='about:blank'&&!ok(value,false))return;
                      }
                      return nativeSetAttr.apply(this,arguments);
                    });
                  }
                  ['innerHTML','outerHTML'].forEach(function(prop){
                    var d=O.getOwnPropertyDescriptor(EP,prop);
                    if(d&&d.set){
                      var nativeSet=d.set;
                      try{O.defineProperty(EP,prop,{get:d.get,set:function(v){if(htmlBlocked(v))return;nativeSet.call(this,v);scanFrames(this);},configurable:false,enumerable:d.enumerable});}catch(e){}
                    }
                  });
                  if(EP.insertAdjacentHTML){
                    var nativeIAH=EP.insertAdjacentHTML;
                    lock(EP,'insertAdjacentHTML',function(pos,html){
                      if(htmlBlocked(html))return;
                      var r=nativeIAH.apply(this,arguments);scanFrames(this);return r;
                    });
                  }
                  ['append','prepend'].forEach(function(m){
                    if(EP[m]){
                      var nativeM=EP[m];
                      lock(EP,m,function(){var r=nativeM.apply(this,arguments);for(var i=0;i<arguments.length;i++)scanFrames(arguments[i]);scanFrames(this);return r;});
                    }
                  });
                }
                if(win.Node&&win.Node.prototype){
                  var NP=win.Node.prototype;
                  ['appendChild','insertBefore','replaceChild'].forEach(function(m){
                    if(NP[m]){
                      var nativeM=NP[m];
                      lock(NP,m,function(){var r=nativeM.apply(this,arguments);scanFrames(arguments[0]);return r;});
                    }
                  });
                }
                if(win.Document&&win.Document.prototype){
                  var DP=win.Document.prototype;
                  ['write','writeln'].forEach(function(m){
                    if(DP[m]){
                      var nativeM=DP[m];
                      lock(DP,m,function(){
                        for(var i=0;i<arguments.length;i++){if(htmlBlocked(arguments[i]))return;}
                        return nativeM.apply(this,arguments);
                      });
                    }
                  });
                }
                if(win.HTMLFormElement&&win.HTMLFormElement.prototype){
                  var FP=win.HTMLFormElement.prototype;
                  ['submit','requestSubmit'].forEach(function(m){
                    if(FP[m]){
                      var nativeM=FP[m];
                      lock(FP,m,function(){
                        var action=this&&this.action;
                        if(action&&!ok(action,false))throw new DE('blocked by traffic guard','SecurityError');
                        return nativeM.apply(this,arguments);
                      });
                    }
                  });
                }
                if(win.MutationObserver&&win.document){
                  var mo=new win.MutationObserver(function(records){
                    for(var i=0;i<records.length;i++){
                      var added=records[i].addedNodes;
                      for(var j=0;j<added.length;j++)scanFrames(added[j]);
                    }
                  });
                  mo.observe(win.document,{childList:true,subtree:true});
                }
              }catch(e){}
              if(win.open){
                var OO=win.open;
                var NO=function(u){
                  if(u&&u!=='about:blank'&&!ok(u,false))return null;
                  var w=OO.apply(win,arguments);
                  try{if(w)install(w);}catch(e){}
                  return w;
                };
                lock(win,'open',NO);
                if(win.Window&&win.Window.prototype)lock(win.Window.prototype,'open',NO);
              }
            }catch(e){}
          }
          install(window);
        })();
    """.trimIndent()
}

/**
 * ServiceWorker 流量守卫:已注册 SW 的 fetch 绕过 WebViewClient
 * 拦截。账号 DOM/login 活跃期间装全局 SW 客户端按同一门+白名单
 * 判;多守卫并发时来源不可分,一律全拦 fail-closed;最后一个
 * 卸载恢复原客户端。返回幂等卸载函数。
 */
private object ServiceWorkerGuard {
    private val guards = mutableListOf<(String) -> Boolean>()
    private var previous: ServiceWorkerClient? = null
    private var installed = false

    @Synchronized
    fun install(guard: (String) -> Boolean): () -> Unit {
        if (!installed) {
            val controller = ServiceWorkerController.getInstance()
            previous = controller.serviceWorkerClient
            controller.setServiceWorkerClient(object : ServiceWorkerClient() {
                override fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse? {
                    val url = request.url.toString()
                    val allowed = synchronized(this@ServiceWorkerGuard) {
                        if (guards.size == 1) {
                            try { guards[0](url) } catch (_: Exception) { false }
                        } else {
                            false
                        }
                    }
                    return if (allowed) null else android.webkit.WebResourceResponse(
                        "text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)),
                    )
                }
            })
            installed = true
        }
        guards.add(guard)
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        return {
            if (done.compareAndSet(false, true)) {
                synchronized(this) {
                    guards.remove(guard)
                    if (guards.isEmpty() && installed) {
                        ServiceWorkerController.getInstance().setServiceWorkerClient(previous)
                        previous = null
                        installed = false
                    }
                }
            }
        }
    }
}

/**
 * 隔离登录面:创建参数 profileId/accountId/channel/loginUrl/allowedHosts。
 * fail-closed:不支持 MULTI_PROFILE、绑定不符、登录域不在白名单
 * 一律只显示拒绝文案、零加载,绝不回退默认 profile。
 * 弹窗(window.open)子 WebView 同 profile 同白名单;下载拒绝;
 * SSL 错误取消;导航仅 https 且主机为白名单精确或其子域。
 */
private class AccountLoginView(
    private val context: Context,
    args: Map<*, *>?,
) : PlatformView {
    private val container = FrameLayout(context)
    private var webView: WebView? = null
    private val children = mutableListOf<WebView>()
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    private var uninstallSw: (() -> Unit)? = null
    private var scopeKey: String? = null
    // 门看门狗:关门即销毁登录页(页面 WS/fetch 不续跑),不等 dispose。
    private val gateWatchdog = object : Runnable {
        override fun run() {
            if (webView == null && children.isEmpty()) return
            if (!gateOpenNow()) { destroyForGate(); return }
            handler.postDelayed(this, 250)
        }
    }
    private var loginDestroyed = false
    private fun destroyForGate(): Boolean {
        if (loginDestroyed) return true
        handler.removeCallbacks(gateWatchdog)
        var ok = true
        try { uninstallSw?.invoke() } catch (_: Exception) { ok = false }
        uninstallSw = null
        for (c in children) {
            try { c.stopLoading(); container.removeView(c); c.destroy() } catch (_: Exception) { ok = false }
        }
        children.clear()
        webView?.let {
            try { it.stopLoading(); container.removeView(it); it.destroy() } catch (_: Exception) { ok = false }
        }
        webView = null
        if (ok) {
            loginDestroyed = true
            WebViewScopeRegistry.markDestroyed(scopeKey, gateOrigin)
        } else {
            WebViewScopeRegistry.unregister(scopeKey)
        }
        scopeKey = null
        container.addView(TextView(context).apply {
            text = "渠道门已关闭,登录页已销毁。"
            setPadding(48, 48, 48, 48)
        })
        return ok
    }
    private fun allowedUrl(url: String?, allowedHosts: List<String>): Boolean {
        val scheme = try { URI(url ?: "").scheme?.lowercase() } catch (e: Exception) { null }
        if (scheme == "data" || scheme == "blob" || scheme == "about") return true
        if (gateChannel == "custom") {
            return originOfLogin(url) != null && originOfLogin(url) == gateOrigin
        }
        val uri = try { URI(url ?: "") } catch (e: Exception) { return false }
        val host = uri.host?.lowercase() ?: return false
        // IdP 精确主机(子域不通配)+渠道域;第三方 CDN/重定向目标
        // 不在白名单一律拦(shouldIntercept/shouldOverride 双层)。
        return uri.scheme == "https" && uri.userInfo == null &&
            (uri.port == -1 || uri.port == 443) &&
            hostAllowed(host, allowedHosts, true)
    }

    // 登录面门快照:创建参数无 gateEpoch,故构造时读 gate prefs
    // 记 epoch,此后每次导航/拦截复查 master/confirmed/channel/
    // epoch(custom 再查精确 origin),翻转/关门即拦。拦截回调在
    // IO 线程:只读 SharedPreferences(线程安全)+不可变字段,不碰
    // ThreadLocal/UI。
    @Volatile private var gateChannel: String? = null
    @Volatile private var gateOrigin: String? = null
    @Volatile private var gateEpochAtStart: Long = -1L

    private fun gateOpenNow(): Boolean {
        val channel = gateChannel ?: return false
        if (gateEpochAtStart < 0) return false
        return try {
            val raw = context.getSharedPreferences("FlutterSharedPreferences", Context.MODE_PRIVATE)
                .getString("flutter.account_agents.gate.v2", null) ?: return false
            val o = org.json.JSONObject(raw)
            if (o.opt("master") != true || o.opt("confirmed") != true) return false
            if (!o.has("epoch") || o.optLong("epoch", -1) != gateEpochAtStart) return false
            val channels = o.optJSONArray("channels") ?: return false
            var open = false
            for (i in 0 until channels.length()) if (channels.optString(i) == channel) open = true
            if (!open) return false
            if (channel == "custom") {
                val origins = o.optJSONArray("customOrigins") ?: return false
                var originOk = false
                for (i in 0 until origins.length()) if (origins.optString(i) == gateOrigin) originOk = true
                if (!originOk) return false
            }
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun originOfLogin(url: String?): String? {
        val uri = try { URI(url ?: "") } catch (e: Exception) { return null }
        val host = uri.host?.lowercase() ?: return null
        if (uri.scheme != "https" || uri.userInfo != null) return null
        return if (uri.port == -1 || uri.port == 443) "https://$host" else "https://$host:${uri.port}"
    }

    init {
        val profileId = args?.get("profileId") as? String
        val accountId = args?.get("accountId") as? String
        val channel = args?.get("channel") as? String
        val loginUrl = args?.get("loginUrl") as? String
        @Suppress("UNCHECKED_CAST")
        val allowedHosts = (args?.get("allowedHosts") as? List<String>)
            ?.map { it.lowercase().trim() }?.filter { it.isNotEmpty() }?.distinct() ?: emptyList()
        val supported = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE) &&
            WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)
        val boundRaw = if (profileId == null) null else
            context.getSharedPreferences("account_profile_bindings", Context.MODE_PRIVATE)
                .getString(profileId, null)
        val parts = boundRaw?.split("\u0000")
        val bindingOk = parts != null && parts.size == 3 && parts[0] == accountId &&
            parts[1] == channel && channel != "gemini"
        // 认证域与 cookie 域分开:allowedHosts 须恰为本渠道认证域集合
        // (custom 恰为绑定域),Dart 传 evil.com 之类一律拒绝。
        // 每渠道另加公共 IdP(Google/Microsoft/Apple)供 OAuth 登录
        // 跳转;仅登录导航/流量白名单,cookie 捕获仍只认绑定域,
        // IdP 域 cookie 不入捕获。Dart 描述符须同步同集,否则
        // authHostsOk 拒绝加载。custom 不变(只认绑定域)。
        val idpHosts = setOf("accounts.google.com", "login.microsoftonline.com", "appleid.apple.com")
        val expectedAuthHosts = mapOf(
            "muse" to setOf("muse.ai") + idpHosts,
            "hark" to setOf("app.hark.com", "hark.com") + idpHosts,
            "cue" to setOf("cue.im", "manus.im", "api.manus.im") + idpHosts,
            "xiaodou" to setOf("www.doubao.com", "doubao.com") + idpHosts,
            "dot" to setOf("chatgpt.com", "auth.openai.com") + idpHosts,
            "instinct" to setOf("app.instinct.com", "instinct.com") + idpHosts,
            "grok" to setOf("x.com", "twitter.com", "grok.com", "x.ai") + idpHosts,
        )
        val boundDomains = parts?.getOrNull(2)?.split(",")?.filter { it.isNotEmpty() }?.toSet() ?: emptySet()
        val authHostsOk = if (channel == "custom") {
            allowedHosts.toSet() == boundDomains && boundDomains.size == 1
        } else {
            allowedHosts.toSet() == expectedAuthHosts[channel]
        }
        val loginUri = try { URI(loginUrl ?: "") } catch (e: Exception) { null }
        val loginHost = loginUri?.host?.lowercase()
        // custom:精确绑定主机+opt-in origin 端口(非 443 不再死路);
        // 其余渠道 443+认证域。
        val urlOk = loginUri != null && loginUri.scheme == "https" && loginUri.userInfo == null &&
            loginHost != null && if (channel == "custom") {
                (loginUri.port == -1 || loginUri.port in 1..65535) &&
                    boundDomains.singleOrNull() == loginHost
            } else {
                (loginUri.port == -1 || loginUri.port == 443) &&
                    hostAllowed(loginHost, allowedHosts, false)
            }
        gateChannel = channel
        gateOrigin = originOfLogin(loginUrl)
        // Dart 登记 scope 的 epoch 为准:创建途中门翻转不采纳新代际。
        gateEpochAtStart = (args?.get("gateEpoch") as? Number)?.toLong() ?: try {
            val raw = context.getSharedPreferences("FlutterSharedPreferences", Context.MODE_PRIVATE)
                .getString("flutter.account_agents.gate.v2", null)
            if (raw == null) -1L else org.json.JSONObject(raw).optLong("epoch", -1)
        } catch (e: Exception) {
            -1L
        }
        val gateOk = gateOpenNow()
        if (!supported || profileId == null || !bindingOk || !authHostsOk || !urlOk || allowedHosts.isEmpty() || !gateOk) {
            container.addView(TextView(context).apply {
                text = "隔离登录不可用:设备不支持多 profile、账号绑定不符、登录域不在白名单或渠道门未开启。已拒绝加载,不会使用共享 profile。"
                setPadding(48, 48, 48, 48)
            })
        } else {
            uninstallSw = ServiceWorkerGuard.install { url -> gateOpenNow() && allowedUrl(url, allowedHosts) }
            scopeKey = WebViewScopeRegistry.register(
                WebViewScopeRegistry.Entry(
                    "login", channel ?: "", accountId ?: "", profileId!!, gateEpochAtStart,
                    origin = gateOrigin,
                ) { destroyForGate() },
            )
            val wv = makeWebView(profileId!!, allowedHosts)
            webView = wv
            container.addView(wv, FrameLayout.LayoutParams(-1, -1))
            wv.loadUrl(loginUrl!!)
            handler.postDelayed(gateWatchdog, 250)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun makeWebView(profileId: String, allowedHosts: List<String>): WebView {
        val wv = WebView(context)
        // 必须在任何加载前绑定 profile,否则落默认 profile 串号。
        WebViewCompat.setProfile(wv, profileId)
        // WS/fetch/XHR/SW 逃拦截守卫全 frame 注入(子窗同守卫)。
        val guardJs = trafficGuardJs(
            if (gateChannel == "custom") emptyList() else allowedHosts,
            if (gateChannel == "custom") gateOrigin else null,
            includeIdp = gateChannel != "custom",
        )
        WebViewCompat.addDocumentStartJavaScript(wv, guardJs, setOf("*"))
        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportMultipleWindows(true)
            javaScriptCanOpenWindowsAutomatically = false
            safeBrowsingEnabled = true
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(wv, false)
        wv.setDownloadListener { _, _, _, _, _ -> /* 下载一律拒绝 */ }
        wv.webViewClient = object : WebViewClient() {
            private fun allowed(url: String?): Boolean = allowedUrl(url, allowedHosts)
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
                !gateOpenNow() || !allowed(request.url.toString())
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest,
            ): android.webkit.WebResourceResponse? {
                // IO 线程:门关全拦;第三方子资源(fetch/XHR/静态)
                // 同受白名单,不再只查文档类放行 CDN 逃逸。
                val empty = android.webkit.WebResourceResponse(
                    "text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)),
                )
                if (!gateOpenNow()) return empty
                if (!allowed(request.url.toString())) return empty
                return null
            }
            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                if (!gateOpenNow() || !allowed(url)) { view.stopLoading(); return }
                view.evaluateJavascript(guardJs, null)
            }
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.cancel()
            }
        }
        wv.webChromeClient = object : WebChromeClient() {
            override fun onCreateWindow(
                view: WebView, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message,
            ): Boolean {
                if (!isUserGesture || !gateOpenNow()) return false
                // 弹窗同 profile:子 WebView 绑同一 profileId,同白名单。
                val child = makeWebView(profileId, allowedHosts)
                children.add(child)
                container.addView(child, FrameLayout.LayoutParams(-1, -1))
                val transport = resultMsg.obj as WebView.WebViewTransport
                transport.webView = child
                resultMsg.sendToTarget()
                return true
            }
            override fun onCloseWindow(window: WebView) {
                // 弹窗关闭返回主视图:移除子 WebView 并把焦点还给父页。
                container.removeView(window)
                children.remove(window)
                window.destroy()
                webView?.let { it.visibility = View.VISIBLE; it.requestFocus() }
            }
        }
        return wv
    }

    override fun getView(): View = container

    override fun dispose() {
        handler.removeCallbacks(gateWatchdog)
        var ok = true
        try { uninstallSw?.invoke() } catch (_: Exception) { ok = false }
        uninstallSw = null
        for (c in children) {
            try { c.stopLoading(); container.removeView(c); c.destroy() } catch (_: Exception) { ok = false }
        }
        children.clear()
        webView?.let {
            try { it.stopLoading(); container.removeView(it); it.destroy() } catch (_: Exception) { ok = false }
        }
        webView = null
        if (ok) {
            loginDestroyed = true
            WebViewScopeRegistry.markDestroyed(scopeKey, gateOrigin)
        } else {
            WebViewScopeRegistry.unregister(scopeKey)
        }
        scopeKey = null
    }
}
