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
import android.util.Log
import android.webkit.ConsoleMessage
import android.webkit.RenderProcessGoneDetail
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

// 验证码 CDN 精确主机(官方域,子域不通配):仅登录面子资源/帧/
// connect 放行,DOM 面不放,custom 精确 origin 不被扩大。
// reCAPTCHA: google.com/gstatic/recaptcha.net;hCaptcha:
// hcaptcha.com 及 js/newassets/imgs 子域;Turnstile:
// challenges.cloudflare.com;Arkose: arkoselabs/funcaptcha
// 精确主机;极验: geetest 精确主机。
private val CAPTCHA_EXACT_HOSTS = setOf(
    "www.google.com", "www.gstatic.com", "www.recaptcha.net", "recaptcha.net",
    "hcaptcha.com", "js.hcaptcha.com", "newassets.hcaptcha.com", "imgs.hcaptcha.com",
    "api.hcaptcha.com", "challenges.cloudflare.com",
    "arkoselabs.com", "client-api.arkoselabs.com", "api.arkoselabs.com",
    "funcaptcha.com", "api.funcaptcha.com", "client-api.funcaptcha.com",
    "geetest.com", "static.geetest.com", "api.geetest.com",
    "gcaptcha4.geetest.com", "monitor.geetest.com",
)

/** 主机白名单判定:精确主机集只认精确;其余渠道域认精确或子域。
 *  验证码 CDN 精确主机仅 includeCaptcha(登录面子资源)放行。 */
private fun hostAllowed(
    host: String, allowedHosts: List<String>, includeIdp: Boolean,
    includeCaptcha: Boolean = false,
): Boolean {
    val h = host.lowercase()
    if (h in AUTH_EXACT_HOSTS) return h in allowedHosts || (includeIdp && h in IDP_EXACT_HOSTS)
    if (AUTH_EXACT_HOSTS.any { h.endsWith(".$it") }) return false
    if (h in CAPTCHA_EXACT_HOSTS) return h in allowedHosts || includeCaptcha
    if (CAPTCHA_EXACT_HOSTS.any { h.endsWith(".$it") } &&
        allowedHosts.none { h == it || h.endsWith(".$it") }
    ) return false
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
        sweepPendingProfileDeletes()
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

    // 平台规则(AndroidX ProfileStore):profile 一旦被
    // getProfile/getOrCreateProfile/WebView 加载进内存,
    // 本进程内 deleteProfile 必抛 in-use,只能下次进程
    // 启动、在任何加载前删除。删账号时先销毁活面+清
    // cookie/存储/定位数据+记 pending 墓碑(profileId
    // 每账号唯一、绑定已清、永不复用),启动清扫真删。
    private fun pendingDeletes() =
        appContext.getSharedPreferences("account_profile_pending_delete", Context.MODE_PRIVATE)

    private fun sweepPendingProfileDeletes() {
        try {
            if (!supported) return
            val pending = pendingDeletes().getStringSet("names", emptySet())
                ?.toSet() ?: return
            if (pending.isEmpty()) return
            val store = ProfileStore.getInstance()
            val remaining = mutableSetOf<String>()
            for (name in pending) {
                try {
                    if (name in store.allProfileNames) store.deleteProfile(name)
                    if (name in store.allProfileNames) remaining.add(name)
                } catch (_: Exception) { remaining.add(name) }
            }
            pendingDeletes().edit().putStringSet("names", remaining).commit()
        } catch (_: Exception) { }
    }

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

    // 与 Dart isValidCustomOrigin 私网表同表镜像(A4):
    // prefs/binding 篡改或直连 native 入口不得比 Dart 宽松,
    // 含 xn--(IDN 伪装一律拒,与 Dart 策略一致)、通配 DNS
    // 私网后缀、嵌入 IPv4(四连数字/虚线四段/0x 标签)。
    private fun isPrivateHost(host: String): Boolean {
        val h = host.lowercase().removeSuffix(".")
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
            h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home") ||
            h.endsWith(".corp") || h.endsWith(".invalid") || h.endsWith(".test") ||
            h.endsWith(".home.arpa") || h.endsWith(".onion") || h.endsWith(".alt") ||
            h.contains("xn--")
        ) return true
        if (h.endsWith(".nip.io") || h.endsWith(".sslip.io") ||
            h.endsWith(".xip.io") || h.endsWith(".traefik.me") ||
            h.endsWith(".local.gd") ||
            h == "lvh.me" || h.endsWith(".lvh.me") ||
            h == "localtest.me" || h.endsWith(".localtest.me")
        ) return true
        val labels = h.split(".")
        fun numericLabel(l: String) = l.matches(Regex("^(0x[0-9a-f]+|\\d+)$"))
        // 数字/八进制/十六进制标签全组=IP 伪装(含 127.1、0177.0.0.1)
        if (labels.all { numericLabel(it) }) return true
        for (i in labels.indices) {
            if (labels[i].startsWith("0x")) return true
            if (labels[i].matches(Regex("^\\d+-\\d+-\\d+-\\d+$"))) return true
            if (i + 3 < labels.size &&
                (i..i + 3).all { numericLabel(labels[it]) }
            ) return true
        }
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

    /**
     * cookie 主密钥:已存密文而密钥缺失一律显式抛
     * COOKIE_KEY_MISSING,绝不静默生成新钥让旧密文解不开
     * 冒充未登录;仅 vault 全空时才许首次生成。
     */
    private fun cookieKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(COOKIE_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        if (cookieVault().all.values.any { it is String && it.isNotEmpty() }) {
            throw IllegalStateException("COOKIE_KEY_MISSING")
        }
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

    // v2 格式 "v2:<ivB64>:<ctB64>",AAD 绑 profileId 防密文
    // 跨 profile 搬运串号;legacy "<ivB64>:<ctB64>" 无 AAD 仅回退读。
    private fun cookieAad(profileId: String): ByteArray =
        "account-cookie-v2\u0000$profileId".toByteArray(Charsets.UTF_8)

    /** 加密落盘(v2+AAD),返回掩码;原始 cookie 不出原生。 */
    private fun storeCookieEncrypted(profileId: String, cookie: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, cookieKey())
        cipher.updateAAD(cookieAad(profileId))
        val ct = cipher.doFinal(cookie.toByteArray(Charsets.UTF_8))
        val stored = "v2:" + Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + ":" +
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
            "loginGoBack" -> result.success(AccountLoginView.goBackActive())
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
                val nonce = call.argument<String>("nonce")
                result.success(
                    WebViewScopeRegistry.destroyMatching(kind, channel, accountId, profileId, epoch, origin, nonce),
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
                            if (bound == null && cookie != null) {
                                // 无绑定 cookie 残留不得盲删(账号无从核实)。
                                result.error("PROFILE_UNBOUND_DELETE_REJECTED", name, null)
                            } else if (bound != null && bound.accountId != accountId) {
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
                                if (store.getProfile(name) == null) {
                                    // profile 已消失重建:旧 cookie 残留一并清,
                                    // 不让已删 profile 的会话凭绑定复活。
                                    if (!cookieVault().edit().remove(name).commit() ||
                                        cookieVault().getString(name, null) != null) {
                                        return result.error("DELETE_COMMIT_VERIFY_FAILED", name, null)
                                    }
                                    store.getOrCreateProfile(name)
                                }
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
                            if (bound == null && ((name in store.allProfileNames &&
                                    pendingDeletes().getStringSet("names", emptySet())
                                        ?.contains(name) != true) ||
                                    cookieVault().getString(name, null) != null)) {
                                return result.error("PROFILE_UNBOUND_DELETE_REJECTED", name, null)
                            }
                            if (bound != null && bound.accountId != accountId) {
                                return result.error("PROFILE_BINDING_MISMATCH", bound.channel, null)
                            }
                            // 先销毁该 profile 全部活面再删;WebView.destroy
                            // 后 Chromium profile 释放异步,deleteProfile
                            // 可能仍抛 in-use:退避重试(销毁+GC)至多约
                            // 4.5s,仍占用才回 PROFILE_IN_USE 人话错误,
                            // 不再把 PlatformException 原文抛给用户。
                            WebViewScopeRegistry.destroyAllForProfile(name)
                            fun finishDelete(deleted: Boolean) {
                                if (deleted || name !in store.allProfileNames ||
                                    pendingDeletes().getStringSet("names", emptySet())
                                        ?.contains(name) == true) {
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
                            try {
                                finishDelete(store.deleteProfile(name))
                            } catch (e: Exception) {
                                val inUse = (e.message ?: "").contains("in-use")
                                if (!inUse) {
                                    result.error("PROFILE_ERROR", e.message, null)
                                } else {
                                    // 本进程已加载,平台禁止删:清数据+
                                    // pending 墓碑,下次启动清扫真删。
                                    try {
                                        val profile = store.getProfile(name)
                                        profile?.cookieManager?.removeAllCookies(null)
                                        profile?.cookieManager?.flush()
                                        profile?.webStorage?.deleteAllData()
                                        profile?.geolocationPermissions?.clearAll()
                                    } catch (_: Exception) { }
                                    val pending = (pendingDeletes()
                                        .getStringSet("names", emptySet())
                                        ?.toMutableSet() ?: mutableSetOf())
                                    pending.add(name)
                                    val pendingOk = pendingDeletes().edit()
                                        .putStringSet("names", pending).commit()
                                    if (!pendingOk) {
                                        result.error(
                                            "PROFILE_IN_USE",
                                            "登录页还没完全关闭,稍等几秒再删一次",
                                            null,
                                        )
                                    } else {
                                        finishDelete(true)
                                    }
                                }
                            }
                        }
                        "listProfiles", "existsProfile" -> {
                            val name = call.argument<String>("profileId") ?: return result.error("BAD_ARG", null, null)
                            val accountId = call.argument<String>("accountId") ?: return result.error("BAD_ARG", null, null)
                            val channel = call.argument<String>("channel") ?: return result.error("BAD_ARG", null, null)
                            if (!validId(name) || !validId(accountId)) return result.error("BAD_ARG", null, null)
                            val bound = decodeBinding(bindings().getString(name, null))
                            // allProfileNames 不加载 profile 进内存
                            // (getProfile 加载后本进程不可删);
                            // pending 墓碑视为已删(数据已清)。
                            val pending = pendingDeletes()
                                .getStringSet("names", emptySet())
                                ?.contains(name) == true
                            val profileExists = !pending && name in store.allProfileNames
                            val ok = bound != null && bound.accountId == accountId && bound.channel == channel &&
                                profileExists
                            if (call.method == "listProfiles") {
                                result.success(if (ok) listOf(name) else emptyList<String>())
                            } else {
                                // 三态:bound/absent/unboundOrMismatch,后者不得当已清。
                                val cookieResidual = cookieVault().getString(name, null) != null
                                result.success(
                                    when {
                                        ok && !cookieResidual -> "bound"
                                        ok -> "bound"
                                        !profileExists && bound == null && !cookieResidual -> "absent"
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
                            // capture 带 epoch:调用方 gateEpoch 必须与
                            // 当前门 epoch 精确相等(缺失/过期代际一律
                            // 关门),读 cookie 前/落盘前/落盘后三查。
                            val captureGate = setGateCtx(call, channel, originOf(url))
                            if (captureGate.epoch < 0) {
                                return result.error("PRE_GATE_CLOSED", channel, null)
                            }
                            try {
                                requireGate(false, captureGate)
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
                            try { profile.cookieManager.flush() } catch (_: Exception) { }
                            // 会话 cookie 可能 Path=/app 等子路径,只查
                            // 根路径会漏捕获致确认恒失败:多路径合并。
                            val cookieParts = linkedMapOf<String, String>()
                            for (u in listOf(url, url.trimEnd('/') + "/app", url.trimEnd('/') + "/chat", url.trimEnd('/') + "/login")) {
                                val c = try { profile.cookieManager.getCookie(u) } catch (_: Exception) { null }
                                if (!c.isNullOrEmpty()) for (part in c.split(";")) {
                                    val kv = part.trim().split("=", limit = 2)
                                    if (kv.size == 2) cookieParts[kv[0].trim()] = kv[1].trim()
                                }
                            }
                            val cookie = cookieParts.entries.joinToString("; ") { "${it.key}=${it.value}" }
                            // verified 会话 cookie 名核实:任意 cookie
                            // (统计/访客/cf)不算登录。已知渠道认会话名,
                            // 其余认 session/auth/token 名形态且值非空。
                            if (cookie.isNullOrEmpty() || !hasSessionCookie(channel, cookie)) {
                                result.success(null)
                            } else {
                                try {
                                    requireGate(false, captureGate)
                                } catch (e: Exception) {
                                    return result.error("PRE_GATE_CLOSED", channel, null)
                                }
                                val previousCookie = cookieVault().getString(name, null)
                                val mask = storeCookieEncrypted(name, cookieHeader(cookie))
                                try {
                                    requireGate(false, captureGate)
                                } catch (e: Exception) {
                                    // 落盘后门翻转:只回滚本次值,恢复此前
                                    // 有效 cookie,不连带删除旧会话。
                                    val edit = cookieVault().edit()
                                    if (previousCookie == null) edit.remove(name)
                                    else edit.putString(name, previousCookie)
                                    if (!edit.commit()) {
                                        cookieVault().edit().remove(name).commit()
                                    }
                                    return result.error("PRE_GATE_CLOSED", channel, null)
                                }
                                result.success(mask)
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
        fun plausibleSessionValue(value: String): Boolean {
            if (value.length < 8) return false
            val lower = value.lowercase()
            if (lower in setOf(
                    "0", "null", "undefined", "deleted", "false", "true",
                    "guest", "anonymous", "placeholder", "example", "changeme",
                )
            ) return false
            // 访客/占位前缀带后缀(guest12345/anon-xxxx)不算登录。
            if (Regex("^(guest|anonymous|anon|visitor|placeholder|example|test|demo|sample)[^a-z0-9].*")
                    .matches(lower) ||
                Regex("^(guest|anonymous|placeholder|example)[0-9]+$").matches(lower)
            ) return false
            if (value.all { it == value[0] }) return false
            // JWT 形态会话值:payload exp 已过期不算登录(假真)。
            val parts = value.split(".")
            if (parts.size == 3 && parts.all { it.matches(Regex("^[A-Za-z0-9_-]+$")) }) {
                try {
                    val payload = String(
                        Base64.decode(
                            parts[1].replace('-', '+').replace('_', '/')
                                .padEnd((parts[1].length + 3) / 4 * 4, '='),
                            Base64.DEFAULT,
                        ),
                        Charsets.UTF_8,
                    )
                    val exp = org.json.JSONObject(payload).optLong("exp", -1L)
                    if (exp > 0 && exp * 1000L <= System.currentTimeMillis()) return false
                } catch (_: Exception) {
                    // 非 JWT 三段值不因解析失败误杀。
                }
            }
            return true
        }
        val names = byName.entries.filter { (_, value) ->
            plausibleSessionValue(value)
        }.map { it.key }.toSet()
        val exact = when (channel) {
            "xiaodou" -> setOf("sessionid", "sid_tt", "sessionid_ss")
            "cue" -> setOf("cue_session_id")
            "grok" -> setOf("auth_token", "sso", "sso-rw")
            "hark" -> setOf("better-auth.session_token", "__secure-better-auth.session_token")
            "muse" -> setOf("session", "session_id", "sessionid", "auth_session", "muse_session", "__secure-session", "__host-session", "hatch_sess", "__host-sess", "sess")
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
        if (names.any { it in exact }) return true
        // 通用兜底:站点会话名改版不该让确认恒失败成死路。
        // 名含 sess/auth/token 且非提示/计数/访客类,值已核实。
        return names.any { name ->
            val n = name.lowercase()
            (n.contains("sess") || n.contains("auth") || n.contains("token")) &&
                !n.contains("hint") && !n.contains("count") &&
                !n.contains("guest") && !n.contains("csrf") &&
                !n.contains("xsrf") && n.length <= 64
        }
    }

    private fun decryptCookie(profileId: String): String? {
        val stored = cookieVault().getString(profileId, null) ?: return null
        // 密钥缺失显式抛 COOKIE_KEY_MISSING(cookieKey 内判),
        // 不生成新钥、不回 null 冒充未登录掩盖密钥丢失。
        val key = cookieKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (stored.startsWith("v2:")) {
            val parts = stored.removePrefix("v2:").split(":", limit = 2)
            if (parts.size != 2) throw IllegalStateException("COOKIE_RECORD_CORRUPT")
            cipher.init(
                Cipher.DECRYPT_MODE, key,
                GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)),
            )
            cipher.updateAAD(cookieAad(profileId))
            return String(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), Charsets.UTF_8)
        }
        if (Regex("^v[0-9]+:").containsMatchIn(stored)) {
            // 未知版本不猜格式回退,显式损坏。
            throw IllegalStateException("COOKIE_RECORD_VERSION_UNKNOWN")
        }
        // legacy 无 AAD 回退读(兼容旧落盘);下次捕获重写为 v2。
        val parts = stored.split(":", limit = 2)
        if (parts.size != 2) throw IllegalStateException("COOKIE_RECORD_CORRUPT")
        cipher.init(
            Cipher.DECRYPT_MODE, key,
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
                connectHttps(conn)
                requireGate()
                if (method == "POST") {
                    submitted.set(true)
                    conn.outputStream.use { it.write((body ?: "{}").toByteArray(Charsets.UTF_8)) }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val text = readCapped(stream, 2 * 1024 * 1024)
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
        connectHttps(conn)
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = readCapped(stream, 4 * 1024 * 1024)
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
        return profileId!! to cookie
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
                connectHttps(conn)
                requireGate() // TOCTOU:connect 后 write 前复查,未提交阶段
                submitted.set(true)
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val status = conn.responseCode
                if (status !in 200..299) {
                    val err = readCapped(conn.errorStream, 8192)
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
        connectHttps(conn)
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = readCapped(stream, 2 * 1024 * 1024)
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

    // 响应 body 限读:只读上限字节,不 readBytes 全量入内存
    // 再 take(巨 body OOM);截断语义与原 take 一致。
    private fun readCapped(stream: java.io.InputStream?, cap: Int): String {
        if (stream == null) return ""
        val buf = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        var remaining = cap
        while (remaining > 0) {
            val n = stream.read(chunk, 0, minOf(chunk.size, remaining))
            if (n < 0) break
            buf.write(chunk, 0, n)
            remaining -= n
        }
        return buf.toString(Charsets.UTF_8.name())
    }

    // 原生/Dart 统一 200 body 停判:良性 status/code 白名单,
    // 结构错误(error/errors/error_code/status_code/success:false/
    // 数字码)一律停;2xx 非 JSON 协议停,不续撞下一 RPC。
    private fun structuredStop(status: Int, body: String, prefix: String): String? {
        // body 上限与 Dart 同表(4M):超限不解析不归一,
        // fail-closed 协议停。
        if (body.length > 4 * 1024 * 1024) return "PRE_${prefix}_PROTOCOL"
        // denied/expired 不良性(权限拒/会话过期须停);loading/ack 良性。
        val benign = setOf("ok","success","successful","succeeded","active","assigned","pending","running","processing","generating","thinking","streaming","in progress","queued","waiting","waiting approval","waiting for approval","created","initialized","not started","completed","complete","done","finished","finish","ended","stopped","ready","idle","none","null","true","1","0","200","201","202","204","open","closed","resolved","approved","dismissed","cancelled","canceled","terminated","aborted","authenticated","enabled","available","provisioning","starting","waking","creating","accepted","sent","delivered","read","archived","loading","loaded","ack","acknowledged","heartbeat","connected","connecting","reconnecting","syncing","fetching","typing","received","seen","unread","draft","online","normal","default","alive","ping","pong","subscribed","trial","")
        // 混淆折叠(与 Dart foldConfusables 同表):全角 ASCII、
        // 零宽/格式字符、同形字(西里尔/希腊)、带音标拉丁、
        // HTML 实体、字面 \uXXXX/\xXX、'+' 归一普通 ASCII,
        // ｃａｐｔｃｈａ/cap[ZW]tcha/cаptcha/&#99;aptcha/
        // \u0063aptcha 不绕停号词表。中文不动。
        val homoglyphs = mapOf(
            0x0430 to "a", 0x0435 to "e", 0x043E to "o", 0x0440 to "p",
            0x0441 to "c", 0x0445 to "x", 0x0443 to "y", 0x0456 to "i",
            0x0458 to "j", 0x0455 to "s", 0x04BB to "h", 0x0501 to "d",
            0x0410 to "A", 0x0412 to "B", 0x0415 to "E", 0x041A to "K",
            0x041C to "M", 0x041D to "H", 0x041E to "O", 0x0420 to "P",
            0x0421 to "C", 0x0422 to "T", 0x0425 to "X", 0x0406 to "I",
            0x0408 to "J", 0x0405 to "S", 0x03B1 to "a", 0x03BF to "o",
            0x03C1 to "p", 0x03B5 to "e", 0x03C4 to "t", 0x03C5 to "u",
            0x03C7 to "x", 0x03B9 to "i", 0x03BA to "k", 0x03BD to "v",
            0x0391 to "A", 0x0392 to "B", 0x0395 to "E", 0x0397 to "H",
            0x0399 to "I", 0x039A to "K", 0x039C to "M", 0x039D to "N",
            0x039F to "O", 0x03A1 to "P", 0x03A4 to "T", 0x03A7 to "X",
            0x0396 to "Z", 0x00E0 to "a", 0x00E1 to "a", 0x00E2 to "a",
            0x00E3 to "a", 0x00E4 to "a", 0x00E5 to "a", 0x00E8 to "e",
            0x00E9 to "e", 0x00EA to "e", 0x00EB to "e", 0x00EC to "i",
            0x00ED to "i", 0x00EE to "i", 0x00EF to "i", 0x00F2 to "o",
            0x00F3 to "o", 0x00F4 to "o", 0x00F5 to "o", 0x00F6 to "o",
            0x00F8 to "o", 0x00F9 to "u", 0x00FA to "u", 0x00FB to "u",
            0x00FC to "u", 0x00FD to "y", 0x00FF to "y", 0x00F1 to "n",
            0x00E7 to "c", 0x0111 to "d", 0x0142 to "l", 0x0131 to "i",
            0x017F to "s", 0x00DF to "ss", 0x00E6 to "ae", 0x0153 to "oe",
            0x00C0 to "A", 0x00C1 to "A", 0x00C4 to "A", 0x00C8 to "E",
            0x00C9 to "E", 0x00CC to "I", 0x00CD to "I", 0x00D2 to "O",
            0x00D3 to "O", 0x00D6 to "O", 0x00D9 to "U", 0x00DA to "U",
            0x00DC to "U", 0x00D1 to "N", 0x00C7 to "C",
        )
        fun foldConfusables(input: String): String {
            var t = input
            for (round in 0 until 2) {
                if (!t.contains('&')) break
                val next = t
                    .replace(Regex("&#(\\d{1,7});")) { m ->
                        val n = m.groupValues[1].toIntOrNull()
                        if (n != null && n > 0 && n < 0x110000) {
                            String(Character.toChars(n))
                        } else m.value
                    }
                    .replace(Regex("&#[xX]([0-9a-fA-F]{1,6});")) { m ->
                        val n = m.groupValues[1].toIntOrNull(16)
                        if (n != null && n > 0 && n < 0x110000) {
                            String(Character.toChars(n))
                        } else m.value
                    }
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&nbsp;", " ")
                    .replace("&amp;", "&")
                if (next == t) break
                t = next
            }
            if (t.contains('\\')) {
                t = t
                    .replace(Regex("\\\\u([0-9a-fA-F]{4})")) { m ->
                        m.groupValues[1].toInt(16).toChar().toString()
                    }
                    .replace(Regex("\\\\x([0-9a-fA-F]{2})")) { m ->
                        m.groupValues[1].toInt(16).toChar().toString()
                    }
            }
            val out = StringBuilder(t.length)
            for (c in t) {
                val r = c.code
                when {
                    r in 0x200B..0x200F || r in 0x202A..0x202E ||
                        r in 0x2060..0x2064 || r == 0xFEFF ||
                        r == 0x00AD || r == 0x180E || r == 0x061C -> {}
                    r in 0xFF01..0xFF5E -> out.append((r - 0xFEE0).toChar())
                    r == 0x3000 || r == 0x2B -> out.append(' ')
                    else -> out.append(homoglyphs[r] ?: c.toString())
                }
            }
            return out.toString()
        }
        // norm 单遍归一:camelCase 拆词(captchaSolvedFailed ->
        // captcha solved failed、quotaDone -> quota done、
        // cfRay -> cf ray),下划线/连字符/空白折叠为单空格。
        // 单遍扫描无正则回溯,大标量 CPU 线性有界。
        fun norm(v: Any?, cap: Int = 8192): String {
            // 巨串归一头尾帽:键名/标量归一拷贝有界,头尾停号
            // 词不漏;全文扫描调用方显式传大 cap(已限 256K)。
            val full = v.toString()
            val capped = if (full.length > cap) {
                full.take(cap / 2) + " " + full.takeLast(cap / 2)
            } else {
                full
            }
            // camelSplit/normBenign 接入混淆折叠(与 Dart 同表)。
            val raw = foldConfusables(capped)
            val sb = StringBuilder(raw.length + 8)
            var prev: Char? = null
            for (i in raw.indices) {
                val c = raw[i]
                if (c == '_' || c == '-' || c.isWhitespace()) {
                    if (sb.isNotEmpty() && sb.last() != ' ') sb.append(' ')
                    prev = null
                    continue
                }
                val next = raw.getOrNull(i + 1)
                if (prev != null && c.isUpperCase() &&
                    (prev.isLowerCase() || prev.isDigit() ||
                        (prev.isUpperCase() && next != null && next.isLowerCase()))
                ) {
                    if (sb.isNotEmpty() && sb.last() != ' ') sb.append(' ')
                }
                sb.append(c.lowercaseChar())
                prev = c
            }
            return sb.toString().trim()
        }
        // B1 标点折叠(与 Dart _foldPunct 同表):[^a-z0-9]+
        // 归一单空格(中文保留),just.a.moment/security: check/
        // cf.ray 与空格形同判。只用于弱 WAF/标量/全文定类,
        // 不动 norm 本体(0.0 假值等形态不破)。
        fun foldPunct(t: String): String =
            t.replace(Regex("[^a-z0-9\u4e00-\u9fff]+"), " ")
                .replace(Regex("\\s+"), " ").trim()
        // 精确否定表(与 Dart 同表):只有精确已解决形态
        // (captcha_solved/quota_done/not_required)才良性;
        // captcha_not_solved/quota_not_done/unsolved/failed
        // 否定之否定必须停,已解决键假值同样停。
        val resolvedTokens = setOf("solved", "passed", "verified", "done", "completed", "complete", "success", "successful", "successfully", "finished", "met", "resolved")
        val subjectHints = mapOf(
            "captcha" to "captcha", "verification" to "captcha",
            "verify" to "captcha", "human" to "captcha",
            "challenge" to "security check", "quota" to "quota exceeded",
            "auth" to "login required", "login" to "login required",
            "session" to "login required", "token" to "login required",
            "waf" to "security check", "firewall" to "security check",
            "security" to "security check", "risk" to "risk control",
            "rate" to "rate limit",
        )
        fun subjectHintOf(toks: List<String>): String? =
            toks.firstNotNullOfOrNull { subjectHints[it] }
        fun negatedResolvedHint(normalized: String): String? {
            val toks = normalized.split(" ").filter { it.isNotEmpty() }
            val hardNeg = setOf("unsolved", "unverified", "unpassed", "incomplete", "unfinished", "failed", "failure", "failing", "unmet", "unresolved", "unconfirmed", "uncompleted")
            val subject = subjectHintOf(toks)
            if (subject == null) {
                // 无主/外否定与 Dart 同表:裸 unsolved/failed、
                // 窄复合以否定词收尾(taskFailed)、not solved/
                // never verified 停协议;failedCount/failureRate
                // 等指标名不误停。
                if (toks.isNotEmpty() && toks.size <= 3 &&
                    toks.last() in hardNeg
                ) return "protocol"
                if (toks.size <= 4) {
                    for (i in toks.indices) {
                        if (toks[i] !in setOf("not", "no", "never")) continue
                        if (toks.drop(i + 1).any { it in resolvedTokens }) {
                            return "protocol"
                        }
                    }
                }
                return null
            }
            if (toks.any { it in hardNeg }) return subject
            for (i in toks.indices) {
                if (toks[i] !in setOf("not", "no", "never")) continue
                if (toks.drop(i + 1).any { it in resolvedTokens }) return subject
            }
            return null
        }
        // 精确已解决形态回主体提示(裸已解决回 ""),非精确回 null。
        fun exactResolvedSubjectHint(normalized: String): String? {
            var toks = normalized.split(" ").filter { it.isNotEmpty() }
            // 元数据窄复合(captcha_solved_at/quota_done_count/
            // captcha_not_required_at):值是时刻/计数非布尔标志,
            // 真假/null 皆良性,回 "" 不按假值停。
            var metaSuffix = false
            if (toks.isNotEmpty() &&
                toks.last() in setOf("at", "time", "timestamp", "date", "count", "total")
            ) {
                metaSuffix = true
                toks = toks.dropLast(1)
            }
            if (toks.size >= 2 && toks[toks.size - 2] == "not" && toks.last() == "required") {
                val head = toks.dropLast(2)
                if (!head.all { it in subjectHints }) return null
                return if (metaSuffix) "" else subjectHintOf(head) ?: ""
            }
            if (toks.isEmpty() || toks.last() !in resolvedTokens) return null
            var head = toks.dropLast(1)
            while (head.isNotEmpty() && head.last() in setOf("is", "has", "been")) {
                head = head.dropLast(1)
            }
            // 窄复合头可含已解决词(captchaSolvedSuccessfully/
            // verificationSuccessfullyCompleted),主体须在场或裸已解决。
            if (!head.all { it in subjectHints || it in resolvedTokens }) return null
            return if (metaSuffix) "" else subjectHintOf(head) ?: ""
        }
        // 与 Dart 同表:数值良性码 0/1/10000/2xx 且须整数形态;
        // type/code/status/success 数值非整数(200.5/429.5)一律
        // 非良性判 protocolChanged,不冒充具体码定类。
        fun benignNumber(d: Double): Boolean =
            d == Math.floor(d) &&
                (d == 0.0 || d == 1.0 || d == 10000.0 || (d >= 200.0 && d < 300.0))
        // 结构分类总工作量预算按字节+深度双帽(与 Dart 同表):
        // 预算=8192+16*body UTF-8 字节数(add+scanUnknown 双遍
        // 扫描各扣一份),每节点扣 1、每被检
        // 字符串/键名按 UTF-8 字节数扣费——大字符串填充与
        // success/type/wrapper 嵌套指数重入都耗尽预算
        // fail-closed 判协议,正常大 body 线性扫描不误杀。
        // 扣费按字符数 O(1):不逐字扫 UTF-8 长度放大巨串成本,
        // 预算同按字符数计,比例与原字节口径同量级。
        var budget = 8192L + 16L * body.length
        fun spend(cost: Int = 1): Boolean {
            budget -= maxOf(1, cost)
            return budget >= 0
        }
        fun spendText(t: String): Boolean = spend(1 + t.length)
        // 百分号解码与 Dart 同表:有效 %XX 解码、畸形 % 原样
        // 保留继续(%63aptcha%zz 不整串放弃);无有效编码回
        // null,解码后严格变短递归有界。
        fun percentDecode(tr: String): String? {
            if (!tr.contains('%') || tr.length > 65536) return null
            val bytes = java.io.ByteArrayOutputStream()
            var decodedAny = false
            var i = 0
            while (i < tr.length) {
                if (tr[i] == '%' && i + 2 < tr.length) {
                    val hex = tr.substring(i + 1, i + 3).toIntOrNull(16)
                    if (hex != null) {
                        bytes.write(hex)
                        decodedAny = true
                        i += 3
                        continue
                    }
                }
                bytes.write(tr[i].toString().toByteArray(Charsets.UTF_8))
                i++
            }
            if (!decodedAny) return null
            return bytes.toString(Charsets.UTF_8.name())
        }
        // percent 多轮解码(与 Dart 同表,B2):多重编码
        // %25252563aptcha 同判,每轮严格变短,深度帽 16;
        // 超帽仍可解码由调用方 fail-closed 协议停。巨串头尾帽。
        fun percentDecodeLoose(input: String): String {
            var t = input
            if (t.length > 65536) {
                t = t.take(32768) + " " + t.takeLast(32768)
            }
            for (i in 0 until 16) {
                val d = percentDecode(t) ?: break
                if (d.length >= t.length) break
                t = d
            }
            return t
        }
        fun percentOverDepth(decoded: String): Boolean {
            val d = percentDecode(decoded) ?: return false
            return d.length < decoded.length
        }
        // 结构键规范化(与 Dart canonKey 同表):percent 多轮+
        // 混淆折叠+camel 拆词+分隔符归一,STATUS/error-code/
        // err.code/ｃｏｄｅ/%63ode/co[ZW]de 与 code 同判。
        fun canonKey(key: String): String {
            val folded = foldConfusables(percentDecodeLoose(key))
            val sb = StringBuilder(folded.length + 4)
            var prev: Char? = null
            for (i in folded.indices) {
                val c = folded[i]
                val next = folded.getOrNull(i + 1)
                if (prev != null && c.isUpperCase() &&
                    (prev.isLowerCase() || prev.isDigit() ||
                        (prev.isUpperCase() && next != null && next.isLowerCase()))
                ) sb.append(' ')
                sb.append(c.lowercaseChar())
                prev = c
            }
            return sb.toString()
                .replace(Regex("[\\s\\-./\\\\:;|]+"), "_")
                .replace(Regex("_+"), "_")
                .trim('_')
        }
        // 键规范化视图(与 Dart canonMap 同表):无变化原样;
        // 碰撞键(code:429+CODE:200)合并列表双判,良性值
        // 不覆盖停号值。
        fun canonMap(v: org.json.JSONObject): org.json.JSONObject {
            var changed = false
            val probe = v.keys()
            while (probe.hasNext()) {
                val k = probe.next()
                if (canonKey(k) != k) { changed = true; break }
            }
            if (!changed) return v
            val out = org.json.JSONObject()
            val keys = v.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val ck = canonKey(k)
                val child = v.opt(k)
                if (!out.has(ck)) {
                    out.put(ck, child ?: org.json.JSONObject.NULL)
                } else {
                    val old = out.opt(ck)
                    val merged = org.json.JSONArray()
                    if (old is org.json.JSONArray) {
                        for (i in 0 until old.length()) merged.put(old.opt(i))
                    } else {
                        merged.put(old ?: org.json.JSONObject.NULL)
                    }
                    merged.put(child ?: org.json.JSONObject.NULL)
                    out.put(ck, merged)
                }
            }
            return out
        }
        // base64/base64url/hex 重编码令牌解码(与 Dart
        // _decodedTokenHint 同门):严格 UTF-8 可打印且内层
        // JSON 形/令牌形/中文才认;普通英文词误解码回 null,
        // 良性 ok/done 内层由调用方良性门放行不误停。
        fun decodedTokenText(tr: String): String? {
            if (tr.length < 4 || tr.length > 65536) return null
            fun strictUtf8(bytes: ByteArray): String? = try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
            } catch (_: Exception) { null }
            val isHex = tr.length >= 8 && tr.length % 2 == 0 &&
                Regex("^[0-9a-fA-F]+$").matches(tr) &&
                Regex("[a-fA-F]").containsMatchIn(tr)
            val decoded: String = if (isHex) {
                val bytes = ByteArray(tr.length / 2) { i ->
                    tr.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                strictUtf8(bytes) ?: return null
            } else if ((tr.contains('=') || tr.length >= 8) &&
                tr.length % 4 != 1 &&
                Regex("^[A-Za-z0-9+/=_-]+$").matches(tr)
            ) {
                var normB64 = tr.replace('-', '+').replace('_', '/')
                while (normB64.length % 4 != 0) normB64 += "="
                val bytes = try {
                    java.util.Base64.getDecoder().decode(normB64)
                } catch (_: Exception) { return null }
                strictUtf8(bytes) ?: return null
            } else {
                return null
            }
            val inner = decoded.trim()
            if (inner.isEmpty() || inner == tr) return null
            if (inner.any { c ->
                    (c.code < 0x20 && c !in setOf('\t', '\n', '\r')) ||
                        c.code == 0xFFFD
                }
            ) return null
            val jsonShape = inner.startsWith("{") || inner.startsWith("[")
            if (!jsonShape &&
                !Regex("^[A-Za-z0-9_.\\- :/]+$").matches(inner) &&
                !Regex("^[\\u4e00-\\u9fff]+$").matches(inner)
            ) return null
            return inner
        }
        // 弱 WAF 全文分块扫描与 Dart 同表:中长 body 弱 WAF
        // 嵌中段/跨头尾界形不靠头尾截断放行,分块重叠防跨界。
        fun weakWafScan(text: String): Boolean {
            val phrases = listOf(
                "just a moment", "just moment", "attention required",
                "challenge platform", "cf ray", "ray id",
                "request blocked", "blocked by", "security check",
                "web application firewall", "waf blocked",
            )
            var start = 0
            while (start < text.length) {
                val end = minOf(text.length, start + 16384 + 256)
                val low = foldPunct(norm(percentDecodeLoose(text.substring(start, end)), Int.MAX_VALUE))
                if (phrases.any { low.contains(it) } ||
                    Regex("(^|[^a-z])waf([^a-z]|$)").containsMatchIn(low) ||
                    (low.contains("cloudflare") &&
                        (low.contains("challenge") || low.contains("blocked") ||
                            low.contains("ray id") || low.contains("cf ray") ||
                            low.contains("denied")))
                ) return true
                if (end >= text.length) break
                start += 16384
            }
            return false
        }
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
            if (!spendText(v.toString())) return false
            if (v.toString().length > 80) return false
            val pctBenign = percentDecode(v.toString().trim())
            if (pctBenign != null) return benignValue(pctBenign, depth + 1)
            val t = norm(v)
            val d = t.toDoubleOrNull()
            if (d != null && d == Math.floor(d)) return benignNumber(d)
            // 精确已解决窄复合(status:"captcha_solved")良性。
            if (negatedResolvedHint(t) == null &&
                exactResolvedSubjectHint(t) != null
            ) return true
            return t in benign
        }
        // success/ok 专用:0/"0"/false/"false" 是失败不是成功码;
        // 数值须整数(200.5 非良性,与 Dart 同表);数组非空全良性;
        // 对象/数组递归核查内部错误字段,无错误才良性——正常
        // status/message:ok/data 正文不连带过停(success:{status:
        // active,message:ok} 良性),success:{message:captcha}/
        // success:{error:true} 停。与 Dart _successBenign 同表。
        val successMsgKeys = setOf(
            "message", "detail", "reason", "name", "msg", "errmsg",
            "error_msg", "errorMsg", "err_msg", "errMsg",
            "error_message", "errorMessage", "error_description",
        )
        val successErrBenign = setOf(
            "", "ok", "success", "none", "null", "true", "false",
            "0", "1", "200", "201", "202", "204", "loading", "ack", "acknowledged",
        )
        fun messageErrPure(v: Any?, depth: Int = 0): Boolean {
            if (depth > 12 || !spend()) return true
            return when (v) {
                is org.json.JSONObject -> {
                    // innerMessage 键规范化:MESSAGE/error-msg/
                    // 全角/percent 键与 message 同判。
                    val v = canonMap(v)
                    val keys = v.keys()
                    var bad = false
                    while (keys.hasNext() && !bad) {
                        val k = keys.next()
                        if (!spendText(k)) { bad = true; break }
                        val child = v.opt(k)
                        if (k in successMsgKeys && child != null &&
                            child != org.json.JSONObject.NULL &&
                            child !is org.json.JSONObject && child !is org.json.JSONArray &&
                            (!spendText(child.toString().take(4096)) ||
                                norm(child.toString().take(4096)) !in successErrBenign)
                        ) bad = true
                        else if (messageErrPure(child, depth + 1)) bad = true
                    }
                    bad
                }
                is org.json.JSONArray ->
                    v.length() > 512 ||
                        (0 until v.length()).any { messageErrPure(v.opt(it), depth + 1) }
                else -> false
            }
        }
        var structuredPure: (Any?, Int) -> Boolean = { _, _ -> false }
        fun typePure(x: Any?, depth: Int = 0): Boolean {
            if (depth > 12 || !spend()) return false
            return when (x) {
                null, org.json.JSONObject.NULL, false -> true
                true -> false
                is org.json.JSONArray ->
                    x.length() <= 512 &&
                        (0 until x.length()).all { typePure(x.opt(it), depth + 1) }
                is org.json.JSONObject ->
                    structuredPure(x, depth + 1) && !messageErrPure(x, depth + 1)
                is Number -> benignNumber(x.toDouble())
                else -> {
                    if (!spendText(x.toString())) return false
                    val pctType = percentDecode(x.toString().trim())
                    if (pctType != null) return typePure(pctType, depth + 1)
                    // base64/hex type 令牌按内层判,良性 ok 不误停。
                    val tokenType = decodedTokenText(x.toString().trim())
                    if (tokenType != null) {
                        val parsedToken: Any? = try {
                            when {
                                tokenType.startsWith("{") ->
                                    org.json.JSONObject(tokenType)
                                tokenType.startsWith("[") ->
                                    org.json.JSONArray(tokenType)
                                else -> tokenType
                            }
                        } catch (_: Exception) { tokenType }
                        return typePure(parsedToken, depth + 1)
                    }
                    val raw = foldConfusables(x.toString().trim())
                    val dv = raw.toDoubleOrNull()
                    if (dv != null) benignNumber(dv)
                    else {
                        val t = norm(raw.take(4096)).replace(Regex("[^a-z]+"), " ")
                        val toks = t.split(" ").filter { it.isNotEmpty() }.toSet()
                        if (negatedResolvedHint(t.trim()) != null) false
                        else if (exactResolvedSubjectHint(t.trim()) != null) true
                        else toks.intersect(
                            setOf(
                                "error", "fail", "failed", "failure", "rate", "captcha",
                                "banned", "quota", "unauth", "risk", "suspend", "suspended",
                                "forbidden", "expired", "limit", "disabled", "auth", "denied",
                                "waf", "blocked", "challenge", "permission", "verification",
                                "verify", "human", "firewall", "cloudflare", "invalid",
                                "exceeded", "exhausted", "insufficient", "overloaded",
                                "throttle", "throttled", "spam", "abuse", "fraud", "locked",
                                "revoked", "unauthorized", "unauthenticated", "authentication",
                                "maintenance", "unavailable", "timeout", "malformed",
                                "unsolved", "unverified", "incomplete", "unfinished",
                                "unmet", "failing",
                            ),
                        ).isEmpty() &&
                            !t.contains("rate limit") && !t.contains("risk control") &&
                            !t.contains("needs auth") && !t.contains("login required") &&
                            !t.contains("security check") &&
                            !t.contains("just moment") && !t.contains("just a moment") &&
                            !t.contains("cf ray") && !t.contains("ray id") &&
                            !t.contains("request blocked") && !t.contains("blocked by") &&
                            !t.contains("attention required") &&
                            !t.contains("challenge platform") &&
                            !t.contains("web application firewall")
                    }
                }
            }
        }
        fun successBenignPure(v: Any?, depth: Int = 0): Boolean {
            if (depth > 12 || !spend()) return false
            return when (v) {
                null, org.json.JSONObject.NULL -> true
                is Boolean -> v
                is Number -> { val d = v.toDouble(); d == Math.floor(d) && (d == 1.0 || (d >= 200.0 && d < 300.0)) }
                is org.json.JSONArray ->
                    v.length() in 1..512 && (0 until v.length()).all { successBenignPure(v.opt(it), depth + 1) }
                is org.json.JSONObject ->
                    v.length() > 0 && structuredPure(v, depth + 1) &&
                        !messageErrPure(v, depth + 1)
                else -> {
                    // success 标量与 Dart 同表:整数判定(200.5/429.5
                    // 非良性)、"false"/"0"/0 失败、原文定类见
                    // successCheck;长串不是成功码形不全量归一,
                    // percent 解码后同判。
                    if (!spendText(v.toString())) return false
                    if (v.toString().length > 80) return false
                    val pctSuccess = percentDecode(v.toString().trim())
                    if (pctSuccess != null) {
                        return successBenignPure(pctSuccess, depth + 1)
                    }
                    // base64/hex success 令牌按内层判:
                    // success:'b2s='(ok) 良性不误停,captcha 内层停。
                    val tokenSuccess = decodedTokenText(v.toString().trim())
                    if (tokenSuccess != null) {
                        val parsedToken: Any? = try {
                            when {
                                tokenSuccess.startsWith("{") ->
                                    org.json.JSONObject(tokenSuccess)
                                tokenSuccess.startsWith("[") ->
                                    org.json.JSONArray(tokenSuccess)
                                else -> tokenSuccess
                            }
                        } catch (_: Exception) { tokenSuccess }
                        return successBenignPure(parsedToken, depth + 1)
                    }
                    val t = norm(v)
                    val d = t.toDoubleOrNull()
                    if (d != null && d == Math.floor(d)) d == 1.0 || (d >= 200.0 && d < 300.0)
                    else t in setOf("", "true", "1", "ok", "success", "successful", "yes") ||
                        (negatedResolvedHint(t) == null &&
                            exactResolvedSubjectHint(t) != null)
                }
            }
        }
        structuredPure = { v, depth ->
            if (depth > 12 || !spend()) false
            else when (v) {
                null, org.json.JSONObject.NULL -> true
                is org.json.JSONArray ->
                    v.length() <= 512 && (0 until v.length()).all {
                        val child = v.opt(it)
                        if (child is org.json.JSONObject || child is org.json.JSONArray) {
                            structuredPure(child, depth + 1)
                        } else benignValue(child, depth + 1)
                    }
                is org.json.JSONObject -> {
                    val v = canonMap(v)
                    val codeKeysPure = setOf(
                        "code", "error_code", "errorCode", "err_code", "ret_code",
                        "retcode", "errno", "status_code", "statusCode", "http_status",
                        "http_code", "status", "state", "result_code", "resultCode",
                        "biz_code", "sub_code", "return_code", "resp_code",
                        "response_code",
                    )
                    val typeKeysPure = setOf("type", "errorType", "error_type", "error_kind", "errorKind")
                    val errorishPure = setOf(
                        "error", "errors", "cause", "err", "exception", "error_info",
                        "errorInfo", "error_detail", "errorDetail", "fault", "failure", "problem",
                    )
                    val wrapperPure = setOf(
                        "data", "result", "payload", "response", "body", "details",
                        "credits", "freeQuota", "free_quota", "meta", "items", "list",
                        "value", "records", "info", "extra", "nested", "inner",
                    )
                    val keys = v.keys()
                    var ok = true
                    while (keys.hasNext() && ok) {
                        val k = keys.next()
                        val child = v.opt(k)
                        ok = when {
                            k in codeKeysPure ->
                                if (child is org.json.JSONObject || child is org.json.JSONArray) {
                                    structuredPure(child, depth + 1)
                                } else benignValue(child, depth + 1)
                            k in typeKeysPure -> typePure(child, depth + 1)
                            k == "success" || k == "ok" -> successBenignPure(child, depth + 1)
                            k in errorishPure -> when (child) {
                                true -> false
                                false, null, org.json.JSONObject.NULL -> true
                                is org.json.JSONObject, is org.json.JSONArray ->
                                    structuredPure(child, depth + 1) &&
                                        !messageErrPure(child, depth + 1)
                                else -> benignValue(child, depth + 1)
                            }
                            k in wrapperPure ->
                                if (child is org.json.JSONObject || child is org.json.JSONArray) {
                                    structuredPure(child, depth + 1)
                                } else benignValue(child, depth + 1)
                            k == "kind" || k == "category" -> typePure(child, depth + 1)
                            else -> true
                        }
                    }
                    ok
                }
                else -> benignValue(v, depth)
            }
        }
        fun hintOf(root: Any?): String {
            val parts = mutableListOf<String>(); var has = false; var errorEvents = 0
            fun mark(part: String? = null) {
                has = true; errorEvents++
                // parts 封顶:预算耗尽后逐项 mark 不无界累积。
                if (!part.isNullOrEmpty() && parts.size < 64) parts.add(part)
            }
            // error:false(bool)本身不标错但触发同级扫描;字符串
            // "false" 非良性(与 Dart errBenign 同表,不含 false)。
            val errBenign = setOf("", "ok", "success", "none", "null", "true", "0", "1", "200", "201", "202", "204", "loading", "ack", "acknowledged")
            val msgKeys = setOf("message", "detail", "reason", "name", "msg")
            val typeKeys = setOf("type", "errorType", "error_type", "error_kind", "errorKind")
            val wrapperKeys = listOf("error", "errors", "data", "result", "payload", "response", "body", "detail", "details", "cause", "credits", "freeQuota", "free_quota", "err", "exception", "error_info", "errorInfo", "error_detail", "errorDetail", "fault", "failure", "problem", "meta", "items", "list", "value", "records", "info", "extra", "nested", "inner")
            val errorishKeys = setOf("error", "errors", "cause", "err", "exception", "error_info", "errorInfo", "error_detail", "errorDetail", "fault", "failure", "problem")
            val codeKeys = listOf("code", "error_code", "errorCode", "err_code", "ret_code", "retcode", "errno", "status_code", "statusCode", "http_status", "http_code", "status", "state", "result_code", "resultCode", "biz_code", "sub_code", "return_code", "resp_code", "response_code", "errmsg", "error_message", "errorMessage", "error_description", "error_msg", "errorMsg", "err_msg", "errMsg")
            // 重编码/标量提示函数变量预声明:typeErr/add 前引
            // 调用,定义在 add 之后赋值。
            var reencodedHint: (Any?) -> String? = { null }
            var scalarHintFn: (Any?) -> String? = { null }
            var decodedTokenHint: (String) -> String? = { null }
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
                    val x = canonMap(x)
                    if (x.length() == 0) return false
                    return listOf("code", "error_code", "errorCode", "err_code", "errno", "status_code", "statusCode", "result_code", "resultCode", "biz_code", "sub_code", "return_code", "resp_code", "response_code")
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
                if (!spendText(x.toString().take(4096))) return true
                // 重编码 type 按内层判(type:'{"captcha":true}'/
                // base64 令牌),与 Dart typeErr 同表。
                val reTypeErr = reencodedHint(x)
                if (reTypeErr != null) return reTypeErr.isNotEmpty()
                val pctTypeErr = percentDecode(x.toString().trim())
                if (pctTypeErr != null) return typeErr(pctTypeErr, d + 1)
                val raw = foldConfusables(x.toString().trim())
                val dv = raw.toDoubleOrNull()
                if (dv != null) {
                    if (dv != Math.floor(dv)) return true
                    return !benignNumber(dv)
                }
                val t = norm(raw.take(4096)).replace(Regex("[^a-z]+"), " ")
                val toks = t.split(" ").filter { it.isNotEmpty() }.toSet()
                if (negatedResolvedHint(t.trim()) != null) return true
                if (exactResolvedSubjectHint(t.trim()) != null) return false
                return toks.intersect(setOf("error", "fail", "failed", "failure", "rate", "captcha", "banned", "quota", "unauth", "risk", "suspend", "suspended", "forbidden", "expired", "limit", "disabled", "auth", "denied", "waf", "blocked", "challenge", "permission", "verification", "verify", "human", "firewall", "cloudflare", "invalid", "exceeded", "exhausted", "insufficient", "overloaded", "throttle", "throttled", "spam", "abuse", "fraud", "locked", "revoked", "unauthorized", "unauthenticated", "authentication", "maintenance", "unavailable", "timeout", "malformed", "unsolved", "unverified", "incomplete", "unfinished", "unmet", "failing")).isNotEmpty() ||
                    t.contains("rate limit") || t.contains("risk control") ||
                    t.contains("needs auth") || t.contains("login required") ||
                    t.contains("login wall") || t.contains("security check") ||
                    t.contains("invalid token") || t.contains("token expired") ||
                    t.contains("session expired") || t.contains("just moment") ||
                    t.contains("just a moment") || t.contains("cf ray") ||
                    t.contains("ray id") || t.contains("request blocked") ||
                    t.contains("blocked by") || t.contains("attention required") ||
                    t.contains("challenge platform") ||
                    t.contains("web application firewall")
            }
            var successCheck: (Any?, Int) -> Boolean = { _, _ -> false }
            // 重编码标量:字符串内嵌 JSON 对象/数组/引号标量
            // 按内层结构同判(良性已解决不误停、内层验证码/
            // WAF 不绕过);回 ""=已解析良性,null=非重编码。
            // 每层按全文扣预算,嵌套层数受预算封顶不栈溢。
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
                            val reType = reencodedHint(v)
                            if (reType != null) {
                                if (reType.isNotEmpty()) mark(reType)
                                return
                            }
                            if (!typeErr(v, depth)) return
                            // 非整数数值/数字串只判协议,不冒充 429 定类。
                            val dv = (v as? Number)?.toDouble() ?: foldConfusables(percentDecodeLoose(v.toString().trim())).trim().toDoubleOrNull()
                            if (dv != null && dv != Math.floor(dv)) { mark("protocol numeric"); return }
                            add(v, true, depth + 1); return
                        }
                    }
                }
                when (v) {
                    null, org.json.JSONObject.NULL -> {}
                    is org.json.JSONObject -> {
                        // 结构字段分发/siblingErr/message 补收键
                        // 规范化:变体键与 snake 同分发,碰撞双判。
                        val v = canonMap(v)
                        // 同级错误证据使 message/detail 进错误上下文;
                        // error_detail:null 良性不触发(与 Dart 同表)。
                        val siblingErr = errCtx ||
                            errorishKeys.any {
                                v.has(it) && (v.opt(it) == true || !benignValue(v.opt(it), depth))
                            } ||
                            (v.has("success") && !successBenignPure(v.opt("success"), depth)) ||
                            (v.has("ok") && !successBenignPure(v.opt("ok"), depth)) ||
                            listOf("code", "error_code", "errorCode", "err_code", "errno", "status_code", "statusCode", "result_code", "resultCode", "biz_code", "sub_code", "return_code", "resp_code", "response_code")
                                .any { v.has(it) && !benignValue(v.opt(it), depth) } ||
                            typeKeys.any { v.has(it) && typeErr(v.opt(it), depth) }
                        if (!msgOnly &&
                            listOf("error", "errors", "err").any { v.has(it) && v.opt(it) == true }
                        ) {
                            // error:true+验证码 message 判风控,不降协议:
                            // message 原文定类之外加风控标记(与 Dart 同表)。
                            for (k in msgKeys + listOf("errmsg", "error_message", "errorMessage")) {
                                if (!v.has(k)) continue
                                val mv = v.opt(k)
                                if (mv is org.json.JSONObject || mv is org.json.JSONArray) continue
                                if (!spendText((mv?.toString() ?: "").take(4096))) {
                                    mark("protocol budget"); continue
                                }
                                val mt = norm((mv?.toString() ?: "").take(4096))
                                if (mt.contains("captcha") || mt.contains("验证码") ||
                                    mt.contains("人机验证") || mt.contains("滑块") ||
                                    mt.contains("verify") || mt.contains("verification") ||
                                    mt.contains("human") || mt.contains("security check") ||
                                    mt.contains("安全验证")
                                ) mark("risk control captcha")
                            }
                        }
                        if (!msgOnly) {
                            for (k in codeKeys) {
                                if (v.has(k)) add(v.opt(k), true, depth + 1, !errCtx && k in setOf("status", "state", "code", "status_code", "statusCode"))
                            }
                            for (k in typeKeys) if (v.has(k)) add(v.opt(k), true, depth + 1, typeField = true)
                            for (k in listOf("kind", "category")) {
                                if (!v.has(k)) continue
                                val kv = v.opt(k)
                                val kvNum = (kv as? Number)?.toDouble() ?: kv?.toString()?.trim()?.let { foldConfusables(percentDecodeLoose(it)).trim().toDoubleOrNull() }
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
                        // 顶层列表超 512 协议停(与 Dart 同表);
                        // 嵌套大列表逐项预算扫描,末尾验证码不
                        // 被广度帽遮蔽,正常大列表不假停。巨列表
                        // (>64K)协议停且只扫头尾各 512,迭代有界。
                        if (depth == 0 && v.length() > 512) mark("protocol breadth")
                        if (v.length() > 65536) {
                            mark("protocol breadth")
                            for (i in 0 until 512) {
                                add(v.opt(i), errCtx, depth + 1, msgOnly = msgOnly)
                            }
                            for (i in v.length() - 512 until v.length()) {
                                add(v.opt(i), errCtx, depth + 1, msgOnly = msgOnly)
                            }
                        } else {
                            for (i in 0 until v.length()) {
                                add(v.opt(i), errCtx, depth + 1, msgOnly = msgOnly)
                                if (budget < 0) break
                            }
                        }
                    }
                    is Boolean -> if (v && errCtx && !msgOnly) mark()
                    else -> {
                        if (msgOnly && !errCtx) return
                        val reScalar = reencodedHint(v)
                        if (reScalar != null) {
                            if (reScalar.isNotEmpty()) mark(reScalar)
                            return
                        }
                        if (v is String && v.contains('%')) {
                            val pctHint = scalarHintFn(v)
                            if (pctHint != null) {
                                mark(pctHint)
                                return
                            }
                        }
                        val b = if (statusField) benignValue(v, depth)
                            else if (errCtx) (norm(v) in errBenign || (v is Number && benignValue(v, depth)))
                            else benignValue(v, depth)
                        if (!b) {
                            // 非整数数值/数字串(code:429.5)只判协议,
                            // 不经 429 子串冒充限流定类(与 Dart 同表)。
                            val dv = (v as? Number)?.toDouble() ?: foldConfusables(
                                percentDecodeLoose(v.toString().trim().take(64)),
                            ).trim().toDoubleOrNull()
                            mark(
                                when {
                                    budget < 0 -> "protocol budget"
                                    dv != null && dv != Math.floor(dv) -> "protocol numeric"
                                    // percent/全角数字码按明文码定类。
                                    dv != null -> dv.toLong().toString()
                                    else -> norm(v.toString().take(4096))
                                },
                            )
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
                        val v = canonMap(v)
                        if (v.length() == 0) { mark("success empty"); false }
                        else if (successBenignPure(v, depth)) true
                        else {
                            // 内层有错误字段才停:正常上下文收集结构
                            // 字段(status:active 不过停),message 类
                            // 单独收集定类(success:{message:captcha})。
                            val before = errorEvents
                            add(v, false, depth + 1)
                            fun collectMsg(x: Any?, d: Int) {
                                if (d > 12 || !spend()) return
                                when (x) {
                                    is org.json.JSONObject -> {
                                        val x = canonMap(x)
                                        val keys = x.keys()
                                        while (keys.hasNext()) {
                                            val k = keys.next()
                                            val child = x.opt(k)
                                            if (k in successMsgKeys && child != null &&
                                                child != org.json.JSONObject.NULL &&
                                                child !is org.json.JSONObject &&
                                                child !is org.json.JSONArray &&
                                                (!spendText(child.toString().take(4096)) ||
                                                    norm(child.toString().take(4096)) !in successErrBenign)
                                            ) mark(
                                                if (budget < 0) "protocol budget"
                                                else norm(child.toString().take(4096)),
                                            )
                                            else collectMsg(child, d + 1)
                                        }
                                    }
                                    is org.json.JSONArray ->
                                        for (i in 0 until minOf(x.length(), 512)) {
                                            collectMsg(x.opt(i), d + 1)
                                        }
                                    else -> {}
                                }
                            }
                            collectMsg(v, depth + 1)
                            if (errorEvents == before) mark("protocol")
                            false
                        }
                    }
                    else -> {
                        val reSuccess = reencodedHint(v)
                        if (reSuccess != null) {
                            if (reSuccess.isNotEmpty()) mark(reSuccess)
                            reSuccess.isEmpty()
                        } else if (successBenignPure(v, depth)) true
                        else {
                            // 非整数数值不冒充具体码定类;预算耗尽
                            // 标量判协议,不拿残余文本冒充定类。
                            val dv = (v as? Number)?.toDouble() ?: foldConfusables(
                                percentDecodeLoose(v.toString().trim().take(64)),
                            ).trim().toDoubleOrNull()
                            mark(
                                when {
                                    budget < 0 -> "protocol budget"
                                    dv != null && dv != Math.floor(dv) -> "protocol numeric"
                                    dv != null -> dv.toLong().toString()
                                    else -> norm(v.toString().take(4096))
                                },
                            )
                            false
                        }
                    }
                }
            }
            // 未知键递归停号(与 Dart 同表):未知键名含停号词
            // (captcha_required/need_verify/quota_exceeded 等)
            // 且值非良性假值即停;未知键短串标量含 captcha/auth/
            // challenge/waf/risk 强词按该类停;未知键下嵌套结构
            // 字段(success:false/code:429)递归核查。正文类键
            // (text/content 等)豁免,正常回复谈验证码不误停;
            // 已解决类键名(captcha_solved/human_verified)不误杀。
            // 键名/标量按字节扣预算。
            val contentKeys = setOf(
                "text", "content", "answer", "reply", "output", "delta",
                "completion", "summary", "title", "choices",
                "message_text", "response_text",
            )
            // 重编码/标量提示一次性缓存:同一字符串三遍扫描
            // 只解析一次,逐项静默成本不随遍数放大;每回仍扣
            // 预算,条目封顶防巨表。
            val reencodedCache = mutableMapOf<String, String?>()
            val scalarHintCache = mutableMapOf<String, String?>()
            var unknownScalarHintUncachedFn: (String) -> String? = { null }
            fun unknownScalarHint(v: Any?): String? {
                if (v !is String) return null
                if (!spendText(v)) return "protocol budget"
                if (scalarHintCache.containsKey(v)) return scalarHintCache[v]
                val result = unknownScalarHintUncachedFn(v)
                if (scalarHintCache.size < 2048 && v.length <= 262144) {
                    scalarHintCache[v] = result
                }
                return result
            }
            fun unknownScalarHintUncached(v: String): String? {
                // 重编码(JSON 内嵌/引号标量)先按内层判,不被
                // 80 字短串帽放行;列表元素重编码同此路。
                reencodedHint(v)?.let { return it.ifEmpty { null } }
                // B2 percent 迭代解码(不递归):严格变短至多
                // 16 层,超帽仍可解码协议停;深层标量有界。
                var tr = v.trim()
                var overDepth = false
                for (i in 0 until 16) {
                    val d = percentDecode(tr) ?: break
                    if (d.length >= tr.length) break
                    tr = d
                    if (i == 15 && percentOverDepth(tr)) overDepth = true
                }
                if (overDepth) return "protocol"
                if (tr.isEmpty() || tr.length > 80) return null
                val t = foldPunct(norm(tr))
                negatedResolvedHint(t)?.let { return it }
                if (exactResolvedSubjectHint(t) != null) return null
                if (t in setOf(
                        "cloudflare", "cf ray", "ray id", "just moment",
                        "just a moment", "attention required",
                        "challenge platform", "request blocked",
                        "blocked by", "web application firewall", "blocked",
                        "waf", "challenge", "firewall",
                    )
                ) return "security check"
                // 畸形 JSON 形已由 reencodedHint 回退定类/协议停。
                val toks = t.split(" ").filter { it.isNotEmpty() }.toSet()
                return when {
                    "captcha" in toks || t.contains("验证码") ||
                        t.contains("人机验证") || t.contains("滑块验证") ||
                        t.contains("verify you are human") ||
                        t in setOf("need verify", "needs verify",
                            "verification required", "human verification") -> "captcha"
                    t.contains("account disabled") || "banned" in toks ||
                        t.contains("封禁") -> "banned"
                    t.contains("rate limit") || t.contains("too many requests") ||
                        t.contains("限流") -> "rate limit"
                    t == "quota" || t.contains("quota exceeded") ||
                        t.contains("quota exhausted") ||
                        t.contains("quota not done") ||
                        t.contains("quota failed") ||
                        t.contains("quota incomplete") ||
                        t.contains("insufficient quota") -> "quota exceeded"
                    toks.intersect(setOf("challenge", "waf", "firewall")).isNotEmpty() ||
                        t.contains("security check") || t.contains("安全验证") ||
                        t.contains("风控") -> "security check"
                    "risk" in toks || t.contains("risk control") -> "risk control"
                    toks.intersect(
                        setOf("auth", "login", "signin", "unauthorized",
                            "unauthenticated", "forbidden"),
                    ).isNotEmpty() || t.contains("sign in") ||
                        t.contains("session expired") || t.contains("token expired") ||
                        t.contains("login required") || t.contains("needs auth") ||
                        t.contains("未登录") || t.contains("登录失效") -> "login required"
                    else -> null
                }
            }
            unknownScalarHintUncachedFn = { unknownScalarHintUncached(it) }
            // base64/base64url/hex 令牌内层提示(与 Dart
            // _decodedTokenHint 同表):JSON 内层走 reencodedHint,
            // 标量走 unknownScalarHint,良性 ok/done 回 "" 不误停,
            // 其余按 classify 等价词表定类,无停号词回 null。
            decodedTokenHint = { tr ->
                val inner = decodedTokenText(tr)
                if (inner == null) {
                    null
                } else if (inner.startsWith("{") || inner.startsWith("[")) {
                    reencodedHint(inner)
                } else {
                    val scalar = unknownScalarHint(inner)
                    if (scalar != null) {
                        scalar
                    } else {
                        val t = norm(inner)
                        when {
                            t in benign ||
                                (negatedResolvedHint(t) == null &&
                                    exactResolvedSubjectHint(t) != null) -> ""
                            t.contains("account disabled") ||
                                t.contains("banned") ||
                                t.contains("deactivated") ||
                                inner.contains("封禁") -> "banned"
                            t.contains("captcha") ||
                                t.contains("verification failed") ||
                                t.contains("human not verified") ||
                                t.contains("verify you are human") ||
                                t.contains("need verify") ||
                                t.contains("verification required") ||
                                t.contains("human verification") ||
                                inner.contains("验证码") ||
                                inner.contains("人机验证") -> "captcha"
                            t.contains("rate limit") ||
                                t.contains("too many requests") ||
                                inner.contains("限流") -> "rate limit"
                            t.contains("just a moment") ||
                                t.contains("attention required") ||
                                t.contains("request blocked") ||
                                t.contains("security check") ||
                                t.contains("suspended") ||
                                t.contains("risk") ||
                                inner.contains("风控") ||
                                inner.contains("安全验证") -> "risk control"
                            t == "quota" || t.contains("quota exceeded") ||
                                t.contains("insufficient quota") ||
                                t.contains("quota exhausted") ||
                                inner.contains("额度不足") ||
                                inner.contains("额度已用尽") -> "quota exceeded"
                            t.contains("unauthorized") ||
                                t.contains("session expired") ||
                                t.contains("login required") ||
                                t.contains("needs auth") ||
                                t.contains("sign in required") ||
                                t.contains("forbidden") ||
                                inner.contains("未登录") ||
                                inner.contains("登录失效") -> "login required"
                            else -> null
                        }
                    }
                }
            }
            scalarHintFn = { unknownScalarHint(it) }
            // B4 前缀重编码(与 Dart _braceSegmentHint 同表):
            // err={"quota":true}/x{quota:true}/{quota} 提取
            // 首个平衡括号段判定;段良性/无停号词回 null 走
            // 原判(正文示例不误停),畸形含停号词定类停。
            fun braceHint(tr: String): String? {
                val start = tr.indexOfFirst { it == '{' || it == '[' }
                if (start < 0) return null
                val open = tr[start]
                val close = if (open == '{') '}' else ']'
                var depth = 0
                var inStr = false
                var esc = false
                var end = -1
                for (i in start until tr.length) {
                    val c = tr[i]
                    if (inStr) {
                        if (esc) esc = false
                        else if (c == '\\') esc = true
                        else if (c == '"') inStr = false
                        continue
                    }
                    when (c) {
                        '"' -> inStr = true
                        open -> depth++
                        close -> {
                            depth--
                            if (depth == 0) { end = i; break }
                        }
                    }
                }
                val segment = if (end >= 0) {
                    tr.substring(start, end + 1)
                } else {
                    tr.substring(start)
                }
                try {
                    val parsed: Any = if (open == '{') {
                        org.json.JSONObject(segment)
                    } else {
                        org.json.JSONArray(segment)
                    }
                    val h = hintOf(parsed)
                    return h.ifEmpty { null }
                } catch (_: Throwable) {
                }
                val t = foldPunct(norm(segment))
                val toks = t.split(" ").filter { it.isNotEmpty() }.toSet()
                val stopWords = setOf(
                    "quota", "captcha", "auth", "login", "risk", "waf",
                    "blocked", "challenge", "firewall", "banned",
                    "security", "unauthorized", "forbidden", "expired",
                    "denied", "429", "401", "403",
                )
                if (toks.intersect(stopWords).isEmpty() &&
                    !segment.contains("验证码") &&
                    !segment.contains("风控") &&
                    !segment.contains("限流") &&
                    !segment.contains("封禁") &&
                    !segment.contains("未登录")
                ) return null
                return when {
                    "quota" in toks -> "quota exceeded"
                    t.contains("captcha") || segment.contains("验证码") ->
                        "captcha"
                    "429" in toks || t.contains("rate limit") -> "rate limit"
                    weakWafScan(segment) -> "security check"
                    "401" in toks || "403" in toks ||
                        t.contains("unauthorized") ||
                        t.contains("login required") -> "login required"
                    else -> "protocol"
                }
            }
            reencodedHint = { v ->
                if (v !is String) null else {
                    val tr = v.trim()
                    val jsonShape = tr.startsWith("{") || tr.startsWith("[")
                    if (!jsonShape && !tr.startsWith("\"")) {
                        // base64/hex 重编码标量按内层判,不被
                        // 外层形态放行/误停(良性 ok/done 回 "")。
                        if (!spendText(v)) {
                            "protocol budget"
                        } else if (reencodedCache.containsKey(v)) {
                            reencodedCache[v]
                        } else {
                            val token = braceHint(tr) ?: decodedTokenHint(tr)
                            if (reencodedCache.size < 2048 &&
                                v.length <= 262144
                            ) {
                                reencodedCache[v] = token
                            }
                            token
                        }
                    } else if (!spendText(v)) {
                        "protocol budget"
                    } else if (reencodedCache.containsKey(v)) {
                        reencodedCache[v]
                    } else {
                        val result: String? = try {
                            val parsed: Any? = when {
                                tr.startsWith("{") -> org.json.JSONObject(tr)
                                tr.startsWith("[") -> org.json.JSONArray(tr)
                                else -> org.json.JSONTokener(tr).nextValue()
                            }
                            when (parsed) {
                                is org.json.JSONObject, is org.json.JSONArray ->
                                    hintOf(parsed)
                                is String -> {
                                    // 引号数字码('"429"'/全角/percent)
                                    // 按码定类。
                                    val n = foldConfusables(
                                        percentDecodeLoose(parsed.trim()),
                                    ).trim().toDoubleOrNull()
                                    if (n != null && n == Math.floor(n) &&
                                        !benignValue(parsed)
                                    ) {
                                        when (n.toInt()) {
                                            429 -> "rate limit"
                                            401, 403 -> "login required"
                                            else -> "protocol"
                                        }
                                    } else {
                                        reencodedHint(parsed)
                                            ?: unknownScalarHint(parsed) ?: ""
                                    }
                                }
                                is Boolean -> if (parsed) "" else "protocol"
                                is Number -> if (benignValue(parsed)) {
                                    ""
                                } else {
                                    when (parsed.toInt()) {
                                        429 -> "rate limit"
                                        401, 403 -> "login required"
                                        else -> "protocol"
                                    }
                                }
                                else -> ""
                            }
                        } catch (e: Throwable) {
                            // 单引 JSON 换引重试;畸形/长 JSON 形
                            // 解析失败 fail-closed:扫头尾停号词
                            // 定类,无词亦协议停,不被长度帽放行。
                            var singleQuoted: String? = null
                            if (jsonShape && tr.contains('\'')) {
                                try {
                                    singleQuoted = hintOf(
                                        if (tr.startsWith("{")) {
                                            org.json.JSONObject(
                                                tr.replace('\'', '"'),
                                            )
                                        } else {
                                            org.json.JSONArray(
                                                tr.replace('\'', '"'),
                                            )
                                        },
                                    )
                                } catch (_: Throwable) {
                                }
                            }
                            singleQuoted ?: if (!jsonShape) {
                                null // 普通引号文本非重编码
                            } else if (tr.contains(':') || tr.contains('"') ||
                                tr.contains('\'') || tr.contains(',') ||
                                // B4 {quota} 无冒号含停号词同停,
                                // {example} 无词放行(与 Dart 同表)。
                                Regex("(quota|captcha|429|401|403|auth|login|risk|waf|blocked|challenge|firewall|banned|security|unauthorized|forbidden)")
                                    .containsMatchIn(foldPunct(norm(tr))) ||
                                tr.contains("验证码") || tr.contains("风控") ||
                                tr.contains("限流") || tr.contains("封禁")
                            ) {
                                val scan = if (tr.length > 8192) {
                                    tr.take(4096) + " " + tr.takeLast(4096)
                                } else {
                                    tr
                                }
                                val t = norm(scan, Int.MAX_VALUE)
                                when {
                                    t.contains("captcha") ||
                                        t.contains("unsolved") ||
                                        t.contains("验证码") -> "captcha"
                                    t.contains("account disabled") ||
                                        t.contains("banned") ||
                                        t.contains("封禁") -> "banned"
                                    Regex("(^|[^0-9])429([^0-9]|$)")
                                        .containsMatchIn(t) ||
                                        t.contains("rate limit") ||
                                        t.contains("too many") -> "rate limit"
                                    weakWafScan(scan) -> "security check"
                                    t.contains("quota") -> "quota exceeded"
                                    t.contains("unauthorized") ||
                                        t.contains("session expired") ||
                                        t.contains("login required") ||
                                        t.contains("needs auth") ||
                                        Regex("(^|[^0-9])(401|403)([^0-9]|$)")
                                            .containsMatchIn(t) ->
                                        "login required"
                                    else -> "protocol"
                                }
                            } else {
                                null
                            }
                        }
                        if (reencodedCache.size < 2048 &&
                            v.length <= 262144
                        ) {
                            reencodedCache[v] = result
                        }
                        result
                    }
                }
            }
            // 假值判定(与 Dart unknownKeyHint 同表):percent/
            // 全角/复合形态(%66alse/ｆａｌｓｅ/not_solved 值)
            // 同判假,不因编码形态当真值停/放。
            fun falsyValue(child: Any?): Boolean = when (child) {
                null, org.json.JSONObject.NULL, false -> true
                is Number -> child.toDouble() == 0.0
                is org.json.JSONObject -> child.length() == 0
                is org.json.JSONArray -> child.length() == 0
                else -> norm(percentDecodeLoose(child.toString())) in setOf(
                    "", "false", "0", "0.0", "no", "none", "null", "off",
                )
            }
            fun scanUnknownKeys(key: String, v: Any?, depth: Int, suppressWeakRay: Boolean = false) {
                if (key in contentKeys) return
                // 深层/预算耗尽不静默放行:未知键深嵌列表或
                // 填充耗尽预算后藏验证码,一律协议停。
                if (depth > 12 || !spend()) { mark("protocol depth"); return }
                when (v) {
                    is org.json.JSONObject -> {
                        val v = canonMap(v)
                        // 已解决真值证据收窄假值 ray 过停:同对象或
                        // 祖先有 captcha_solved:true 等精确已解决
                        // 真值时 cf_ray:null 不误停;无证据仍停。
                        var ownResolved = false
                        run {
                            val rk = v.keys()
                            while (rk.hasNext() && !ownResolved) {
                                val k2 = rk.next()
                                if (!spendText(k2)) { mark("protocol budget"); break }
                                val child2 = v.opt(k2)
                                val truthy2 = !falsyValue(child2)
                                val nk2 = norm(k2)
                                ownResolved = truthy2 &&
                                    negatedResolvedHint(nk2) == null &&
                                    exactResolvedSubjectHint(nk2)?.isNotEmpty() == true
                            }
                        }
                        val effSuppressRay = suppressWeakRay || ownResolved
                        val known = codeKeys.toSet() + typeKeys + msgKeys +
                            wrapperKeys.toSet() + errorishKeys +
                            setOf("success", "ok", "kind", "category")
                        val stopWords = listOf(
                            "captcha", "verify you are human", "human verification",
                            "need verify", "needs verify", "verification required",
                            "challenge required", "security check", "rate limit",
                            "quota exceeded", "quota exhausted", "account banned",
                            "account disabled", "risk control", "waf blocked",
                            "request blocked", "needs auth", "auth required",
                            "just a moment", "just moment", "attention required",
                            "web application firewall", "cloudflare challenge",
                            "blocked by",
                            "login required", "session expired", "token expired",
                            "unauthorized", "unauthenticated", "banned",
                            "验证码", "人机验证", "滑块验证",
                            "安全验证", "风控", "封禁", "未登录", "登录失效", "限流",
                        )
                        val keys = v.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            if (!spendText(k)) { mark("protocol budget"); return }
                            val child = v.opt(k)
                            if (k !in known) {
                                val nk = norm(k)
                                val truthy = !falsyValue(child)
                                // WAF 字段本身即证据:cf_ray/ray_id/
                                // challenge_platform 值 null/false 亦停;
                                // 仅同对象/祖先有已解决真值证据时假值
                                // ray 窄复合不误停,ray 有真值仍停。
                                // 否定之否定真值停;精确已解决真值
                                // 良性、假值停(captcha_solved:false);
                                // 后缀 solved/done 不再无条件豁免。
                                val negHint = negatedResolvedHint(nk)
                                val exactSubject = exactResolvedSubjectHint(nk)
                                when {
                                    nk in setOf("cf ray", "ray id", "challenge platform") ->
                                        if (truthy || !effSuppressRay) mark("security check")
                                    negHint != null -> if (truthy) mark(negHint)
                                    exactSubject != null -> {
                                        // 已解决键值本身是否定词
                                        // (captcha_solved:"failed")
                                        // 同假值停,不因真值放行。
                                        val valueNorm = if (child is String) {
                                            norm(percentDecodeLoose(child))
                                        } else ""
                                        val valueNegated = child is String &&
                                            (valueNorm in setOf(
                                                "not", "never", "failed",
                                                "failure", "failing",
                                                "unsolved", "unverified",
                                                "unpassed", "incomplete",
                                                "unfinished", "unmet",
                                            ) ||
                                                negatedResolvedHint(valueNorm) != null ||
                                                valueNorm.split(" ").any {
                                                    it in setOf(
                                                        "not", "never", "failed",
                                                        "unsolved", "unverified",
                                                        "incomplete", "unfinished",
                                                        "unmet",
                                                    )
                                                })
                                        if ((!truthy || valueNegated) &&
                                            exactSubject.isNotEmpty()
                                        ) mark(exactSubject)
                                    }
                                    // 裸键 waf/quota 只认整名
                                    // (quota_remaining 等不误停)。
                                    truthy && (nk == "waf" || nk == "quota" ||
                                        stopWords.any { nk.contains(it) }) ->
                                        mark(
                                            when (nk) {
                                                "waf" -> "security check"
                                                "quota" -> "quota exceeded"
                                                else -> nk
                                            },
                                        )
                                }
                                // 未知键下嵌套结构字段递归核查。
                                if (child is org.json.JSONObject &&
                                    k !in contentKeys
                                ) {
                                    add(child, false, depth + 1)
                                }
                                if (child !is org.json.JSONObject &&
                                    child !is org.json.JSONArray &&
                                    k !in contentKeys
                                ) {
                                    unknownScalarHint(child)?.let { mark(it) }
                                }
                            }
                            scanUnknownKeys(k, child, depth + 1, effSuppressRay)
                        }
                    }
                    is org.json.JSONArray -> {
                        // 顶层/未知键列表超 512 协议停;wrapper
                        // (data/items 等)大列表逐项扫描不假停。
                        // 巨列表(>64K)协议停且只扫头尾各 512。
                        if (v.length() > 512 && key !in wrapperKeys &&
                            key !in contentKeys
                        ) mark("protocol breadth")
                        val indices = if (v.length() > 65536) {
                            mark("protocol breadth")
                            (0 until 512) + (v.length() - 512 until v.length())
                        } else {
                            0 until v.length()
                        }
                        for (i in indices) {
                            if (budget < 0) break
                            val child = v.opt(i)
                            if (child is org.json.JSONObject ||
                                child is org.json.JSONArray
                            ) {
                                scanUnknownKeys(key, child, depth + 1, suppressWeakRay)
                            } else if (key.isNotEmpty() && key !in contentKeys) {
                                unknownScalarHint(child)?.let { mark(it) }
                            }
                        }
                    }
                    else -> {}
                }
            }
            // 顶层嵌套列表重编码:列表裹列表/对象同判,任一层
            // 广度超 512 或深度超 12 协议停,不静默放行。
            fun checkRootList(v: Any?, depth: Int) {
                if (v !is org.json.JSONArray) return
                if (depth > 12 || v.length() > 512 || !spend()) {
                    mark("protocol breadth"); return
                }
                for (i in 0 until v.length()) checkRootList(v.opt(i), depth + 1)
            }
            checkRootList(root, 0)
            add(root, false, 0)
            scanUnknownKeys("", root, 0)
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
        val hint = try {
            when {
                parsed == null -> ""
                parsed == false -> "false"
                else -> hintOf(parsed)
            }
        } catch (_: Throwable) {
            // B2 已解析 JSON 分类异常不吞成放行,协议停。
            "protocol"
        }
        if (status in 200..299) {
            if (parsed == null && trimmed.isEmpty()) return null
            if (parsed != null && hint.isEmpty()) return null
            // 2xx 非 JSON(WAF 挑战页/纯文本错误):强 WAF 与弱
            // WAF(waf 词界/request blocked/blocked by/security
            // check/cloudflare+challenge 等,与 Dart classify
            // 同表)一律落下方全文定类停风控,不只判协议;无
            // 停号词仍 protocol 停,不放行续打。
        }
        // >=300 body 全扫与结构 hint 合并只升不降(预检不掩 body);
        // 2xx 只认结构 hint,正文/提示词回显不扫。
        // 全文定类扫描有界:只扫头 192K+尾 64K(camelCase 同
        // 拆词,requestBlocked/quotaNotDone 裸体同判),超长
        // body 中段词靠结构 hint/状态码停,不无界 CPU 扫描。
        val scanBody = if (status >= 300 || parsed == null) {
            if (body.length <= 262144) body
            else body.take(196608) + " " + body.takeLast(65536)
        } else {
            ""
        }
        // classify 等价入口 percent 多轮先行:%63aptcha/
        // %2563aptcha/HTTP_%34%32%39 与明文同判;整串
        // base64/hex 令牌按内层判,裸墙令牌(ｗａｆ/%77af/
        // d2Fm)归一同判。norm 已含混淆折叠。
        val tokenInner = decodedTokenText(percentDecodeLoose(trimmed))
        val tokenHintText = when {
            tokenInner == null -> ""
            tokenInner.startsWith("{") || tokenInner.startsWith("[") ->
                try {
                    hintOf(
                        if (tokenInner.startsWith("{")) {
                            org.json.JSONObject(tokenInner)
                        } else {
                            org.json.JSONArray(tokenInner)
                        },
                    )
                } catch (_: Throwable) {
                    norm(tokenInner)
                }
            else -> norm(tokenInner)
        }
        val pctScan = percentDecodeLoose(scanBody)
        val low = foldPunct(
            hint + " " + norm(pctScan, Int.MAX_VALUE) +
                " " + tokenHintText +
                // B2 percent 超 16 层协议停,不放行帽外停号词。
                if (percentOverDepth(pctScan.trim())) " protocol" else "",
        )
        val num = Regex("(^|[^0-9])(401|403|426|429)([^0-9]|$)").find(low)?.groupValues?.get(2)?.toIntOrNull()
        val waf = weakWafScan(scanBody) ||
            Regex("(^|[^a-z])waf([^a-z]|$)").containsMatchIn(low) ||
            low.contains("web application firewall") || low.contains("just a moment") || low.contains("just moment") || low.contains("ray id") ||
            low.trim() in setOf("waf", "blocked", "challenge", "firewall", "cloudflare", "cf ray") ||
            low.contains("attention required") || low.contains("challenge platform") ||
            low.contains("cf ray") || low.contains("request blocked") ||
            low.contains("blocked by") || low.contains("security check") ||
            (low.contains("cloudflare") && (low.contains("challenge") || low.contains("blocked") || low.contains("ray id") || low.contains("cf ray") || low.contains("denied")))
        // 与 Dart 同优先级:封号>验证码>429>风控(含 WAF)>额度>auth>协议。
        return when {
            low.contains("account disabled") || low.contains("banned") || low.contains("封禁") || low.contains("deactivated") || low.contains("账号已禁用") || low.contains("账户已停用") -> "PRE_${prefix}_BANNED"
            low.contains("risk control captcha") -> "PRE_${prefix}_RISK_CONTROL"
            low.contains("captcha") || low.contains("verification failed") || low.contains("human not verified") || low.contains("verification not done") || low.contains("challenge unsolved") || low.contains("challenge not solved") || low.contains("verify you are human") || low.contains("need verify") || low.contains("needs verify") || low.contains("verification required") || low.contains("human verification") || low.contains("验证码") || low.contains("人机验证") || low.contains("滑块验证") -> "PRE_${prefix}_CAPTCHA"
            status == 429 || num == 429 || low.contains("rate limit") || low.contains("too many") || low.contains("请求过于频繁") || low.contains("操作频繁") || low.contains("限流") || low.contains("稍后再试") -> "PRE_${prefix}_HTTP_429"
            waf || low.contains("risk") || low.contains("风控") || low.contains("风险控制") || low.contains("安全验证") || low.contains("suspended") || low.contains("异常访问") -> "PRE_${prefix}_RISK_CONTROL"
            low.trim() == "quota" || low.contains("quota not done") || low.contains("quota failed") || low.contains("quota incomplete") || low.contains("quota not met") || low.contains("quota exceeded") || low.contains("insufficient quota") || low.contains("quota exhausted") || low.contains("额度不足") || low.contains("用量已达上限") || low.contains("额度已用尽") -> "PRE_${prefix}_QUOTA_EXCEEDED"
            status == 401 || status == 403 || status in 300..399 || num == 401 || num == 403 || low.contains("unauthenticated") || low.contains("permission denied") || low.contains("access denied") || Regex("(^|[^a-z])(denied|expired)([^a-z]|$)").containsMatchIn(low) || low.contains("unauthorized") || low.contains("session expired") || low.contains("needs auth") || low.contains("needs login") || low.contains("login required") || low.contains("auth not verified") || low.contains("login not verified") || low.contains("login wall") || low.contains("sign in required") || low.contains("not authenticated") || low.contains("authentication required") || low.contains("token expired") || low.contains("session invalid") || low.contains("invalid session") || low.contains("invalid token") || low.contains("forbidden") || low.contains("710012001") || low.contains("710012002") || low.contains("登录失效") || low.contains("登录已过期") || low.contains("未登录") || low.contains("身份验证失败") || low.contains("请先登录") || low.contains("需要登录") -> when(prefix){"QUOTA"->"QUOTA_NEEDS_AUTH";"MUSE"->"MUSE_NEEDS_AUTH";"XIAODOU"->"XIAODOU_NEEDS_AUTH";else->"CUE_NEEDS_AUTH"}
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
        conn.setRequestProperty("User-Agent", if (!userAgent.isNullOrEmpty()) userAgent else "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36")
        conn.setRequestProperty("sec-ch-ua", "\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"")
        conn.setRequestProperty("sec-ch-ua-mobile", "?0")
        conn.setRequestProperty("sec-ch-ua-platform", "\"macOS\"")
        connectHttps(conn)
        requireGate() // TOCTOU:connect 后 write 前复查
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = readCapped(stream, 1024 * 1024)
        conn.disconnect()
        return status to text
    }

    private fun museWafLike(body: String): Boolean {
        val low = body.take(262144).trimStart().lowercase()
            .replace(Regex("[_\\-]+"), " ")
        return low.startsWith("<") || low.contains("cloudflare") || low.contains("captcha") ||
            low.contains("just a moment") || low.contains("just moment") ||
            low.contains("attention required") || low.contains("access denied") ||
            low.contains("request blocked") || low.contains("blocked by") ||
            low.contains("security check") || low.contains("cf ray") ||
            low.contains("ray id") || low.contains("challenge platform") ||
            low.contains("web application firewall") ||
            Regex("(^|[^a-z])waf([^a-z]|$)").containsMatchIn(low)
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
    private class MuseWs(host: String, pathQuery: String, private val gateCheck: () -> Unit, port: Int = 443) {
        private val socket: javax.net.ssl.SSLSocket
        private val input: java.io.BufferedInputStream
        private val output: java.io.OutputStream
        private val random = java.security.SecureRandom()
        @Volatile private var timeoutMs = 30000
        private var pendingBinary: java.io.ByteArrayOutputStream? = null

        init {
            gateCheck() // 构造第一行查门:关门不连、不发 token
            socket = AccountProfilePlugin.verifiedTlsSocket(host, gateCheck, port)
            input = java.io.BufferedInputStream(socket.inputStream)
            output = socket.outputStream
            val key = Base64.encodeToString(ByteArray(16).also { random.nextBytes(it) }, Base64.NO_WRAP)
            val hostHeader = if (port == 443) host else "$host:$port"
            val req = "GET $pathQuery HTTP/1.1\r\nHost: $hostHeader\r\nUpgrade: websocket\r\n" +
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
                if (authStatus !in 200..299) throw IllegalStateException("PRE_MUSE_AUTH_HTTP_$authStatus")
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
                var lastLeaseHttp = 0
                val deadline = System.currentTimeMillis() + 50_000
                var round = 0
                while (round < 14 && vmId.isEmpty()) {
                    val rem = deadline - System.currentTimeMillis()
                    if (rem < 2000) break
                    if (round % 3 == 0) {
                        // 上游 wake 结果完全忽略(400 常见),只作唤醒信号;
                        // 仅门关闭须透传停轮,其余吞掉续 lease。
                        try {
                            musePost(cookie, "/api/hatch/vm/wake", "{\"retry_count\":$round}", minOf(4000, rem.toInt()), userAgent)
                        } catch (e: Exception) {
                            if ((e.message ?: "").contains("GATE_CLOSED")) throw e
                        }
                    }
                    for (vmType in listOf("standard", "hatch_vm")) {
                        val stepRem = deadline - System.currentTimeMillis()
                        if (stepRem < 2000) break
                        val (st, body) = try {
                            musePost(cookie, "/api/hatch/lease-vm", "{\"vmType\":\"$vmType\"}", minOf(15000, stepRem.toInt()), userAgent)
                        } catch (e: Exception) { throw e }
                        if (st == 401 || st == 403) {
                            structuredStop(st, body, "MUSE")?.let { throw IllegalStateException(it) }
                            throw IllegalStateException("MUSE_NEEDS_AUTH")
                        }
                        // 上游 lease 非成功续试另一 vmType/下一轮,不一票否决;
                        // 记最后状态,全轮失败错误带阶段。
                        if (st !in 200..299) { lastLeaseHttp = st; continue }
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
                            else -> if (lastLeaseHttp != 0) "PRE_MUSE_LEASE_HTTP_$lastLeaseHttp" else "PRE_LEASE_FAILED"
                        },
                    )
                }

                // 3) token + noise-notary-token(delegation.=CVM)
                val tokenBody = org.json.JSONObject().put("vmAddress", gatewayUrl).put("vmName", vmName).toString()
                val (tokStatus, tokBody) = musePost(cookie, "/api/hatch/token", tokenBody, 30000, userAgent)
                structuredStop(tokStatus, tokBody, "MUSE")?.let {
                    throw IllegalStateException(if (it == "MUSE_NEEDS_AUTH" && museWafLike(tokBody)) "PRE_RISK_WAF" else it)
                }
                if (tokStatus !in 200..299) throw IllegalStateException("PRE_MUSE_TOKEN_HTTP_$tokStatus")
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
                        if (ns in 200..299) {
                            val nv = org.json.JSONObject(nb)
                            notaryToken = nv.optString("notaryToken").ifEmpty { nv.optString("notary_token") }
                                .ifEmpty { null }
                        }
                    } catch (e: Exception) {
                        if ((e.message ?: "").contains("GATE_CLOSED")) throw e
                        // 上游 notary 失败忽略,无 token 继续握手
                    }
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
                // 原项目 resolve_noise_ws_url 保留网关端口
                // (如 gw2.metaaivm.com:8443),写死 443 会 TLS 握手失败。
                val gwPort = try {
                    URI(if (gatewayUrl.contains("://")) gatewayUrl else "wss://$gatewayUrl").port
                } catch (e: Exception) { -1 }
                val port = if (host == gwHost && gwPort in 1..65535) gwPort else 443
                val query = StringBuilder("/v1/noise?vm_id=").append(URLEncoder.encode(vmId, "UTF-8"))
                    .append("&auth_token=").append(URLEncoder.encode(authToken, "UTF-8"))
                if (notaryToken != null) {
                    query.append("&notary_token=").append(URLEncoder.encode(notaryToken, "UTF-8"))
                }
                query.append("&app_id=hatch-web&request_id=").append(java.util.UUID.randomUUID())
                // 原项目 3 次尝试:首试 lease 网关,失败回退默认网关
                // hatch.metaaivm.com 重连(提交前,未提交不重发风险)。
                val conn = try {
                    MuseWs(host, query.toString(), { requireGate(submitted.get()) }, port)
                } catch (e: Exception) {
                    if ((e.message ?: "").contains("GATE_CLOSED") || host == "hatch.metaaivm.com") throw e
                    MuseWs("hatch.metaaivm.com", query.toString(), { requireGate(submitted.get()) }, 443)
                }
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
                        // B7 原生信号与 Dart 对齐:事件名 sentinel/
                        // egress/waiting_approval,顶层与 payload/
                        // data 内 requires_approval/waiting_approval/
                        // sentinel/egress 键,status 待审批值均触发
                        // GET 核实(只核实上报,永不决策)。
                        fun approvalKeyIn(obj: org.json.JSONObject?): Boolean {
                            if (obj == null) return false
                            val keys = listOf(
                                "approval", "approvals", "pending_approval",
                                "pending_approvals", "approval_id", "approvalId",
                                "requires_approval", "approval_required",
                                "needs_approval", "waiting_approval",
                                "awaiting_approval", "approval_pending",
                                "sentinel", "sentinel_pending", "egress",
                                "egress_approval", "approval_egress",
                                "needs_review", "requires_action",
                            )
                            if (keys.any { obj.has(it) }) return true
                            val st = (obj.optString("status")
                                .ifEmpty { obj.optString("state") }).lowercase()
                            return st.contains("approval") ||
                                st.contains("sentinel")
                        }
                        val approvalSignal = evName.contains("approval") || evName.contains("permission") ||
                            evName.contains("review") || evName.contains("requires_action") ||
                            evName.contains("needs_review") || evName.contains("sentinel") ||
                            evName.contains("egress") ||
                            approvalKeyIn(lineObj) ||
                            approvalKeyIn(lineObj?.optJSONObject("payload")) ||
                            approvalKeyIn(lineObj?.optJSONObject("data")) ||
                            approvalKeyIn(lineObj?.optJSONObject("delta")) ||
                            approvalKeyIn(lineObj?.optJSONObject("result"))
                        if (lines.size >= 10000) { // B7/B8 长流帽与帧帽同量级,legit 超 2000 不砖
                            if (lines.lastOrNull() != "{\"event\":\"approval.malformed_overflow\"}") {
                                lines.add("{\"event\":\"approval.malformed_overflow\"}")
                            }
                            if (!approvalSignal) continue
                        } else {
                            lines.add(line)
                        }
                        // B7 一次性改可重臂:上次核实完成后新信号
                        // 再 GET,不漏后到待审批。
                        if ((!approvalRequested || approvalComplete) &&
                            submitted.get() && approvalSignal
                        ) {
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
                                is Number -> v.toDouble().takeIf { it.isFinite() }?.let { return it }
                                is String -> v.trim().replace(",", "").toDoubleOrNull()
                                    ?.takeIf { it.isFinite() }?.let { return it }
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
        // 预注册失败条件墓碑:Dart 已登记 dom scope,原生在登记前
        // 拒绝且无活面时记墓碑结算 Dart track;同 base 有活面时
        // markDestroyedBase 自行拒绝记墓碑,不掩盖活面。
        fun markDomDestroyedBase() {
            WebViewScopeRegistry.markDestroyedBase(
                "dom",
                call.argument<String>("channel") ?: "",
                call.argument<String>("accountId") ?: "",
                call.argument<String>("profileId") ?: "",
                (call.argument<Number>("gateEpoch"))?.toLong() ?: -1L,
                originOf(call.argument<String>("loginUrl")),
            )
        }
        if (!supported) {
            markDomDestroyedBase()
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
            markDomDestroyedBase()
            result.error("PRE_DOM_REQUEST_REJECTED", null, null); return
        }
        val profileId = bound.first
        // gate ctx 捕获为 val 闭包传入跨线程回调(shouldIntercept
        // 在 IO 线程,ThreadLocal 在彼为空会全拦);custom 带 origin。
        val gate = setGateCtx(call, bound.second.channel, originOf(loginUrl))
        try {
            requireGate(false, gate)
        } catch (e: Exception) {
            markDomDestroyedBase()
            result.error("PRE_GATE_CLOSED", bound.second.channel, null); return
        }
        // DOM 发送前精确 cookie 复核:profile 内会话 cookie 须精确名。
        try {
            val profile = androidx.webkit.ProfileStore.getInstance().getProfile(profileId)
            val cookie = profile?.cookieManager?.getCookie(loginUrl)
            if (cookie.isNullOrEmpty() || !hasSessionCookie(bound.second.channel, cookie)) {
                markDomDestroyedBase()
                result.error("DOM_NEEDS_AUTH", null, null); return
            }
        } catch (e: Exception) {
            markDomDestroyedBase()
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
            var swUninstalled = false
            var swInstallFailed = false
            // 销毁可重试:SW 卸载/WebView 销毁任一步失败保留句柄
            // 与登记,不 unregister 丢弃;结果回调只发一次,后续
            // destroyMatching 重入只重试 teardown 并关活连接。
            fun teardownDom(): Boolean {
                var ok = true
                if (!swUninstalled) {
                    try {
                        if (swInstallFailed) {
                            // SW 安装失败保留全拦客户端:清理确认
                            // 前不算卸载,不记墓碑假结算。
                            if (!ServiceWorkerGuard.clearFailedInstall()) {
                                ok = false
                            } else {
                                swInstallFailed = false
                                swUninstalled = true
                            }
                        } else {
                            uninstallSw?.invoke()
                            swUninstalled = true
                            uninstallSw = null
                        }
                    } catch (_: Exception) { ok = false }
                }
                if (!domDestroyed.get()) {
                    try {
                        wv.evaluateJavascript(
                            "try{window.__dshCloseLive&&window.__dshCloseLive()}catch(e){}",
                            null,
                        )
                    } catch (_: Exception) { }
                    try {
                        wv.stopLoading(); wv.destroy(); domDestroyed.set(true)
                    } catch (_: Exception) { ok = false }
                }
                if (ok && domDestroyed.get()) {
                    if (scopeKey != null) {
                        WebViewScopeRegistry.markDestroyed(scopeKey, originOf(loginUrl))
                    } else {
                        // 登记前失败且 teardown 确认:条件墓碑结算。
                        markDomDestroyedBase()
                    }
                }
                return ok && domDestroyed.get()
            }
            // teardown 交接重试:finish 后 SW/WebView 销毁未
            // 确认周期重试,不只靠 Dart destroyMatching 再次
            // 调用(无 watchdog 孤儿永久待结算)。退避 1s→30s
            // + 总时长帽 10min(A3):帽后停重试但保留登记/
            // pending 不假结算(destroyMatching 仍 false),
            // 人工重试(finish 重入)重置窗口。排程先
            // removeCallbacks 去重,不叠双发。
            var teardownRetryDelayMs = 1000L
            var teardownRetryDeadlineMs = 0L
            var teardownCapExhausted = false
            lateinit var teardownRetry: Runnable
            fun scheduleTeardownRetry(manual: Boolean) {
                if (teardownCapExhausted && manual) {
                    teardownCapExhausted = false
                    teardownRetryDelayMs = 1000L
                    teardownRetryDeadlineMs = 0L
                }
                val now = System.currentTimeMillis()
                if (teardownRetryDeadlineMs == 0L) {
                    teardownRetryDeadlineMs = now + 600_000L
                }
                val remaining = teardownRetryDeadlineMs - now
                if (remaining <= 0L) {
                    teardownCapExhausted = true
                    return
                }
                handler.removeCallbacks(teardownRetry)
                handler.postDelayed(
                    teardownRetry,
                    minOf(teardownRetryDelayMs, remaining),
                )
                teardownRetryDelayMs = minOf(teardownRetryDelayMs * 2, 30_000L)
            }
            teardownRetry = object : Runnable {
                override fun run() {
                    if (!teardownDom()) scheduleTeardownRetry(manual = false)
                }
            }
            fun finish(value: String?, error: String?): Boolean {
                val first = done.compareAndSet(false, true)
                val ok = teardownDom()
                if (!ok) scheduleTeardownRetry(manual = true)
                if (first) {
                    if (error != null) {
                        result.error(error, error, domPartial.take(20000))
                    } else if (!ok) {
                        // 成功文本但 teardown 未确认:按已提交未知
                        // 抛错带部分文本,登记保留可重试,不冒充干净。
                        result.error(
                            "POST_DOM_DESTROY_UNCONFIRMED",
                            "POST_DOM_DESTROY_UNCONFIRMED",
                            (value ?: domPartial).take(20000),
                        )
                    } else {
                        result.success(value ?: "")
                    }
                }
                return ok
            }
            // 登记先于 profile 绑定/守卫安装:任一步失败 teardown
            // 失败都有登记可重试,不留无条活面;旧面未确认/待结算
            // 时 register 拒绝,本面 teardown 后条件墓碑结算。
            try {
                scopeKey = WebViewScopeRegistry.register(
                    WebViewScopeRegistry.Entry(
                        "dom", bound.second.channel,
                        call.argument<String>("accountId") ?: "", profileId, gate.epoch,
                        origin = originOf(loginUrl),
                    ) {
                        finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED")
                    },
                )
            } catch (e: Exception) {
                // 注册被拒且 teardown 失败:孤儿面保留句柄登记,
                // destroyMatching 可重试真销毁,不留无条活面与
                // 待结算永久死锁;teardown 成功已条件墓碑结算。
                if (!finish(null, "PRE_DOM_DESTROY_UNCONFIRMED")) {
                    scopeKey = WebViewScopeRegistry.registerOrphan(
                        WebViewScopeRegistry.Entry(
                            "dom", bound.second.channel,
                            call.argument<String>("accountId") ?: "",
                            profileId, gate.epoch,
                            origin = originOf(loginUrl),
                        ) {
                            finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED")
                        },
                    )
                }
                return@post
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
            fun allowed(url: String?, isMainFrame: Boolean = false): Boolean {
                // data/blob/about:主帧只放 about:blank(data/blob
                // 文档帧 fail-closed),子资源 data/blob 放行
                // (iframe data/blob 由 JS 守卫+CSP frame-src 拦)。
                // custom 只认 opt-in 精确 origin,验证码/IdP 不扩大
                // DOM 面;其余渠道认证域+子域 443。
                val scheme = try { URI(url ?: "").scheme?.lowercase() } catch (e: Exception) { null }
                if (scheme == "about") return url == "about:blank"
                if (scheme == "data" || scheme == "blob") return !isMainFrame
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
            try {
                uninstallSw = ServiceWorkerGuard.install { url, isMainFrame ->
                    try {
                        requireGate(submitted.get(), gate); allowed(url, isMainFrame)
                    } catch (e: Exception) { false }
                }
            } catch (e: Exception) {
                swInstallFailed = true
                finish(null, "PRE_DOM_GUARD_UNSUPPORTED"); return@post
            }
            wv.webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    // 主帧/子帧(iframe)导航同受门+白名单。
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) { return true }
                    return !allowed(request.url.toString(), request.isForMainFrame)
                }
                override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) {
                        view.stopLoading()
                        finish(null, if (submitted.get()) "POST_GATE_CLOSED" else "PRE_GATE_CLOSED")
                        return
                    }
                    if (!allowed(url, true)) { view.stopLoading(); return }
                    view.evaluateJavascript(guardJs, null)
                }
                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): android.webkit.WebResourceResponse? {
                    // 页面自发流量同受门+主机白名单:关门/异主机一律拦截。
                    try { requireGate(submitted.get(), gate) } catch (e: Exception) {
                        return android.webkit.WebResourceResponse("text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)))
                    }
                    if (!allowed(request.url.toString(), request.isForMainFrame)) {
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
                    if(size==='0px'||size==='0%'||size==='0px 0px'||size==='0% 0%'||
                        size==='0'||size==='0 0')return true;
                    // mask 定位远离元素且不重复:遮罩图不在元素上=全透明。
                    var pos=((st.maskPosition||st.webkitMaskPosition||'')+'').toLowerCase();
                    var rep2=((st.maskRepeat||st.webkitMaskRepeat||'')+'').toLowerCase();
                    if(pos&&rep2.indexOf('no-repeat')>=0){
                      var pv=pos.match(/-?[0-9.]+px/g);
                      if(pv&&pv.some(function(x){return Math.abs(parseFloat(x))>=10000;}))return true;
                    }
                    if(img.indexOf('gradient')<0)return false;
                    var stops=img.match(/transparent|rgba?\([^)]+\)|hsla?\([^)]+\)|#[0-9a-f]{3,8}/g);
                    if(!stops||!stops.length)return false;
                    for(var i=0;i<stops.length;i++){
                      var s=stops[i];
                      if(s==='transparent')continue;
                      if(s.indexOf('rgb')===0||s.indexOf('hsl')===0){
                        // 现代斜杠 alpha:rgb(0 0 0/0)、hsl(0 0% 0%/0%)。
                        var sl=s.match(/\/\s*([0-9.]+)(%?)\)/);
                        if(sl){var av=parseFloat(sl[1]);if(sl[2]==='%')av/=100;if(av===0)continue;return false;}
                        if(alphaOf(s)===0)continue;return false;
                      }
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
                    var cm2=clip.match(/circle\(\s*([0-9.]+)(px|%)/);
                    if(cm2&&parseFloat(cm2[1])<=(cm2[2]==='%'?1:2))return true;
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
                  // clip/clip-path 几何包围盒:与元素矩形求交集判
                  // 实质可见面积,inset/polygon/circle/ellipse/
                  // rect/xywh/legacy clip 全覆盖;无法解析的
                  // clip-path(path/url/calc/var 等)回 'unknown'
                  // fail-closed,不被小裁剪绕过判 shown。
                  function clipCoord(tok,dim,origin){
                    tok=String(tok||'').trim().toLowerCase();
                    if(tok==='left'||tok==='top')return origin;
                    if(tok==='right'||tok==='bottom')return origin+dim;
                    if(tok==='center')return origin+dim/2;
                    var v=parseFloat(tok);
                    if(isNaN(v))return null;
                    if(tok.indexOf('%')>=0)return origin+v*dim/100;
                    return origin+v;
                  }
                  function clipLen(tok,dim){
                    tok=String(tok||'').trim().toLowerCase();
                    var v=parseFloat(tok);
                    if(isNaN(v))return null;
                    return tok.indexOf('%')>=0?v*dim/100:v;
                  }
                  function clipRect(st,nr){
                    var clip=((st.clipPath||st.webkitClipPath||'')+'').trim().toLowerCase();
                    var legacy=((st.clip||'')+'').trim().toLowerCase();
                    var out=null;
                    function merge(r){
                      if(!r)return;
                      out=out?{left:Math.max(out.left,r.left),right:Math.min(out.right,r.right),
                        top:Math.max(out.top,r.top),bottom:Math.min(out.bottom,r.bottom)}:r;
                    }
                    if(clip&&clip!=='none'){
                      if(['border-box','padding-box','content-box','margin-box','fill-box','stroke-box','view-box'].indexOf(clip)>=0){
                        merge({left:nr.left,right:nr.right,top:nr.top,bottom:nr.bottom});
                      }else if(clip.indexOf('inset(')===0){
                        var im=clip.match(/inset\(\s*([^)]+)\)/);
                        if(!im)return 'unknown';
                        var toks=im[1].replace(/\s+round[\s\S]*/,'').trim().split(/\s+/);
                        var t=clipLen(toks[0],nr.height);
                        var rt=clipLen(toks.length>1?toks[1]:toks[0],nr.width);
                        var b=clipLen(toks.length>2?toks[2]:toks[0],nr.height);
                        var l=clipLen(toks.length>3?toks[3]:(toks.length>1?toks[1]:toks[0]),nr.width);
                        if(t===null||rt===null||b===null||l===null)return 'unknown';
                        merge({left:nr.left+l,right:nr.right-rt,top:nr.top+t,bottom:nr.bottom-b});
                      }else if(clip.indexOf('polygon(')===0){
                        var pm=clip.match(/polygon\(([^)]+)\)/);
                        if(!pm)return 'unknown';
                        var pts=pm[1].replace(/^(evenodd|nonzero)\s*,/,'').split(',');
                        var xs=[],ys=[];
                        for(var i=0;i<pts.length;i++){
                          var xy=pts[i].trim().split(/\s+/);
                          if(xy.length<2)return 'unknown';
                          var x=clipCoord(xy[0],nr.width,nr.left);
                          var y=clipCoord(xy[1],nr.height,nr.top);
                          if(x===null||y===null)return 'unknown';
                          xs.push(x);ys.push(y);
                        }
                        if(!xs.length)return 'unknown';
                        // 多边形遮挡:包围盒会高估凹/细长多边形,
                        // 鞋带面积占元素面积 <5% 视为实质全裁。
                        var area2=0;
                        for(var pi=0;pi<xs.length;pi++){
                          var pj=(pi+1)%xs.length;
                          area2+=xs[pi]*ys[pj]-xs[pj]*ys[pi];
                        }
                        if(Math.abs(area2)/2<nr.width*nr.height*0.05){
                          merge({left:nr.left,right:nr.left,top:nr.top,bottom:nr.top});
                        }else{
                          merge({left:Math.min.apply(null,xs),right:Math.max.apply(null,xs),
                            top:Math.min.apply(null,ys),bottom:Math.max.apply(null,ys)});
                        }
                      }else if(clip.indexOf('circle(')===0){
                        var cm=clip.match(/circle\(\s*([^)]+)\)/);
                        if(!cm)return 'unknown';
                        var cparts=cm[1].split(/\s+at\s+/);
                        var rtok=cparts[0].trim().split(/\s+/)[0];
                        var rad=(rtok==='closest-side'||rtok==='farthest-side')?
                          Math.min(nr.width,nr.height)/2:clipLen(rtok,Math.sqrt(nr.width*nr.width+nr.height*nr.height)/Math.sqrt(2));
                        if(rad===null)return 'unknown';
                        var cx=nr.left+nr.width/2,cy=nr.top+nr.height/2;
                        if(cparts.length>1){
                          var cp=cparts[1].trim().split(/\s+/);
                          cx=clipCoord(cp[0],nr.width,nr.left);
                          cy=clipCoord(cp.length>1?cp[1]:'center',nr.height,nr.top);
                          if(cx===null||cy===null)return 'unknown';
                        }
                        merge({left:cx-rad,right:cx+rad,top:cy-rad,bottom:cy+rad});
                      }else if(clip.indexOf('ellipse(')===0){
                        var em=clip.match(/ellipse\(\s*([^)]+)\)/);
                        if(!em)return 'unknown';
                        var eparts=em[1].split(/\s+at\s+/);
                        var etoks=eparts[0].trim().split(/\s+/);
                        var rx=clipLen(etoks[0],nr.width);
                        var ry=clipLen(etoks.length>1?etoks[1]:etoks[0],nr.height);
                        if(rx===null||ry===null)return 'unknown';
                        var ex=nr.left+nr.width/2,ey=nr.top+nr.height/2;
                        if(eparts.length>1){
                          var ep=eparts[1].trim().split(/\s+/);
                          ex=clipCoord(ep[0],nr.width,nr.left);
                          ey=clipCoord(ep.length>1?ep[1]:'center',nr.height,nr.top);
                          if(ex===null||ey===null)return 'unknown';
                        }
                        merge({left:ex-rx,right:ex+rx,top:ey-ry,bottom:ey+ry});
                      }else if(clip.indexOf('rect(')===0){
                        var rm=clip.match(/rect\(\s*([^)]+)\)/);
                        if(!rm)return 'unknown';
                        var rtoks=rm[1].trim().split(/[\s,]+/);
                        if(rtoks.length<4)return 'unknown';
                        var rtop=clipCoord(rtoks[0],nr.height,nr.top);
                        var rright=clipCoord(rtoks[1],nr.width,nr.left);
                        var rbottom=clipCoord(rtoks[2],nr.height,nr.top);
                        var rleft=clipCoord(rtoks[3],nr.width,nr.left);
                        if(rtop===null||rright===null||rbottom===null||rleft===null)return 'unknown';
                        merge({left:rleft,right:rright,top:rtop,bottom:rbottom});
                      }else if(clip.indexOf('xywh(')===0){
                        var xm=clip.match(/xywh\(\s*([^)]+)\)/);
                        if(!xm)return 'unknown';
                        var xtoks=xm[1].replace(/\s+round[\s\S]*/,'').trim().split(/\s+/);
                        if(xtoks.length<4)return 'unknown';
                        var xl=clipCoord(xtoks[0],nr.width,nr.left);
                        var xt=clipCoord(xtoks[1],nr.height,nr.top);
                        var xw=clipLen(xtoks[2],nr.width);
                        var xh=clipLen(xtoks[3],nr.height);
                        if(xl===null||xt===null||xw===null||xh===null)return 'unknown';
                        merge({left:xl,right:xl+xw,top:xt,bottom:xt+xh});
                      }else{
                        return 'unknown';
                      }
                    }
                    if(legacy&&legacy!=='auto'&&legacy!=='none'){
                      var lm=legacy.match(/rect\(\s*([^)]+)\)/);
                      if(!lm)return 'unknown';
                      var ltoks=lm[1].trim().split(/[\s,]+/);
                      if(ltoks.length<4)return 'unknown';
                      function legacyCoord(tok,dim,origin,edge){
                        if(tok==='auto')return edge;
                        return clipCoord(tok,dim,origin);
                      }
                      var ltop=legacyCoord(ltoks[0],nr.height,nr.top,nr.top);
                      var lright=legacyCoord(ltoks[1],nr.width,nr.left,nr.right);
                      var lbottom=legacyCoord(ltoks[2],nr.height,nr.top,nr.bottom);
                      var lleft=legacyCoord(ltoks[3],nr.width,nr.left,nr.left);
                      if(ltop===null||lright===null||lbottom===null||lleft===null)return 'unknown';
                      merge({left:lleft,right:lright,top:ltop,bottom:lbottom});
                    }
                    return out;
                  }

                  // 遮挡采样辅助:透明遮罩(opacity/背景 alpha 近 0
                  // 且无文字/边框/阴影/背景图)不算遮挡;pointer-events
                  // none 的不透明覆盖层 elementFromPoint 命中不到,
                  // 另扫候选覆盖层(每探针缓存一次)判视觉遮挡。
                  var __coverCache=(typeof WeakMap!=='undefined')?new WeakMap():null;
                  function visuallyOpaque(el){
                    try{
                      var win=(el.ownerDocument&&el.ownerDocument.defaultView)||window;
                      var st=win.getComputedStyle(el);
                      if(st.display==='none'||st.visibility!=='visible')return false;
                      var op=parseFloat(st.opacity||'1');
                      if(!isNaN(op)&&op<=0.1)return false;
                      var filt=((st.filter||'')+'').toLowerCase();
                      var fm=filt.match(/opacity\(\s*([0-9.]+)(%?)\)/);
                      if(fm){var fv=parseFloat(fm[1]);if(fm[2]==='%')fv/=100;if(fv<=0.1)return false;}
                      if(maskFullyTransparent(st))return false;
                      var r=el.getBoundingClientRect();
                      if(clipFully(st,{width:r.width,height:r.height}))return false;
                      if(alphaOf(st.backgroundColor)>0.05)return true;
                      if(((st.backgroundImage||'')+'')!=='none'&&st.backgroundImage)return true;
                      if(((st.boxShadow||'')+'')!=='none'&&st.boxShadow)return true;
                      var bw=parseFloat(st.borderTopWidth||'0')+parseFloat(st.borderBottomWidth||'0')+
                        parseFloat(st.borderLeftWidth||'0')+parseFloat(st.borderRightWidth||'0');
                      if(bw>0&&alphaOf(st.borderTopColor)>0.05)return true;
                      var tag=(el.tagName||'').toLowerCase();
                      if(tag==='iframe'||tag==='img'||tag==='canvas'||tag==='video'||tag==='svg')return true;
                      return ((el.innerText||el.textContent||'')+'').trim().length>0;
                    }catch(x){return true;}
                  }
                  function coverCandidates(rootNode){
                    if(__coverCache&&__coverCache.has(rootNode))return __coverCache.get(rootNode);
                    var out=[];
                    try{
                      var all=rootNode.querySelectorAll('*');
                      for(var i=0;i<all.length&&i<3000;i++){
                        var el=all[i];
                        var win=(el.ownerDocument&&el.ownerDocument.defaultView)||window;
                        var st=win.getComputedStyle(el);
                        if(st.pointerEvents!=='none')continue;
                        if(['fixed','absolute','sticky'].indexOf(st.position)<0)continue;
                        var r=el.getBoundingClientRect();
                        if(r.width<4||r.height<4)continue;
                        if(!visuallyOpaque(el))continue;
                        out.push({el:el,left:r.left,right:r.right,top:r.top,bottom:r.bottom,
                          z:parseInt(st.zIndex||'0',10)||0});
                      }
                    }catch(x){}
                    if(__coverCache)__coverCache.set(rootNode,out);
                    return out;
                  }
                  function hitKind(hit,e,chain){
                    if(!hit)return null;
                    if(hit===e)return 'self';
                    try{if(e.contains&&e.contains(hit))return 'self';}catch(x){}
                    for(var i=0;i<chain.length;i++){
                      if(hit===chain[i])return 'self';
                      try{if(chain[i].contains&&chain[i].contains(hit))return 'self';}catch(x){}
                    }
                    try{if(hit.contains&&hit.contains(e))return 'ancestor';}catch(x){}
                    for(var j=0;j<chain.length;j++){
                      try{if(hit.contains&&hit.contains(chain[j]))return 'ancestor';}catch(x){}
                    }
                    return null;
                  }
                  // 遮挡诊断(C5):probe 在 composer/assistant 收集期
                  // armed,记录全遮候选数与最大遮挡采样比(8/9 仍
                  // shown 也留痕),native 达阈产 POST_DOM_OCCLUDED
                  // 而非静默排除拖到通用超时。
                  var __diag={armed:false,occluded:0,maxCoveredPts:0,sampled:0};
                  // 3x3 网格采样:任一点清晰命中本体/后代/shadow host/
                  // frameElement 即未全遮;透明遮罩跳过,不透明遮罩
                  // 在本体之上记遮挡点;clip 元素命中祖先只算裁剪点
                  // 不算清晰。无清晰点且有遮挡点或全裁剪即不 shown。
                  function sampleCovered(rootNode,doc,rect,e,chain,hasClip){
                    var vw=rect.right-rect.left,vh=rect.bottom-rect.top;
                    if(vw<4||vh<4)return false;
                    var fracs=[0.5,0.25,0.75],sawCovered=false,sawClear=false,points=[],coveredCount=0;
                    for(var fi=0;fi<fracs.length;fi++)for(var fj=0;fj<fracs.length;fj++){
                      var px=rect.left+vw*fracs[fi],py=rect.top+vh*fracs[fj];
                      points.push([px,py]);
                      var hits=[];
                      try{
                        if(rootNode.elementsFromPoint)hits=rootNode.elementsFromPoint(px,py)||[];
                        else if(rootNode.elementFromPoint){var h=rootNode.elementFromPoint(px,py);if(h)hits=[h];}
                      }catch(x){}
                      var pointCovered=false,pointClear=false;
                      for(var hi=0;hi<hits.length;hi++){
                        var hit=hits[hi],kind=hitKind(hit,e,chain);
                        if(kind==='self'){pointClear=!pointCovered;break;}
                        if(kind==='ancestor'){pointClear=!pointCovered&&!hasClip;break;}
                        if(visuallyOpaque(hit)){pointCovered=true;break;}
                      }
                      if(pointClear)sawClear=true;
                      if(pointCovered){sawCovered=true;coveredCount++;}
                    }
                    if(__diag.armed){
                      __diag.sampled++;
                      if(coveredCount>__diag.maxCoveredPts)__diag.maxCoveredPts=coveredCount;
                      // C5:8/9 采样点被盖单独达阈记 occluded,
                      // 不依赖全遮(sawClear 仍可能 shown)。
                      if(coveredCount>=8)__diag.occluded++;
                    }
                    if(sawCovered&&!sawClear){
                      if(__diag.armed)__diag.occluded++;
                      return true;
                    }
                    // pointer-none 不透明覆盖层:盖住至少 7/9 采样点
                    // 且在本体之后或带正 z-index,算视觉遮挡。
                    var cands=coverCandidates(doc);
                    for(var ci=0;ci<cands.length;ci++){
                      var c=cands[ci];
                      if(hitKind(c.el,e,chain))continue;
                      var after=false;
                      try{after=!!(c.el.compareDocumentPosition(e)&2);}catch(x){}
                      if(!after&&c.z<=0)continue;
                      var coveredPts=0;
                      for(var pi=0;pi<points.length;pi++){
                        if(points[pi][0]>=c.left&&points[pi][0]<=c.right&&
                           points[pi][1]>=c.top&&points[pi][1]<=c.bottom)coveredPts++;
                      }
                      if(__diag.armed&&coveredPts>__diag.maxCoveredPts)__diag.maxCoveredPts=coveredPts;
                      if(coveredPts>=7){
                        if(__diag.armed)__diag.occluded++;
                        return true;
                      }
                    }
                    return !!hasClip&&!sawClear;
                  }
                  function shown(e){try{
                    if(!e)return false;
                    var r0=e.getBoundingClientRect();
                    if(r0.width<=0||r0.height<=0)return false;
                    if(e.getClientRects&&e.getClientRects().length===0)return false;
                    var v={left:r0.left,right:r0.right,top:r0.top,bottom:r0.bottom};
                    function intersect(cr,clipX,clipY){
                      if(clipX){v.left=Math.max(v.left,cr.left);v.right=Math.min(v.right,cr.right);}
                      if(clipY){v.top=Math.max(v.top,cr.top);v.bottom=Math.min(v.bottom,cr.bottom);}
                    }
                    var epos='';
                    try{epos=((e.ownerDocument&&e.ownerDocument.defaultView)||window).getComputedStyle(e).position||'';}catch(x){}
                    var opacity=1,node=e,guard=0,reachedRoot=false,topWin=window,chain=[],hasClip=false;
                    while(node&&guard++<300){
                      var nwin=(node.ownerDocument&&node.ownerDocument.defaultView)||window;
                      topWin=nwin;
                      var st=nwin.getComputedStyle(node);
                      if(node.hidden===true||node.inert===true)return false;
                      if(node.getAttribute&&(node.getAttribute('hidden')!==null||
                          node.getAttribute('inert')!==null||
                          node.getAttribute('aria-hidden')==='true'))return false;
                      if(st.display==='none'||st.contentVisibility==='hidden')return false;
                      // visibility 可被后代覆盖:只认元素自身 computed,
                      // 祖先 hidden 而元素 visible 时实际可见不误杀;
                      // 元素自身 hidden/collapse 一律不可见。
                      if(node===e&&st.visibility!=='visible')return false;
                      var op=parseFloat(st.opacity||'1');
                      if(!isNaN(op)){opacity*=op;if(opacity<=0.1)return false;}
                      var filt=((st.filter||'')+'').toLowerCase();
                      var fm=filt.match(/opacity\(\s*([0-9.]+)(%?)\)/);
                      if(fm){var fv=parseFloat(fm[1]);if(fm[2]==='%')fv/=100;opacity*=fv;if(opacity<=0.1)return false;}
                      // 模糊遮挡:blur>=4px 文本不可读,不算 shown。
                      var bm=filt.match(/blur\(\s*([0-9.]+)px\)/);
                      if(bm&&parseFloat(bm[1])>=4)return false;
                      if(node===e){
                        var directText='';
                        try{for(var ci=0;ci<e.childNodes.length;ci++){
                          if(e.childNodes[ci].nodeType===3)directText+=e.childNodes[ci].textContent||'';
                        }}catch(x){}
                        var hasOwnText=directText.trim().length>0||
                          ((!e.children||e.children.length===0)&&
                           ((e.innerText||e.textContent||e.value||'')+'').trim().length>0);
                        // 透明文字:fill/color 全透明且非 background-clip:text
                        // 时背景图不救文字,一律不可见。
                        var bgClip=((st.webkitBackgroundClip||st.backgroundClip||'')+'').toLowerCase();
                        if(hasOwnText&&alphaOf(st.webkitTextFillColor||st.color)<=0.05&&
                            bgClip!=='text')return false;
                        // 字体遮挡:字号<2px 或行高 0 的文本不可读。
                        if(hasOwnText){
                          var fs=parseFloat(st.fontSize||'');
                          if(!isNaN(fs)&&fs<2)return false;
                          if(st.lineHeight==='0px')return false;
                        }else if((!e.children||e.children.length===0)&&
                            ['iframe','img','canvas','video','svg','input','textarea','select'].indexOf((e.tagName||'').toLowerCase())<0&&
                            !((e.placeholder||'')+'').trim()&&
                            alphaOf(st.backgroundColor)<=0.05&&
                            (!st.backgroundImage||st.backgroundImage==='none')&&
                            (!st.boxShadow||st.boxShadow==='none')){
                          // 无文字无子元素且背景全透明的空壳不算 shown。
                          var bw2=parseFloat(st.borderTopWidth||'0')+parseFloat(st.borderBottomWidth||'0')+
                            parseFloat(st.borderLeftWidth||'0')+parseFloat(st.borderRightWidth||'0');
                          if(bw2<=0||alphaOf(st.borderTopColor)<=0.05)return false;
                        }
                      }
                      if(maskFullyTransparent(st))return false;
                      var nr=node.getBoundingClientRect();
                      if(clipFully(st,{width:nr.width,height:nr.height}))return false;
                      var cir=clipRect(st,nr);
                      if(cir==='unknown')return false;
                      if(cir){hasClip=true;intersect(cir,true,true);}
                      if(v.right-v.left<=0||v.bottom-v.top<=0)return false;
                      if(node!==e){
                        var ox=st.overflowX||'',oy=st.overflowY||'';
                        var clipX=(ox==='hidden'||ox==='clip'||ox==='auto'||ox==='scroll');
                        var clipY=(oy==='hidden'||oy==='clip'||oy==='auto'||oy==='scroll');
                        if(epos==='fixed'){
                          var cb=(st.transform&&st.transform!=='none')||(st.filter&&st.filter!=='none')||
                            (st.perspective&&st.perspective!=='none')||/transform|filter|perspective/.test(st.willChange||'')||
                            /paint|layout|strict|content/.test(st.contain||'');
                          if(!cb){clipX=false;clipY=false;}
                        }
                        if(clipX||clipY)intersect(nr,clipX,clipY);
                        if(v.right-v.left<4||v.bottom-v.top<4)return false;
                      }
                      if(node.assignedSlot===null&&node.parentElement&&node.parentElement.shadowRoot)return false;
                      var parent=null;
                      try{parent=node.assignedSlot||null;}catch(x){}
                      if(!parent)parent=node.parentElement||null;
                      if(!parent){
                        var root=null;
                        try{root=node.getRootNode?node.getRootNode():null;}catch(x){}
                        if(root&&root.host){parent=root.host;chain.push(root.host);}
                        else{
                          var fe=null;
                          try{fe=node.ownerDocument&&node.ownerDocument.defaultView?node.ownerDocument.defaultView.frameElement:null;}catch(x){}
                          if(fe){
                            // iframe 内先在子文档坐标采样遮挡,再换算
                            // 到父视口;frameElement 入链供顶层采样认本体。
                            var childRect={left:Math.max(v.left,0),right:Math.min(v.right,nwin.innerWidth),
                              top:Math.max(v.top,0),bottom:Math.min(v.bottom,nwin.innerHeight)};
                            if(sampleCovered(nwin.document,nwin.document,childRect,e,chain,hasClip))return false;
                            chain.push(fe);
                            var fr=fe.getBoundingClientRect();
                            v={left:v.left+fr.left,right:v.right+fr.left,top:v.top+fr.top,bottom:v.bottom+fr.top};
                            intersect(fr,true,true);
                            if(v.right-v.left<4||v.bottom-v.top<4)return false;
                            parent=fe;
                          }else{reachedRoot=true;}
                        }
                      }
                      node=parent;
                    }
                    if(node||!reachedRoot)return false;
                    if(opacity<=0.1)return false;
                    // 离屏判定:static/absolute/fixed 一律须与顶层视口
                    // 有实质交集(负边距/translate/滚动容器外克隆不算
                    // shown)。实质面积至少 8x8(4x4 小元素不算);
                    // 文本元素例外:有可见文本且交集至少 4x4。
                    intersect({left:0,right:topWin.innerWidth,top:0,bottom:topWin.innerHeight},true,true);
                    var vw=v.right-v.left,vh=v.bottom-v.top;
                    // 遮挡采样:shadow root 内先采样(命中不被 host
                    // 重定向掩盖),再顶层文档采样(iframe 元素经
                    // frameElement 链认本体,父层遮罩照样检出)。
                    if(vw>=4&&vh>=4){
                      var rootNode=null;
                      try{rootNode=e.getRootNode?e.getRootNode():null;}catch(x){}
                      if(rootNode&&rootNode!==document&&rootNode.elementFromPoint&&
                          sampleCovered(rootNode,document,v,e,chain,hasClip))return false;
                      if(sampleCovered(document,document,v,e,chain,hasClip))return false;
                    }
                    if(vw>=8&&vh>=8)return true;
                    var tag=(e.tagName||'').toLowerCase();
                    var hasText=((e.innerText||e.textContent||e.value||e.placeholder||'')+'').trim().length>0;
                    var textEl=hasText&&(tag==='a'||tag==='button'||tag==='input'||
                      tag==='textarea'||tag==='select'||tag==='label'||
                      e.getAttribute&&(e.getAttribute('role')==='button'||
                      e.getAttribute('contenteditable')!==null)||
                      (!e.children||e.children.length===0));
                    return textEl&&vw>=4&&vh>=4;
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
                        // 隐藏 host 的 shadow 不占 docs 上限。
                        try{
                          var hw=(all[j].ownerDocument&&all[j].ownerDocument.defaultView)||window;
                          var hs=hw.getComputedStyle(all[j]);
                          if(all[j].hidden||hs.display==='none'||
                              hs.visibility!=='visible'||
                              parseFloat(hs.opacity||'1')<=0.1)continue;
                        }catch(e2){}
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
                    // 身份 id 由 document-start 守卫闭包 WeakMap 分配,
                    // 页面可预置的 window 属性不参与,无法劫持身份;
                    // 守卫缺失时回空串走文本多重集兜底,不假认身份。
                    try{
                      if(typeof window.__dshDomIdFor==='function'){
                        return window.__dshDomIdFor(e)||'';
                      }
                      return '';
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
                  function guestWallShown(){
                    var els=allShown(['[role="dialog"]','[aria-modal="true"]','[role="alert"]','[role="banner"]','a','button','[role="button"]']);
                    for(var i=0;i<els.length&&i<200;i++){
                      var t=((els[i].innerText||els[i].textContent||'')+'').trim();
                      if(t.length>300)continue;
                      if(/continue as guest|guest mode|guest limit|游客模式|访客模式|游客上限|访客上限|以游客身份|以访客身份/i.test(t))return true;
                    }
                    return false;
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
                  __diag.armed=true;
                  var compEl=first(comp);
                  var texts=[],items=[],truncated=false;
                  for(var i=0;i<asst.length;i++){var els=allShown([asst[i]]);
                    for(var j=Math.max(0,els.length-60);j<els.length;j++){var t=(els[j].innerText||'').trim();if(t){var itr=t.length>24000;if(itr)truncated=true;var tt=t.slice(0,24000);texts.push(tt);items.push({id:domId(els[j]),text:tt,trunc:itr});}}if(texts.length)break;}
                  __diag.armed=false;
                  var body=(document.body?document.body.innerText:'')||'';
                  var alerts=allShown(['[role="alert"]','[role="banner"]']);
                  var alertText=alerts.map(function(e){return e.innerText||'';}).join(' ');
                  var loginModal=loginModalShown(!!compEl);
                  return JSON.stringify({composer:!!compEl,texts:texts.slice(-30),items:items.slice(-30),truncated:truncated,
                    diag:{occluded:__diag.occluded,maxCoveredPts:__diag.maxCoveredPts,sampled:__diag.sampled},
                    stopping:!!first(stop),
                    captcha:captchaShown(),
                    loginModal:loginModal,ready:document.readyState,
                    rateLimited:/rate limit|too many requests|请求过于频繁/i.test(alertText)||(!compEl&&/rate limit|too many requests|请求过于频繁/i.test(body.slice(0,1000))),
                    banned:/account (has been )?(suspended|disabled|banned)|账号已被封|账号已停用/i.test(alertText)||(!compEl&&/account (has been )?(suspended|disabled|banned)|账号已被封|账号已停用/i.test(body.slice(0,1000))),
                    guestWall:guestWallShown(),
                    loginWall:loginModal||(!compEl&&loginCtaShown())});
                })()
            """.trimIndent()
            val fillJs = """
                (function(){
                  var comp=${jsArray(composerSel)}, send=${jsArray(sendSel)};
                  var text=${org.json.JSONObject.quote(prompt)};
                  $domHelpers
                  var el=first(comp);
                  // guest/验证码填前门:验证码墙/游客墙在场不填,
                  // 不以游客身份或撞验证码提交。
                  if(captchaShown()) return 'captcha';
                  if(guestWallShown()) return 'guest-wall';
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
            // 墙宽限滑动窗(C5):同 kind 连续 3 轮定墙(旧码);
            // 交替/闪烁墙在最近 7 轮内同 kind>=3 或墙总>=5
            // 亦定墙,产 POST_DOM_GRACE_WALL_* 带 domPartial,
            // 不因交替永不达阈拖到 180s 通用超时。
            val wallWindow = mutableListOf<String>()
            fun wallObserve(kind: String): String? {
                wallWindow.add(kind)
                while (wallWindow.size > 7) wallWindow.removeAt(0)
                if (kind.isEmpty()) return null
                val last3 = wallWindow.takeLast(3)
                if (last3.size == 3 && last3.all { it == kind }) return kind
                val same = wallWindow.count { it == kind }
                val total = wallWindow.count { it.isNotEmpty() }
                if (same >= 3 || total >= 5) {
                    val dominant = wallWindow.filter { it.isNotEmpty() }
                        .groupingBy { it }.eachCount()
                        .maxByOrNull { it.value }?.key ?: kind
                    return "grace:$dominant"
                }
                return null
            }
            // 遮挡/基线诊断计数(C5):持续遮挡或基线迟渲染
            // 达阈产对应码,不静默排除/冒充新鲜拖到超时。
            var occludedStable = 0
            var baselineRounds = 0
            var baselineChanges = 0
            var lateBaselineStable = 0
            var lateBaselineText = ""
            var truncStable = 0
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
                    val wall = when {
                        json.optBoolean("captcha") -> "captcha"
                        json.optBoolean("banned") -> "banned"
                        json.optBoolean("rateLimited") -> "rate"
                        json.optBoolean("guestWall") -> "guest"
                        json.optBoolean("loginWall") -> "login"
                        else -> ""
                    }
                    val wallVerdict = wallObserve(wall)
                    if (wall.isNotEmpty()) {
                        if (wallVerdict != null) {
                            val grace = wallVerdict.startsWith("grace:")
                            val kind = wallVerdict.removePrefix("grace:")
                            finish(null, if (grace) {
                                // 滑动窗定墙:GRACE_WALL 码带 kind 后缀,
                                // Dart mapper 按 CAPTCHA/LOGIN 等定类。
                                val suffix = when (kind) {
                                    "captcha" -> "CAPTCHA"
                                    "banned" -> "BANNED"
                                    "rate" -> "RATE_LIMIT"
                                    "guest" -> "GUEST_LOGIN"
                                    else -> "LOGIN"
                                }
                                if (submitted.get()) "POST_DOM_GRACE_WALL_$suffix"
                                else "PRE_DOM_GRACE_WALL_$suffix"
                            } else when (kind) {
                                "captcha" -> if (submitted.get()) "POST_DOM_CAPTCHA" else "PRE_RISK_CAPTCHA"
                                "banned" -> if (submitted.get()) "POST_DOM_BANNED" else "PRE_DOM_BANNED"
                                "rate" -> if (submitted.get()) "POST_DOM_RATE_LIMIT" else "PRE_DOM_RATE_LIMIT"
                                else -> if (submitted.get()) "POST_DOM_NEEDS_AUTH" else "DOM_NEEDS_AUTH"
                            })
                        } else {
                            handler.postDelayed({ tick() }, 900)
                        }
                        return@evaluateJavascript
                    }
                    if (phase == 0) {
                        if (!json.optBoolean("composer")) {
                            // composer 持续被遮挡(C5):诊断达阈产
                            // PRE_DOM_OCCLUDED,不拖到通用超时。
                            val diag0 = json.optJSONObject("diag")
                            val occ0 = diag0?.optInt("occluded") ?: 0
                            val cov0 = diag0?.optInt("maxCoveredPts") ?: 0
                            if (cov0 >= 8 || (occ0 > 0 && cov0 >= 7)) {
                                if (++occludedStable >= 5) {
                                    finish(null, "PRE_DOM_OCCLUDED_NO_COMPOSER")
                                    return@evaluateJavascript
                                }
                            } else occludedStable = 0
                            handler.postDelayed({ tick() }, 900); return@evaluateJavascript
                        }
                        occludedStable = 0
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
                        baselineRounds++
                        if (json.optString("ready") != "complete") baselineStable = 0
                        else if (baseline == lastBaseline && baselineItems == lastBaselineItems) baselineStable++
                        else {
                            baselineStable = 0; baselineChanges++
                            lastBaseline = baseline; lastBaselineItems = baselineItems
                        }
                        // 基线久不稳(C5):旧节点持续迟渲染进基线,
                        // 30 轮仍不稳产 PRE_DOM_BASELINE_UNSTABLE
                        // 未提交停,不抢填冒充新鲜也不拖通用超时。
                        if (baselineRounds >= 30 && baselineChanges >= 6) {
                            finish(null, "PRE_DOM_BASELINE_UNSTABLE")
                            return@evaluateJavascript
                        }
                        // 新鲜窗:空基线 8 轮/非空 4 轮稳定才填,
                        // 旧回复迟渲染/虚拟列表回收帧不进基线误判。
                        val baselineNeed = if (baseline.isEmpty()) 8 else 4
                        if (baselineStable < baselineNeed) { handler.postDelayed({ tick() }, 900); return@evaluateJavascript }
                        try { requireGate(false, gate) } catch (e: Exception) { finish(null, "PRE_GATE_CLOSED"); return@evaluateJavascript }
                        wv.evaluateJavascript(fillJs) { fillRaw ->
                            if (done.get()) return@evaluateJavascript
                            val how = fillRaw?.trim()?.trim('"')?.trim()?.lowercase() ?: ""
                            if (how == "captcha") {
                                finish(null, "PRE_RISK_CAPTCHA")
                            } else if (how == "guest-wall" || how == "login-modal") {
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
                        val arr = json.optJSONArray("texts")
                        val texts = buildList {
                            if (arr != null) for (i in 0 until arr.length()) add(arr.optString(i))
                        }
                        val itemArr = json.optJSONArray("items")
                        val items = buildList {
                            if (itemArr != null) for (i in 0 until itemArr.length()) {
                                val o = itemArr.optJSONObject(i) ?: continue
                                add(Triple(o.optString("id"), o.optString("text"), o.optBoolean("trunc")))
                            }
                        }
                        // 基线身份+文本多重集双判:同节点文本变化
                        // (占位节点复用)认新;新节点同文按出现次数
                        // 超基线认新;虚拟列表回收旧文冒充新节点时
                        // 多重集计数抵扣,不误认旧回复为新回复。
                        val counts = baseline.groupingBy { it }.eachCount().toMutableMap()
                        // 多段新鲜:多条新 assistant 段按序拼接,
                        // 不只取末段截断多段回复;逐条 trunc 标记
                        // 只认新鲜段自身,旧段超长不连累新段。
                        val freshParts = mutableListOf<String>()
                        var freshTrunc = false
                        var lateBaselineSuspect = ""
                        // 全局去重+包含(C4):非相邻重复、父子节点
                        // 重叠拼接不双计;包含已有段的长段替换之,
                        // 被已有长段包含的短段丢弃。短段只认精确
                        // 全局重复,合法短句多段不误杀包含判定。
                        fun addFresh(t: String, itr: Boolean) {
                            if (freshParts.contains(t)) return
                            if (t.length >= 20 &&
                                freshParts.any { it.length > t.length && it.contains(t) }) return
                            if (t.length >= 20) {
                                freshParts.removeAll {
                                    it.length >= 20 && t.length > it.length && t.contains(it)
                                }
                            }
                            freshParts.add(t)
                            if (itr) freshTrunc = true
                        }
                        fun recycledOld(t: String): Boolean =
                            // 回收:新文是某条旧文的真前缀(长文)或
                            // 与 prompt 原文相同,是回收/回声不认新。
                            t == prompt.trim() ||
                                (t.length >= 20 && baseline.any { it.length > t.length && it.startsWith(t) })
                        if (items.isNotEmpty()) {
                            // 迟渲染基线关系(C5):新鲜节点出现在
                            // 基线节点之前(历史插入上方)而非追加
                            // 末尾,疑似基线冻结后迟渲染旧节点。
                            val lastBaselineIdx = items.indexOfLast {
                                it.first.isNotEmpty() && baselineItems.containsKey(it.first)
                            }
                            for ((idx, item) in items.withIndex()) {
                                val (id, t, itr) = item
                                if (t.isEmpty()) continue
                                val baseText = if (id.isNotEmpty()) baselineItems[id] else null
                                val c = counts[t] ?: 0
                                val isFresh = when {
                                    baseText != null && t != baseText -> {
                                        if (c > 0) counts[t] = c - 1
                                        // 节点回收换成另一条旧文不误认;
                                        // 占位节点长出新文/续写才认新。
                                        (t.startsWith(baseText) || baseline.none { it == t }) && !recycledOld(t)
                                    }
                                    baseText != null -> { if (c > 0) counts[t] = c - 1; false }
                                    c > 0 -> { counts[t] = c - 1; false }
                                    else -> !recycledOld(t)
                                }
                                if (isFresh) {
                                    if (lastBaselineIdx >= 0 && idx < lastBaselineIdx &&
                                        id.isNotEmpty() && !baselineItems.containsKey(id) &&
                                        t.length >= 20) {
                                        lateBaselineSuspect = t
                                    }
                                    addFresh(t, itr)
                                }
                            }
                        } else {
                            for (t in texts) {
                                val c = counts[t] ?: 0
                                if (c > 0) counts[t] = c - 1
                                else if (t.isNotEmpty() && !recycledOld(t)) addFresh(t, false)
                            }
                            if (freshParts.isNotEmpty() && json.optBoolean("truncated")) freshTrunc = true
                        }
                        var fresh = freshParts.joinToString("\n\n")
                        if (fresh.length > 24000) { fresh = fresh.take(24000); freshTrunc = true }
                        if (fresh.isNotEmpty()) domPartial = fresh
                        // 迟渲染旧节点冒充新鲜(C5):同一可疑文本
                        // 持续 3 轮产 POST_DOM_BASELINE_LATE_RENDER
                        // 带 domPartial,不当本轮回复成功供数。
                        if (lateBaselineSuspect.isNotEmpty() &&
                            lateBaselineSuspect == fresh) {
                            if (lateBaselineText == fresh) lateBaselineStable++
                            else { lateBaselineText = fresh; lateBaselineStable = 1 }
                            if (lateBaselineStable >= 3) {
                                finish(null, "POST_DOM_BASELINE_LATE_RENDER")
                                return@evaluateJavascript
                            }
                        } else {
                            lateBaselineStable = 0; lateBaselineText = ""
                        }
                        // 回复节点持续遮挡(C5):无新鲜文本且诊断
                        // 全遮/遮挡比达阈持续 5 轮,产
                        // POST_DOM_OCCLUDED 带 domPartial,不拖到
                        // POST_DOM_TIMEOUT 通用超时不落停。
                        val diag1 = json.optJSONObject("diag")
                        val occ1 = diag1?.optInt("occluded") ?: 0
                        val cov1 = diag1?.optInt("maxCoveredPts") ?: 0
                        if (fresh.isEmpty() && (cov1 >= 8 || (occ1 > 0 && cov1 >= 7)) &&
                            !json.optBoolean("stopping")) {
                            if (++occludedStable >= 5) {
                                finish(null, "POST_DOM_OCCLUDED")
                                return@evaluateJavascript
                            }
                        } else occludedStable = 0
                        val stoppingNow = json.optBoolean("stopping")
                        if (stoppingNow) sawStopping = true
                        // 截断:fresh 达 24000 上限且 probe 报 truncated
                        // 时文本被钉在上限、看似稳定实则可能仍在生成,
                        // 未 stopping 也不计 stable;stopping 出现过又
                        // 消失后仍截断 -> POST_DOM_TRUNCATED(domPartial
                        // 保留),不冒充完整回复。未见过 stopping(无
                        // 选择器/生成太快)则继续等,超时兜底。
                        if (freshTrunc && !stoppingNow) {
                            // 24000 墙宽限:见过 stopping 又消失立即
                            // 截断定案;从未见过给 10 轮宽限等
                            // stopping/文本回落,宽限满仍截断定案,
                            // 不拖到 180s 超时变 network。
                            if (sawStopping || ++truncStable >= 10) {
                                finish(null, "POST_DOM_TRUNCATED"); return@evaluateJavascript
                            }
                            stable = 0
                            lastText = fresh
                            handler.postDelayed({ tick() }, 900); return@evaluateJavascript
                        }
                        truncStable = 0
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
            if (!name.matches(Regex("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$"))) continue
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

    /** TLS 握手失败包装:保留 cause 类名+消息(清洗控制字符/截断),
     *  Dart/UI 看到真实原因(证书过期/协议不兼容/连接重置)而非
     *  不透明的通用 NETWORK/FAILED。PRE_ 前缀=未提交,可安全重试。
     *  消息不含凭据:握手在发任何请求字节前失败。 */
    private fun tlsHandshakeError(e: Exception): IllegalStateException {
        // cause 链里找证书异常:endpoint identification 失败常以
        // CertificateException 为 SSLHandshakeException 的 cause,
        // 只报外层会丢掉"证书对不上主机"这一关键信息。
        var cur: Throwable? = e
        var cert: Throwable? = null
        while (cur != null) {
            if (cur is java.security.cert.CertificateException) cert = cur
            cur = cur.cause
        }
        val shown = cert ?: e
        val detail = (shown.message ?: "")
            .map { if (it.code < 0x20 || it.code == 0x7F) ' ' else it }
            .joinToString("").trim().take(240)
        return IllegalStateException(
            "PRE_TLS_HANDSHAKE:${shown.javaClass.simpleName}" +
                if (detail.isEmpty()) "" else ":$detail",
            e,
        )
    }

    /** HttpsURLConnection 显式 connect:平台实现已做多地址回退/
     *  SNI/主机名核验/TLS 版本协商(API29+ 默认含 TLSv1.3),
     *  自定义 sslSocketFactory 反而可能绕开平台 SNI/ALPN/session
     *  处理,故不换工厂;只把握手失败包装成带真实原因的
     *  PRE_TLS_HANDSHAKE(connect 不发请求字节,恒为未提交)。 */
    private fun connectHttps(conn: HttpsURLConnection) {
        try {
            conn.connect()
        } catch (e: javax.net.ssl.SSLHandshakeException) {
            throw tlsHandshakeError(e)
        } catch (e: java.security.cert.CertificateException) {
            throw tlsHandshakeError(e)
        }
    }

    /** SSLSocket 主机名核验:手写 WS 无 HttpsURLConnection 自动核验,
     *  必须显式 SNI+HTTPS endpoint identification,否则任意有效
     *  证书(MITM)可冒充网关收 cookie/token。握手前设置。
     *  真机握手失败修复:旧实现 InetSocketAddress(host) 只取解析
     *  首地址(常为不可达/被中间盒重置的 IPv6 或坏 CDN 节点),
     *  单次失败即整链失败,且协议靠平台默认(API26-28 默认不含
     *  TLSv1.3)。现逐地址回退(IPv4 优先,组内保解析序)、显式
     *  TLSv1.3/TLSv1.2∩supported、ALPN=http/1.1(2.6.58 已照原
     *  项目 rustls 补齐,此处只加 API29 守卫防 minSdk26 旧机
     *  NoSuchMethodError,不重复添加)。每地址都须过完整证书+
     *  主机名核验才返回,回退不弱化核验,无 trust-all。port 为
     *  网关 URL 保留端口(2.6.58),回退时每地址同端口。 */
    private fun verifiedTlsSocket(host: String, gateCheck: () -> Unit = {}, port: Int = 443): javax.net.ssl.SSLSocket {
        gateCheck() // 连前查门:关门不解析/不连
        val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        val resolved = try {
            java.net.InetAddress.getAllByName(host).toList()
        } catch (e: java.net.UnknownHostException) {
            throw tlsHandshakeError(e)
        }
        if (resolved.isEmpty()) {
            throw IllegalStateException("PRE_TLS_HANDSHAKE:UnknownHostException:no addresses for $host")
        }
        // IPv4 优先(真机坏 IPv6 路由常见),组内保持解析顺序。
        val addresses = resolved.filterIsInstance<java.net.Inet4Address>() +
            resolved.filter { it !is java.net.Inet4Address }
        // 总时限有界:多地址逐个 15s 会拖到分钟级;单次 TCP/握手
        // 各封顶 8s 且不超总截止,首地址正常时行为与旧版一致。
        val deadline = System.currentTimeMillis() + 20000
        var lastError: Exception? = null
        for (address in addresses) {
            gateCheck() // 每地址连前复查:关门立即停,不再试下一地址
            val remaining = (deadline - System.currentTimeMillis()).toInt()
            if (remaining <= 0) break
            val plain = java.net.Socket()
            try {
                plain.connect(
                    java.net.InetSocketAddress(address, port),
                    minOf(8000, remaining),
                )
                gateCheck() // TCP 连后、TLS 握手前复查
                // 分层套接字显式绑 peerHost(非 IP),SNI+HTTPS
                // endpoint identification,握手后显式
                // HostnameVerifier 核验,发送凭据前 fail-closed。
                val socket = factory.createSocket(plain, host, port, true) as javax.net.ssl.SSLSocket
                try {
                    val protocols = arrayOf("TLSv1.3", "TLSv1.2")
                        .filter { it in socket.supportedProtocols }
                        .toTypedArray()
                    if (protocols.isNotEmpty()) socket.enabledProtocols = protocols
                    val params = socket.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                    if (protocols.isNotEmpty()) params.protocols = protocols
                    // 原项目 rustls 恒带 ALPN http/1.1,网关对无 ALPN
                    // ClientHello 回 handshake_failure;applicationProtocols
                    // 为 API29+,低版本跳过防 NoSuchMethodError。
                    if (android.os.Build.VERSION.SDK_INT >= 29) {
                        params.applicationProtocols = arrayOf("http/1.1")
                    }
                    socket.sslParameters = params
                    val hsRemaining = (deadline - System.currentTimeMillis()).toInt()
                    if (hsRemaining <= 0) throw java.net.SocketTimeoutException("tls deadline")
                    socket.soTimeout = minOf(8000, hsRemaining) // 握手有界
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
            } catch (e: IllegalStateException) {
                try { plain.close() } catch (_: Exception) { }
                // 门关立即停(不试下一地址);主机名不符可换节点再试,
                // 但每地址都须过同一核验,全失败仍以 PRE_TLS_HOSTNAME 报。
                if (e.message?.contains("GATE_CLOSED") == true) throw e
                lastError = e
            } catch (e: Exception) {
                try { plain.close() } catch (_: Exception) { }
                lastError = e // 换下一解析地址重试
            }
        }
        val err = lastError
            ?: java.net.SocketTimeoutException("tls deadline")
        throw when (err) {
            is javax.net.ssl.SSLHandshakeException -> tlsHandshakeError(err)
            is java.security.cert.CertificateException -> tlsHandshakeError(err)
            // PRE_TLS_HOSTNAME 等已有阶段码原样透传;其余(连接
            // 拒绝/超时/重置)同样带真实原因,不再不透明。
            is IllegalStateException -> err
            else -> tlsHandshakeError(err)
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
        val digest = java.security.MessageDigest.getInstance("SHA-1")
            .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.UTF_8))
        val expect = Base64.encodeToString(digest, Base64.NO_WRAP)
        // 逐行严格解析头名/token:子串检查可被 X-Foo 头值里
        // 的 upgrade: websocket 之类伪装,重复关键头亦拒绝。
        val headers = mutableMapOf<String, MutableList<String>>()
        for (line in head.split("\r\n").drop(1)) {
            if (line.isEmpty()) continue
            if (line[0] == ' ' || line[0] == '\t') {
                throw IllegalStateException("PRE_WS_HANDSHAKE_101")
            }
            val colon = line.indexOf(':')
            if (colon <= 0) throw IllegalStateException("PRE_WS_HANDSHAKE_101")
            val name = line.substring(0, colon).trim().lowercase()
            if (!name.matches(Regex("^[!#$%&'*+\\-.^_`|~0-9a-z]+$"))) {
                throw IllegalStateException("PRE_WS_HANDSHAKE_101")
            }
            headers.getOrPut(name) { mutableListOf() }
                .add(line.substring(colon + 1).trim())
        }
        fun tokens(name: String): List<String> =
            (headers[name] ?: emptyList()).flatMap { v ->
                v.split(",").map { it.trim().lowercase() }
            }
        val accept = headers["sec-websocket-accept"] ?: emptyList()
        if (tokens("upgrade") != listOf("websocket") ||
            "upgrade" !in tokens("connection") ||
            accept.size != 1 || accept[0] != expect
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
        val nonce: String? = null,
        val destroy: () -> Boolean,
    )

    // 唯一句柄登记:同 key 多代际/同账号旧面销毁失败时句柄保留
    // 可重试,不被新登记覆盖丢弃(活 WS 不失联)。
    // origin 统一口径:登记缺省 origin 时以渠道 canonical origin
    // 填充(custom 无 canonical,必须精确 origin);查询时
    // null-origin 登记条目按渠道匹配(非 custom),墓碑键一律
    // baseKey|effectiveOrigin,不再出现 base| 与 base|origin
    // 不符导致 destroyMatching 永久 false 的死锁。
    // 销毁结算永不靠过期假真:销毁失败保留登记可重试,无论
    // 多久未确认都回 false 且不记墓碑,活 WS 不与新 scope 并发
    // 冒充已销毁。无活面无墓碑的销毁请求先记待结算回 false
    // (防登记竞态冒充已销毁);只有条件墓碑结算——本地 teardown
    // 确认/创建被拒且同 base 无活面(markDestroyedBase)——才
    // 清待结算回 true。待结算同 base 新登记直接拒绝加载。
    private data class Holder(val id: String, val entry: Entry)

    private val entries = mutableMapOf<String, Holder>()
    private val destroyedKeys = linkedSetOf<String>()
    private val destroyFailures = mutableMapOf<String, Long>()
    private data class PendingDestroy(val at: Long, val nonce: String?)
    private val pendingDestroys = linkedMapOf<String, PendingDestroy>()
    private val destroyedNonces = linkedSetOf<String>()
    private var seq = 0L

    // 墓碑帽足够大:逐出墓碑会让已确认销毁重变待结算永久 false。
    private const val TOMBSTONE_CAP = 8192

    private fun canonicalOrigin(channel: String): String? = when (channel) {
        "muse" -> "https://muse.ai"
        "hark" -> "https://app.hark.com"
        "cue" -> "https://cue.im"
        "xiaodou" -> "https://www.doubao.com"
        "dot" -> "https://chatgpt.com"
        "instinct" -> "https://app.instinct.com"
        "grok" -> "https://x.com"
        "gemini" -> "https://gemini.google.com"
        else -> null
    }

    private fun effectiveOrigin(channel: String, origin: String?): String =
        origin ?: canonicalOrigin(channel) ?: ""

    // 键组件转义:account/profile/origin 含 :/|/# 时不与他账号
    // 同 base 串号(误毁/误结算),解析 epoch/group 仍靠末段。
    private fun escKey(v: String): String = v
        .replace("%", "%25").replace(":", "%3A")
        .replace("|", "%7C").replace("#", "%23")

    private fun baseKey(kind: String, channel: String, accountId: String, profileId: String, epoch: Long) =
        "${escKey(kind)}:${escKey(channel)}:${escKey(accountId)}:${escKey(profileId)}:$epoch"

    private fun baseKey(e: Entry) = baseKey(e.kind, e.channel, e.accountId, e.profileId, e.epoch)

    private fun tombKey(base: String, channel: String, origin: String?) =
        base + "|" + escKey(effectiveOrigin(channel, origin))

    // origin 精确匹配:custom 与双非空 origin 必须有效 origin
    // 相等;非 custom 任一缺省按渠道 canonical 通配(防 null
    // 口径差死锁),双非空异 origin 永不互毁/互结算。
    // 外部销毁/墓碑入参强校验:任意字符串不得污染 pending/
    // tombstone 体系(内存洪泛/串号),非法直接拒绝不记待结算。
    private fun validScopeArgs(
        kind: String, channel: String, accountId: String,
        profileId: String, epoch: Long, origin: String?,
    ): Boolean {
        if (kind !in setOf("dom", "login")) return false
        if (channel !in setOf(
                "muse", "hark", "cue", "xiaodou", "dot",
                "custom", "instinct", "grok", "gemini",
            )
        ) return false
        val idOk = { v: String ->
            v.length in 1..128 && v.none { it.code < 0x20 || it.code == 0x7F }
        }
        if (!idOk(accountId) || !idOk(profileId) || epoch < 0) return false
        if (origin != null) {
            if (origin.length > 512 || origin.any { it.code <= 0x20 || it.code == 0x7F }) {
                return false
            }
            val uri = try { URI(origin) } catch (_: Exception) { return false }
            if (uri.scheme != "https" || uri.host.isNullOrEmpty() ||
                uri.userInfo != null || uri.rawPath.orEmpty().isNotEmpty() ||
                uri.rawQuery != null || uri.rawFragment != null ||
                (uri.port != -1 && uri.port !in 1..65535)
            ) return false
        }
        return true
    }

    private fun originMatches(channel: String, entryOrigin: String?, origin: String?): Boolean {
        if (channel != "custom" && (entryOrigin == null || origin == null)) return true
        return effectiveOrigin(channel, entryOrigin) ==
            effectiveOrigin(channel, origin)
    }

    // 墓碑键分组:同 kind:channel:account:profile+origin 为一组,
    // epoch 为变体。上限逐出只逐同组已被更新 epoch 变体取代的
    // 旧墓碑;关键变体(同组最新/唯一)与待结算项永不逐出——
    // 逐掉会让已确认销毁重变待结算永久死锁,或放行待结算新面。
    // 无可逐出时宁可超帽保留(条目只源于真实 scope 销毁)。
    private fun tombGroup(key: String): String {
        val base = key.substringBefore("|")
        val origin = key.substringAfter("|", "")
        return base.substringBeforeLast(":") + "|" + origin
    }

    private fun tombEpoch(key: String): Long =
        key.substringBefore("|").substringAfterLast(":").toLongOrNull() ?: -1L

    private fun addTombstoneKey(key: String) {
        synchronized(entries) {
            destroyedKeys.add(key)
            if (destroyedKeys.size > TOMBSTONE_CAP) {
                // 一次算同组最大 epoch,只逐已被更新变体取代者。
                val maxEpochByGroup = mutableMapOf<String, Long>()
                for (k in destroyedKeys) {
                    val g = tombGroup(k)
                    val e = tombEpoch(k)
                    if (e > (maxEpochByGroup[g] ?: Long.MIN_VALUE)) {
                        maxEpochByGroup[g] = e
                    }
                }
                val it = destroyedKeys.iterator()
                while (it.hasNext() && destroyedKeys.size > TOMBSTONE_CAP) {
                    val cand = it.next()
                    if (cand != key &&
                        tombEpoch(cand) < (maxEpochByGroup[tombGroup(cand)] ?: Long.MIN_VALUE)
                    ) {
                        it.remove()
                    }
                }
            }
            // 只结算同键待销毁:墓碑不跨 epoch/origin 误清
            // 他代际待结算(误清会放行竞态新面与旧活面并发);
            // 跨 epoch 结算只经 destroyMatching 显式请求认账。
            pendingDestroys.remove(key)
        }
    }

    private fun tombstone(e: Entry) =
        addTombstoneKey(tombKey(baseKey(e), e.channel, e.origin))

    private fun noteDestroyedNonce(nonce: String?) {
        if (nonce.isNullOrEmpty()) return
        synchronized(entries) {
            destroyedNonces.add(nonce)
            while (destroyedNonces.size > TOMBSTONE_CAP) {
                destroyedNonces.remove(destroyedNonces.first())
            }
        }
    }

    private fun addPendingDestroy(key: String, nonce: String?) {
        synchronized(entries) {
            val prev = pendingDestroys[key]
            pendingDestroys[key] = PendingDestroy(
                prev?.at ?: System.currentTimeMillis(), nonce ?: prev?.nonce,
            )
        }
    }

    // 销毁一次:成功摘登记+墓碑;失败记首次失败时刻并保留登记
    // 可重试,永不因过期摘登记/记墓碑/回 true。
    private fun destroyHolder(holder: Holder): Boolean {
        val ok = try { holder.entry.destroy() } catch (_: Exception) { false }
        if (ok) {
            synchronized(entries) {
                entries.remove(holder.id)
                destroyFailures.remove(holder.id)
            }
            tombstone(holder.entry)
            noteDestroyedNonce(holder.entry.nonce)
            return true
        }
        synchronized(entries) {
            destroyFailures.getOrPut(holder.id) { System.currentTimeMillis() }
        }
        return false
    }

    fun register(entry: Entry): String {
        // 先销毁同 kind+渠道+账号+profile 且 origin 精确匹配
        // 的旧面(A1):异 origin/异渠道/异 profile 旧面(含孤儿
        // 并存)保留登记不连带误毁,亦不堵新登记;同 scope
        // 旧面销毁未确认即拒绝新登记(调用方不加载新面),活
        // 旧面不与新 scope 并发,登记保留可重试结算。
        fun sameScope(old: Entry): Boolean =
            old.kind == entry.kind && old.channel == entry.channel &&
                old.accountId == entry.accountId &&
                old.profileId == entry.profileId &&
                originMatches(entry.channel, old.origin, entry.origin)
        val stale = synchronized(entries) {
            entries.values.filter { sameScope(it.entry) }
        }
        for (old in stale) destroyHolder(old)
        synchronized(entries) {
            if (entries.values.any { sameScope(it.entry) }) {
                throw IllegalStateException("WEBVIEW_DESTROY_UNCONFIRMED")
            }
            // 待结算销毁同 base 或同组更新 epoch(重捕获结算请求
            // 先于旧 epoch 创建到达):新面不得加载后靠后续重试才
            // 毁;拒绝登记,条件墓碑结算后重试。旧 epoch 待结算不
            // 堵新代际登记(旧创建会被门 epoch 复查拒绝并记墓碑)。
            if (entry.nonce != null && destroyedNonces.contains(entry.nonce)) {
                throw IllegalStateException("WEBVIEW_DESTROY_PENDING")
            }
            val entryGroup = tombGroup(tombKey(baseKey(entry), entry.channel, entry.origin))
            if (pendingDestroys.entries.any { (k, v) ->
                    tombGroup(k) == entryGroup && tombEpoch(k) >= entry.epoch &&
                        (v.nonce == null || entry.nonce == null || v.nonce == entry.nonce)
                }
            ) {
                throw IllegalStateException("WEBVIEW_DESTROY_PENDING")
            }
            val holder = Holder(baseKey(entry) + "#" + (++seq), entry)
            entries[holder.id] = holder
            // 同 base 墓碑只清精确 origin 键:异 origin 墓碑
            // 保留结算他 scope,不被新面/假孤整组清掉致待永久。
            destroyedKeys.remove(
                tombKey(baseKey(entry), entry.channel, entry.origin),
            )
            return holder.id
        }
    }

    /** 注册被拒后 teardown 失败的孤儿面保留句柄:强制登记可经
     *  destroyMatching/register 旧面销毁重试,不留无条活面与
     *  待结算永久死锁;同 base 待结算随活句柄登记清除。 */
    fun registerOrphan(entry: Entry): String {
        synchronized(entries) {
            val holder = Holder(baseKey(entry) + "#" + (++seq), entry)
            entries[holder.id] = holder
            // 活孤儿只使同 base 精确 origin 墓碑/待结算失效
            // (不得凭墓碑假结算跳过真毁,亦不清异 origin
            // 墓碑/待结算:异 origin 销毁请求仍须其创建被拒
            // 条件墓碑结算,清掉会放行晚到异 origin 面)。
            destroyedKeys.remove(
                tombKey(baseKey(entry), entry.channel, entry.origin),
            )
            pendingDestroys.remove(
                tombKey(baseKey(entry), entry.channel, entry.origin),
            )
            return holder.id
        }
    }

    /** 注销即销毁:销毁未确认不摘登记,异常不丢句柄。 */
    fun unregister(id: String?): Boolean {
        if (id == null) return false
        val holder = synchronized(entries) { entries[id] } ?: return false
        return destroyHolder(holder)
    }

    /** 本地销毁确认后记墓碑(看门狗/dispose 路径):origin 以登记
     *  条目有效 origin 为准精确结算,调用方传错 origin 不扩大;
     *  登记已摘时以句柄 baseKey 的渠道 canonical 统一墓碑键。 */
    fun markDestroyed(id: String?, origin: String? = null) {
        if (id == null) return
        val holder = synchronized(entries) { entries.remove(id) }
        if (holder != null) {
            synchronized(entries) { destroyFailures.remove(id) }
            tombstone(holder.entry)
            noteDestroyedNonce(holder.entry.nonce)
        } else {
            val base = id.substringBefore("#")
            val channel = base.split(":").getOrNull(1) ?: ""
            // 陈旧句柄 id 的墓碑不得掩盖同 base 新活面:同 base
            // 同 origin(custom 精确)仍有登记时不记墓碑,销毁
            // 须走 destroyMatching 真毁;异 origin 活面不堵
            // 本 origin 墓碑结算。
            val liveSameBase = synchronized(entries) {
                entries.values.any {
                    baseKey(it.entry) == base &&
                        originMatches(channel, it.entry.origin, origin)
                }
            }
            if (!liveSameBase) addTombstoneKey(tombKey(base, channel, origin))
        }
    }

    /** 条件墓碑:创建被拒/预注册失败且本地确认无活面时结算。
     *  同 base 仍有活登记则不记墓碑(销毁请求须走 destroyMatching
     *  真销毁),防墓碑掩盖活面;无活面才清待结算记墓碑,预注册
     *  DOM/login 失败的 Dart track 不再无条无墓碑永久 false。 */
    fun markDestroyedBase(
        kind: String, channel: String, accountId: String,
        profileId: String, epoch: Long, origin: String? = null,
        nonce: String? = null,
    ) {
        if (!validScopeArgs(kind, channel, accountId, profileId, epoch, origin)) return
        val base = baseKey(kind, channel, accountId, profileId, epoch)
        synchronized(entries) {
            // 只认 origin 精确匹配活面堵墓碑:异 origin 活面
            // (含假孤)不堵本 origin 条件墓碑结算待永久。
            if (entries.values.any {
                    baseKey(it.entry) == base &&
                        originMatches(channel, it.entry.origin, origin)
                }
            ) return
        }
        addTombstoneKey(tombKey(base, channel, origin))
        noteDestroyedNonce(nonce)
    }

    fun destroyMatching(
        kind: String, channel: String, accountId: String,
        profileId: String, epoch: Long, origin: String? = null,
        nonce: String? = null,
    ): Boolean {
        if (!validScopeArgs(kind, channel, accountId, profileId, epoch, origin)) {
            return false
        }
        val wantBase = baseKey(kind, channel, accountId, profileId, epoch)
        val wantKey = tombKey(wantBase, channel, origin)
        fun nonceMatches(e: Entry): Boolean =
            nonce == null || e.nonce == null || e.nonce == nonce
        var toDestroy: List<Holder> = emptyList()
        synchronized(entries) {
            // 销毁 origin 精确:只毁同 kind/渠道/账号/profile/
            // 代际且 origin 精确匹配的活面,异 origin 活面
            // (含孤儿并存)不连带误毁;新代际永不误毁。
            toDestroy = entries.values.filter {
                it.entry.kind == kind && it.entry.channel == channel &&
                    it.entry.accountId == accountId && it.entry.profileId == profileId &&
                    it.entry.epoch == epoch && nonceMatches(it.entry) &&
                    originMatches(channel, it.entry.origin, origin)
            }
            if (toDestroy.isEmpty()) {
                // 同组旧代际活孤儿优先真毁(origin 精确):
                // 精确墓碑不得掩盖旧孤儿回 true 假结算,销毁
                // 失败保留登记重试;异 origin 旧孤儿归其
                // 自身 scope 销毁,不连带误毁。
                val olderLive = entries.values.filter {
                    it.entry.kind == kind && it.entry.channel == channel &&
                        it.entry.accountId == accountId &&
                        it.entry.profileId == profileId &&
                        it.entry.epoch < epoch && nonceMatches(it.entry) &&
                        originMatches(channel, it.entry.origin, origin)
                }
                if (olderLive.isNotEmpty()) {
                    toDestroy = olderLive
                } else if (
                    destroyedKeys.contains(wantKey) ||
                    destroyedKeys.contains(wantBase + "|") ||
                    (channel != "custom" &&
                        destroyedKeys.any { it.startsWith(wantBase + "|") })
                ) {
                    // 精确墓碑认账:同 epoch 同 origin 活面仍在
                    // 时不假结算;异 origin/新代际活面是他
                    // scope,不堵本请求结算。认账回 true 与禁止
                    // 晚到创建解耦(A2):无同 epoch 活面时仍记
                    // pending 挡同 epoch 晚到 register 复活已关
                    // 面;晚到面被拒后 teardown 条件墓碑清
                    // pending,同 epoch 重开重试即可,新 epoch
                    // 重开不受旧 pending 堵。
                    val sameEpochLive = entries.values.any {
                        it.entry.kind == kind && it.entry.channel == channel &&
                            it.entry.accountId == accountId &&
                            it.entry.profileId == profileId &&
                            it.entry.epoch == epoch && nonceMatches(it.entry) &&
                            originMatches(channel, it.entry.origin, origin)
                    }
                    if (!sameEpochLive) {
                        addPendingDestroy(wantKey, nonce)
                    }
                    return !sameEpochLive
                }
                if (toDestroy.isEmpty()) {
                    // 跨 epoch 墓碑同组认账先于新代际活面检查:
                    // 旧面真毁墓碑在场时,新面已开不堵旧请求
                    // 结算待永久;墓碑只在真销毁确认后记。
                    val wantGroup = tombGroup(wantKey)
                    val wantPrefix = wantBase.substringBeforeLast(":")
                    if (destroyedKeys.any {
                            tombGroup(it) == wantGroup ||
                                (channel != "custom" &&
                                    it.substringBefore("|")
                                        .substringBeforeLast(":") == wantPrefix)
                        }
                    ) {
                        // 跨 epoch 墓碑认账回 true,但仍记本请求
                        // epoch pending 挡晚到同 epoch 创建(A2:
                        // 旧墓碑认账曾放行 dispose 后晚到建面
                        // 复活);不连带清他 epoch 待结算。新
                        // epoch 重开 pending epoch 更小不堵。
                        addPendingDestroy(wantKey, nonce)
                        return true
                    }
                    // 更新代际/异 origin 活面不得冒充已销毁;
                    // 记待结算挡晚到本 origin 创建(否则异
                    // origin 活面挡结算期间本面迟到加载成孤儿)。
                    if (entries.values.any {
                            it.entry.kind == kind && it.entry.channel == channel &&
                                it.entry.accountId == accountId &&
                                it.entry.profileId == profileId
                        }
                    ) {
                        addPendingDestroy(wantKey, nonce)
                        return false
                    }
                    // 无活面无墓碑:记待结算回 false(fail-closed
                    // 防登记竞态),永不靠过期回 true;条件墓碑
                    // (markDestroyedBase/teardown 确认)才结算。
                    // 待结算永不因上限逐出(逐出即放行竞态新面)。
                    addPendingDestroy(wantKey, nonce)
                    return false
                }
            }
        }
        val ok = destroyHolders(toDestroy)
        if (ok) {
            // 真毁结算清本请求待结算(墓碑键为活面 origin,
            // 与请求 origin 异键时待结算不残留待永久)。
            synchronized(entries) { pendingDestroys.remove(wantKey) }
            noteDestroyedNonce(nonce)
        }
        return ok
    }

    private fun destroyHolders(holders: List<Holder>): Boolean {
        var ok = true
        for (holder in holders) if (!destroyHolder(holder)) ok = false
        return ok
    }

    fun destroyAll() {
        val all = synchronized(entries) { entries.values.toList() }
        for (holder in all) destroyHolder(holder)
    }

    /** 删 profile 前:销毁该 profile 全部活面(login/DOM/孤儿,
     *  不限 kind/渠道/代际),否则 ProfileStore.deleteProfile
     *  抛 Cannot delete in-use profile(真机+云测复现:离页后
     *  destroyMatching 结算与原生 WebView 释放脱节)。 */
    fun destroyAllForProfile(profileId: String): Boolean {
        val holders = synchronized(entries) {
            entries.values.filter { it.entry.profileId == profileId }
        }
        var ok = true
        for (holder in holders) if (!destroyHolder(holder)) ok = false
        // 活动登录面句柄兜底:登记已摘但面未毁时直接 teardown。
        try { AccountLoginView.destroyActiveForProfile(profileId) } catch (_: Exception) { }
        return ok
    }
}
/**
 * 页面流量守卫(document-start 注入,全 frame):shouldInterceptRequest
 * 拦不住 WebSocket/fetch/XHR/EventSource/beacon/Worker/SW 注册与
 * 重定向后续跳。fetch/XHR/EventSource/beacon 一律改 fetch
 * redirect:'error' 实现,URL 一次求值绝对化,CSP meta 逐跳兜底
 * 子资源/帧/form-action,Worker/RTC/SW/WebSocketStream 一律拒。
 * 验证码 CDN 精确主机仅登录面(includeCaptcha)子资源/帧/connect
 * 放行,DOM 面与 custom 精确 origin 不扩大。无凭据入脚本。
 */
private fun trafficGuardJs(
    allowedHosts: List<String>, exactOrigin: String?,
    includeIdp: Boolean = false, includeCaptcha: Boolean = false,
    loginMode: Boolean = false,
): String {
    val hosts = allowedHosts.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val exact = AUTH_EXACT_HOSTS.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val idp = IDP_EXACT_HOSTS.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val captcha = CAPTCHA_EXACT_HOSTS.joinToString(",", "[", "]") { org.json.JSONObject.quote(it) }
    val exactOriginJs = if (exactOrigin == null) "null" else org.json.JSONObject.quote(exactOrigin)
    return """
        (function(){
          var HOSTS=$hosts,EXACT=$exact,IDP=$idp,CAPTCHA=$captcha,EXACTORIGIN=$exactOriginJs,INCLUDEIDP=$includeIdp,INCLUDECAPTCHA=$includeCaptcha,LOGINMODE=$loginMode;
          var installedWins=null;
          try{installedWins=new WeakSet();}catch(e){}
          function emergency(win){
            try{
              var O=win.Object;
              function lk(o,n,v){try{O.defineProperty(o,n,{value:v,writable:false,configurable:false});}catch(e){try{o[n]=v;}catch(x){}}}
              var blocked=function(){throw new Error('blocked by traffic guard');};
              var rej=function(){return win.Promise.reject(new TypeError('blocked by traffic guard'));};
              lk(win,'fetch',rej);lk(win,'XMLHttpRequest',blocked);lk(win,'WebSocket',blocked);
              lk(win,'EventSource',blocked);lk(win,'WebSocketStream',blocked);lk(win,'Worker',blocked);
              lk(win,'SharedWorker',blocked);lk(win,'WebTransport',blocked);
              try{if(win.navigator)lk(win.navigator,'sendBeacon',function(){return false;});}catch(e){}
              try{win.stop();}catch(e){}
            }catch(e){}
          }
          function install(win){
            try{installInner(win);}
            catch(e){
              var accessible=false;
              try{accessible=!!(win&&win.document);}catch(x){}
              if(accessible)emergency(win);
            }
          }
          function installInner(win){
            if(!win||!win.Object||!win.URL||!win.Promise)throw new Error('guard realm incomplete');
            if(installedWins&&installedWins.has(win))return;
            var O=win.Object,U=win.URL,P=win.Promise,DE=win.DOMException||Error;
            try{
              var fd=O.getOwnPropertyDescriptor(win,'__dshTrafficGuard');
              if(fd&&fd.value===1&&fd.writable===false&&fd.configurable===false){
                if(installedWins)installedWins.add(win);
                return;
              }
            }catch(e){}
            var failures=[];
            function lock(obj,name,value,critical){
              var ok=false;
              try{O.defineProperty(obj,name,{value:value,writable:false,configurable:false});ok=(obj[name]===value);}catch(e){}
              if(!ok){try{obj[name]=value;ok=(obj[name]===value);}catch(e){}}
              if(!ok&&critical!==false)failures.push(name);
              return ok;
            }
            function lockGetter(obj,name,getter,critical){
              var ok=false;
              try{
                O.defineProperty(obj,name,{get:getter,configurable:false,enumerable:true});
                var d=O.getOwnPropertyDescriptor(obj,name);
                ok=!!(d&&d.get===getter);
              }catch(e){}
              if(!ok&&critical!==false)failures.push(name);
              return ok;
            }
            function lockBoth(name,value){
              lock(win,name,value);
              try{
                if(win.Window&&win.Window.prototype&&name in win.Window.prototype){
                  lock(win.Window.prototype,name,value);
                }
              }catch(e){failures.push(name);}
            }
            function blocked(){throw new DE('blocked by traffic guard','SecurityError');}
            function rejected(){return P.reject(new TypeError('blocked by traffic guard'));}
            // URL 一次求值:入口先 String(u) 只求值一次,解析为绝对
            // URL 字符串后只用该字符串校验与传原生,evil toString
            // 二次求值/base 变更均无法换目标。
            function hostKind(h){
              var i;
              if(EXACT.indexOf(h)>=0){
                return (HOSTS.indexOf(h)>=0||(INCLUDEIDP&&IDP.indexOf(h)>=0))?'exact':null;
              }
              for(i=0;i<EXACT.length;i++){if(h.endsWith('.'+EXACT[i]))return null;}
              if(CAPTCHA.indexOf(h)>=0){
                if(HOSTS.indexOf(h)>=0)return 'host';
                return INCLUDECAPTCHA?'captcha':null;
              }
              for(i=0;i<CAPTCHA.length;i++){if(h.endsWith('.'+CAPTCHA[i]))return null;}
              for(i=0;i<HOSTS.length;i++){
                if(h===HOSTS[i]||h.endsWith('.'+HOSTS[i]))return 'host';
              }
              return null;
            }
            function purposeOk(kind,purpose){
              if(!kind)return false;
              if(kind==='captcha'){
                return purpose==='connect'||purpose==='frame'||purpose==='script'||purpose==='sub';
              }
              return true;
            }
            function okAbs(abs,purpose){
              try{
                if(!abs)return false;
                var x=new U(abs);
                if(x.protocol==='about:'){
                  return abs==='about:blank'&&(purpose==='frame'||purpose==='nav');
                }
                if(x.protocol==='data:'){
                  return purpose==='connect'||purpose==='sub';
                }
                if(x.protocol==='blob:'){
                  if(purpose==='frame'||purpose==='nav'||purpose==='form'||purpose==='ws'||purpose==='event')return false;
                  var inner=abs.slice(5);
                  var ix=new U(inner);
                  if(ix.protocol!=='https:'||ix.username||ix.password)return false;
                  if(EXACTORIGIN){
                    var eo=new U(EXACTORIGIN);
                    return ix.hostname===eo.hostname&&((ix.port||'443')===(eo.port||'443'));
                  }
                  if(ix.port&&ix.port!=='443')return false;
                  return purposeOk(hostKind(ix.hostname.toLowerCase()),purpose);
                }
                if(purpose==='ws'){
                  if(x.protocol!=='wss:')return false;
                }else if(x.protocol!=='https:')return false;
                if(x.username||x.password)return false;
                if(EXACTORIGIN){
                  var e=new U(EXACTORIGIN);
                  return x.hostname===e.hostname&&((x.port||'443')===(e.port||'443'));
                }
                if(LOGINMODE){
                  var lh=x.hostname.toLowerCase();
                  if(lh==='localhost'||lh.endsWith('.local')||lh.endsWith('.internal'))return false;
                  var lp=lh.split('.');
                  if(lp.length===4&&lp.every(function(q){return /^\d+$/.test(q);})){
                    var la=+lp[0],lb=+lp[1];
                    if(la===10||la===127||la===0||(la===172&&lb>=16&&lb<=31)||(la===192&&lb===168)||(la===169&&lb===254)||la>=224)return false;
                  }
                  return lh.indexOf('.')>0;
                }
                if(x.port&&x.port!=='443')return false;
                var kind=hostKind(x.hostname.toLowerCase());
                if(purposeOk(kind,purpose))return true;
                // 同源例外:验证码/IdP 帧内表单与导航回本源放行;
                // 本源主机本身须为已知类,逃逸到异源不借同源放行。
                try{
                  var cur=new U(win.location.href);
                  if(x.origin===cur.origin&&hostKind(cur.hostname.toLowerCase())){
                    return purpose==='form'||purpose==='nav'||purpose==='frame';
                  }
                }catch(e2){}
                return false;
              }catch(e){return false;}
            }
            function checked(u,purpose){
              if(u===undefined||u===null)return null;
              var s=String(u);
              if(s===''){
                if(purpose==='frame'||purpose==='nav')return 'about:blank';
                try{s=win.location.href;}catch(e){return null;}
              }
              var abs=null;
              try{abs=new U(s,win.location.href).href;}catch(e){return null;}
              return okAbs(abs,purpose)?abs:null;
            }
            function checkedOrBlock(u,purpose){
              var abs=checked(u,purpose);
              if(!abs)blocked();
              return abs;
            }
            // CSP meta 逐跳兜底:子资源/脚本/帧/form-action/connect
            // 重定向每一跳都须命中白名单,原生拦截看不到的 302 跳
            // 由 CSP 拦。只收紧不放宽页面自有 CSP。
            function cspSources(wsScheme){
              var parts=[],i,h;
              if(EXACTORIGIN){
                if(wsScheme){
                  var e=new U(EXACTORIGIN);
                  parts.push('wss://'+e.hostname+(e.port?(':'+e.port):''));
                }else parts.push(EXACTORIGIN);
                return parts.join(' ');
              }
              var scheme=wsScheme?'wss://':'https://';
              for(i=0;i<HOSTS.length;i++){
                h=HOSTS[i];
                parts.push(scheme+h);
                if(EXACT.indexOf(h)<0&&CAPTCHA.indexOf(h)<0)parts.push(scheme+'*.'+h);
              }
              if(INCLUDEIDP){
                for(i=0;i<IDP.length;i++){
                  if(HOSTS.indexOf(IDP[i])<0)parts.push(scheme+IDP[i]);
                }
              }
              if(INCLUDECAPTCHA&&!wsScheme){
                for(i=0;i<CAPTCHA.length;i++){
                  if(HOSTS.indexOf(CAPTCHA[i])<0)parts.push(scheme+CAPTCHA[i]);
                }
              }
              return parts.join(' ');
            }
            function installCsp(){
              var doc=win.document;
              if(!doc||!doc.documentElement)throw new Error('guard csp no document');
              var https=cspSources(false),wss=cspSources(true);
              // 登录面:站点 JS/CSS 在 CDN 域,只放白名单必白屏;
              // 子资源放 https:,帧/表单仍白名单,connect 仍白名单
              // (fetch 守卫同查),DOM 面不变。
              var sub=LOGINMODE?'https:':https;
              var conn=LOGINMODE?('https: wss:'):https;
              var frm=LOGINMODE?'https:':https;
              var csp="default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' blob: "+sub+
                "; style-src 'unsafe-inline' data: blob: "+sub+
                "; img-src data: blob: "+sub+
                "; font-src data: blob: "+sub+
                "; media-src data: blob: "+sub+
                "; connect-src data: blob: "+conn+" "+wss+
                "; frame-src 'self' "+frm+
                "; child-src 'self' "+frm+
                "; worker-src "+(LOGINMODE?"blob: https:":"'none'")+"; object-src 'none'"+
                "; form-action 'self' "+frm+
                "; base-uri 'self' "+frm+
                "; manifest-src data: blob: "+sub+
                "; prefetch-src "+sub;
              var meta=doc.createElement('meta');
              meta.setAttribute('http-equiv','Content-Security-Policy');
              meta.setAttribute('content',csp);
              var parent=doc.head||doc.documentElement;
              parent.insertBefore(meta,parent.firstChild);
            }
            var liveSockets=[],liveSources=[],liveXhrs=[],liveFetches=[];
            function track(list,obj){list.push(obj);}
            function untrack(list,obj){
              var i=list.indexOf(obj);
              if(i>=0)list.splice(i,1);
            }
            lock(win,'__dshCloseLive',function(){
              var i;
              for(i=0;i<liveSockets.length;i++){try{liveSockets[i].close();}catch(e){}}
              for(i=0;i<liveSources.length;i++){try{liveSources[i].close();}catch(e){}}
              for(i=0;i<liveXhrs.length;i++){try{liveXhrs[i].abort();}catch(e){}}
              for(i=0;i<liveFetches.length;i++){try{liveFetches[i].abort();}catch(e){}}
              return true;
            });
            var domIdMap=null,domIdSeq=0;
            try{domIdMap=new win.WeakMap();}catch(e){}
            lock(win,'__dshDomIdFor',function(el){
              try{
                if(!domIdMap||!el||(typeof el!=='object'&&typeof el!=='function'))return '';
                var v=domIdMap.get(el);
                if(!v){v='d'+(++domIdSeq);domIdMap.set(el,v);}
                return v;
              }catch(e){return '';}
            });
            // fetch:redirect error 逐跳 fail-closed,Request url
            // 经原生 getter 只取一次并以绝对字符串重建。
            var NativeFetch=win.fetch||null;
            var NativeRequest=win.Request||null;
            var reqUrlGetter=null,reqMethodGetter=null;
            try{
              if(NativeRequest&&NativeRequest.prototype){
                var rd=O.getOwnPropertyDescriptor(NativeRequest.prototype,'url');
                if(rd&&rd.get)reqUrlGetter=rd.get;
                var md=O.getOwnPropertyDescriptor(NativeRequest.prototype,'method');
                if(md&&md.get)reqMethodGetter=md.get;
              }
            }catch(e){}
            function guardedFetch(input,init){
              if(!NativeFetch)return rejected();
              var abs=null,isReq=false;
              try{
                if(NativeRequest&&reqUrlGetter&&input instanceof NativeRequest){
                  isReq=true;
                  abs=checked(reqUrlGetter.call(input),'connect');
                }else{
                  abs=checked(input,'connect');
                }
              }catch(e){return P.reject(e);}
              if(!abs)return rejected();
              var merged={},k;
              try{
                if(init){for(k in init)merged[k]=init[k];}
              }catch(e){return P.reject(e);}
              if(merged.mode==='no-cors')return rejected();
              merged.redirect=LOGINMODE?'follow':'error';
              var controller=null,origSignal=merged.signal||null;
              try{
                if(win.AbortController){
                  controller=new win.AbortController();
                  if(origSignal){
                    if(origSignal.aborted)controller.abort(origSignal.reason);
                    else if(origSignal.addEventListener){
                      origSignal.addEventListener('abort',function(){
                        try{controller.abort(origSignal.reason);}catch(e){controller.abort();}
                      },{once:true});
                    }
                  }
                  merged.signal=controller.signal;
                  track(liveFetches,controller);
                }
              }catch(e){controller=null;}
              var result;
              try{
                if(isReq&&NativeRequest){
                  var req=new NativeRequest(abs,input);
                  req=new NativeRequest(req,merged);
                  result=NativeFetch.call(win,req);
                }else{
                  result=NativeFetch.call(win,abs,merged);
                }
              }catch(e){
                if(controller)untrack(liveFetches,controller);
                return P.reject(e);
              }
              if(controller&&result&&result.then){
                result=result.then(function(v){
                  untrack(liveFetches,controller);return v;
                },function(e){
                  untrack(liveFetches,controller);throw e;
                });
              }
              return result;
            }
            if(NativeFetch)lockBoth('fetch',guardedFetch);
            // WebSocket:握手不跟随重定向;一次求值+绝对化+活连接登记。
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
            if(win.WebSocket){
              var NativeWS=win.WebSocket;
              var GuardedWS=function(u,protocols){
                var abs=checkedOrBlock(u,'ws');
                var inst=protocols===undefined?new NativeWS(abs):new NativeWS(abs,protocols);
                try{O.setPrototypeOf(inst,GuardedWS.prototype);}catch(e){}
                track(liveSockets,inst);
                try{
                  inst.addEventListener('close',function(){untrack(liveSockets,inst);});
                }catch(e){}
                return inst;
              };
              severProto(NativeWS,GuardedWS);
              ['CONNECTING','OPEN','CLOSING','CLOSED'].forEach(function(k){
                if(k in NativeWS)lock(GuardedWS,k,NativeWS[k]);
              });
              lockBoth('WebSocket',GuardedWS);
            }
            // XHR 改 fetch(redirect error)实现:原生 XHR 无法禁
            // 重定向,302 可带 body 跳任意主机。兼容常用面
            // (responseType/headers/事件/超时/中止/上传对象),
            // 同步 XHR 与带凭据 URL fail-closed 拒绝。
            if(win.XMLHttpRequest){
              var ET=win.EventTarget;
              // URL/method 存闭包 WeakMap 私有状态:公共 _url/url/
              // _method 只读 getter 无 setter,页面改写公共属性
              // 无法把已校验目标换成 evil;send 时再重检白名单。
              var xhrState=null;
              try{xhrState=new win.WeakMap();}catch(e){}
              class GuardedXHR extends ET{
                constructor(){
                  super();
                  this.readyState=0;this.status=0;this.statusText='';
                  this.response=null;this.responseText='';this.responseXML=null;
                  this.responseURL='';this.responseType='';this.timeout=0;
                  this.withCredentials=false;
                  this.upload=new ET();
                  this.onreadystatechange=null;this.onloadstart=null;
                  this.onprogress=null;this.onload=null;this.onerror=null;
                  this.onabort=null;this.ontimeout=null;this.onloadend=null;
                  var st={method:'GET',url:''};
                  if(xhrState)xhrState.set(this,st);
                  var self0=this;
                  ['_url','url'].forEach(function(n){
                    try{O.defineProperty(self0,n,{
                      get:function(){return st.url;},
                      configurable:false,enumerable:true
                    });}catch(e){}
                  });
                  try{O.defineProperty(this,'_method',{
                    get:function(){return st.method;},
                    configurable:false,enumerable:true
                  });}catch(e){}
                  this._headers={};
                  this._headerOrder=[];this._sent=false;this._done=false;
                  this._controller=null;this._timer=null;this._mime=null;
                  this._respHeaders=null;
                }
                _fire(type,loaded,total){
                  var ev;
                  try{
                    ev=new win.ProgressEvent(type,{
                      loaded:loaded||0,total:total||0,
                      lengthComputable:!!total
                    });
                  }catch(e){
                    ev=new win.Event(type);
                  }
                  try{this.dispatchEvent(ev);}catch(e){}
                  var h=this['on'+type];
                  if(typeof h==='function'){try{h.call(this,ev);}catch(e){}}
                }
                _fireUpload(type){
                  var ev=new win.ProgressEvent(type,{loaded:0,total:0,lengthComputable:false});
                  try{this.upload.dispatchEvent(ev);}catch(e){}
                  var h=this.upload['on'+type];
                  if(typeof h==='function'){try{h.call(this.upload,ev);}catch(e){}}
                }
                _setState(s){
                  this.readyState=s;
                  var ev=new win.Event('readystatechange');
                  try{this.dispatchEvent(ev);}catch(e){}
                  if(typeof this.onreadystatechange==='function'){
                    try{this.onreadystatechange.call(this,ev);}catch(e){}
                  }
                }
                open(method,url,async,user,password){
                  if(async===false)blocked();
                  if(user!==undefined&&user!==null&&String(user)!=='')blocked();
                  if(password!==undefined&&password!==null&&String(password)!=='')blocked();
                  var m=String(method).toUpperCase();
                  if(m.length===0||/[^A-Z0-9_-]/.test(m)||m.charAt(0)<'A'||m.charAt(0)>'Z')blocked();
                  var abs=checkedOrBlock(url,'connect');
                  var st=xhrState?xhrState.get(this):null;
                  if(!st)blocked();
                  st.method=m;st.url=abs;
                  this._headers={};this._headerOrder=[];
                  this._sent=false;this._done=false;
                  this.status=0;this.statusText='';this.response=null;
                  this.responseText='';this.responseXML=null;this.responseURL='';
                  this._respHeaders=null;
                  this._setState(1);
                }
                setRequestHeader(name,value){
                  if(this.readyState!==1||this._sent)throw new DE('InvalidStateError','InvalidStateError');
                  var n=String(name),v=String(value);
                  var lower=n.toLowerCase();
                  if(['host','cookie','origin','referer','content-length','connection'].indexOf(lower)>=0)return;
                  if(this._headers[lower]!==undefined){
                    this._headers[lower]=this._headers[lower]+', '+v;
                  }else{
                    this._headers[lower]=v;this._headerOrder.push([n,lower]);
                  }
                }
                getResponseHeader(name){
                  if(!this._respHeaders)return null;
                  try{return this._respHeaders.get(String(name));}catch(e){return null;}
                }
                getAllResponseHeaders(){
                  if(!this._respHeaders)return '';
                  var out='';
                  try{
                    this._respHeaders.forEach(function(v,k){out+=k+': '+v+'\r\n';});
                  }catch(e){}
                  return out;
                }
                overrideMimeType(mime){this._mime=String(mime);}
                abort(){
                  if(this._controller){try{this._controller.abort();}catch(e){}}
                  if(this._sent&&!this._done){
                    this._done=true;
                    if(this._timer)win.clearTimeout(this._timer);
                    untrack(liveXhrs,this);
                    this.status=0;
                    this._setState(4);
                    this._fire('abort');
                    this._fire('loadend');
                  }else if(this.readyState===1){
                    this.readyState=0;
                  }
                }
                send(body){
                  if(this.readyState!==1||this._sent)throw new DE('InvalidStateError','InvalidStateError');
                  // 发送时重检私有 URL 白名单(防 open 后状态被
                  // 任何路径篡改),只用重检后的绝对串发请求。
                  var st=xhrState?xhrState.get(this):null;
                  var sendUrl=st?checked(st.url,'connect'):null;
                  if(!sendUrl)blocked();
                  var sendMethod=st.method;
                  this._sent=true;
                  var self=this;
                  var headers={};
                  this._headerOrder.forEach(function(pair){
                    headers[pair[0]]=self._headers[pair[1]];
                  });
                  var payload=body===undefined?null:body;
                  if(sendMethod==='GET'||sendMethod==='HEAD')payload=null;
                  if(payload&&win.Document&&payload instanceof win.Document){
                    try{
                      payload=new win.XMLSerializer().serializeToString(payload);
                      if(!headers['Content-Type']&&!headers['content-type']){
                        headers['Content-Type']='application/xml';
                      }
                    }catch(e){payload=null;}
                  }
                  var controller=null;
                  try{
                    if(win.AbortController){
                      controller=new win.AbortController();
                      this._controller=controller;
                    }
                  }catch(e){}
                  track(liveXhrs,this);
                  this._fire('loadstart');
                  this._fireUpload('loadstart');
                  var timedOut=false;
                  if(this.timeout&&this.timeout>0){
                    this._timer=win.setTimeout(function(){
                      timedOut=true;
                      if(controller){try{controller.abort();}catch(e){}}
                    },this.timeout);
                  }
                  var init={
                    method:sendMethod,headers:headers,body:payload,
                    redirect:'error',
                    credentials:this.withCredentials?'include':'same-origin'
                  };
                  if(controller)init.signal=controller.signal;
                  if(!NativeFetch){
                    this._finishError('error');
                    return;
                  }
                  NativeFetch.call(win,sendUrl,init).then(function(resp){
                    self.status=resp.status;
                    self.statusText=resp.statusText||'';
                    self.responseURL=resp.url||sendUrl;
                    self._respHeaders=resp.headers||null;
                    self._setState(2);
                    var total=0;
                    try{
                      total=parseInt(resp.headers.get('content-length')||'0',10)||0;
                    }catch(e){}
                    var chunks=[],loaded=0;
                    function doneBuf(buf){
                      self._finishOk(buf,resp,total);
                    }
                    if(resp.body&&resp.body.getReader){
                      var reader=resp.body.getReader();
                      var pump=function(){
                        return reader.read().then(function(r){
                          if(r.done){
                            var buf=new win.Uint8Array(loaded),off=0;
                            chunks.forEach(function(c){buf.set(c,off);off+=c.length;});
                            doneBuf(buf);
                            return null;
                          }
                          if(r.value){
                            chunks.push(r.value);loaded+=r.value.length;
                            if(self.readyState<3)self._setState(3);
                            self._fire('progress',loaded,total);
                          }
                          return pump();
                        });
                      };
                      return pump();
                    }
                    return resp.arrayBuffer().then(function(ab){
                      doneBuf(new win.Uint8Array(ab));
                    });
                  }).catch(function(e){
                    if(self._done)return;
                    if(timedOut)self._finishError('timeout');
                    else if(controller&&controller.signal&&controller.signal.aborted&&self._abortedByUser){
                      self._finishError('abort');
                    }else self._finishError('error');
                  });
                }
                _finishOk(buf,resp,total){
                  if(this._done)return;
                  this._done=true;
                  if(this._timer)win.clearTimeout(this._timer);
                  untrack(liveXhrs,this);
                  var ctype='';
                  try{ctype=(resp.headers.get('content-type')||'').toLowerCase();}catch(e){}
                  var charset='utf-8';
                  var cm=(this._mime||ctype).match(/charset=([^;\s]+)/i);
                  if(cm)charset=cm[1].replace(/["']/g,'');
                  var text='';
                  try{text=new win.TextDecoder(charset).decode(buf);}
                  catch(e){try{text=new win.TextDecoder('utf-8').decode(buf);}catch(x){text='';}}
                  var rt=this.responseType||'';
                  if(rt===''||rt==='text'){
                    this.responseText=text;this.response=text;
                  }else if(rt==='json'){
                    this.responseText='';
                    try{this.response=text?JSON.parse(text):null;}
                    catch(e){this.response=null;}
                  }else if(rt==='arraybuffer'){
                    this.response=buf.buffer.slice(buf.byteOffset,buf.byteOffset+buf.byteLength);
                    this.responseText='';
                  }else if(rt==='blob'){
                    this.response=new win.Blob([buf],{type:ctype.split(';')[0]||''});
                    this.responseText='';
                  }else if(rt==='document'){
                    this.responseText='';
                    this.response=this._parseDoc(text,ctype);
                    this.responseXML=this.response;
                  }else{
                    this.responseText=text;this.response=text;
                  }
                  if((rt===''||rt==='document')&&!this.responseXML){
                    if(ctype.indexOf('xml')>=0||ctype.indexOf('html')>=0){
                      this.responseXML=this._parseDoc(text,ctype);
                    }
                  }
                  this._setState(4);
                  this._fireUpload('load');
                  this._fireUpload('loadend');
                  this._fire('progress',buf.length,total||buf.length);
                  this._fire('load',buf.length,total||buf.length);
                  this._fire('loadend',buf.length,total||buf.length);
                }
                _parseDoc(text,ctype){
                  try{
                    var kind=ctype.indexOf('html')>=0?'text/html':'application/xml';
                    var doc=new win.DOMParser().parseFromString(text,kind);
                    if(kind==='application/xml'&&doc.querySelector&&doc.querySelector('parsererror'))return null;
                    return doc;
                  }catch(e){return null;}
                }
                _finishError(type){
                  if(this._done)return;
                  this._done=true;
                  if(this._timer)win.clearTimeout(this._timer);
                  untrack(liveXhrs,this);
                  this.status=0;this.statusText='';
                  this.response=null;this.responseText='';
                  this._setState(4);
                  this._fireUpload('error');
                  this._fireUpload('loadend');
                  this._fire(type);
                  this._fire('loadend');
                }
              }
              ['UNSENT','OPENED','HEADERS_RECEIVED','LOADING','DONE'].forEach(function(k,i){
                lock(GuardedXHR,k,i);
                lock(GuardedXHR.prototype,k,i);
              });
              try{
                O.defineProperty(GuardedXHR.prototype,win.Symbol.toStringTag,{
                  value:'XMLHttpRequest',configurable:false
                });
              }catch(e){}
              lockBoth('XMLHttpRequest',GuardedXHR);
            }
            // EventSource 改 fetch 流式实现(redirect error),
            // 原生自动重连只在已打开后网络中断时保留并限速。
            if(win.EventSource){
              // URL/withCredentials 存闭包 WeakMap 私有状态:公共
              // url/_url/withCredentials 只读 getter,改写公共
              // 属性无法换目标;每次连接/重连重检白名单。
              var esState=null;
              try{esState=new win.WeakMap();}catch(e){}
              class GuardedEventSource extends win.EventTarget{
                constructor(url,opts){
                  super();
                  var st={
                    url:checkedOrBlock(url,'event'),
                    withCredentials:!!(opts&&opts.withCredentials)
                  };
                  if(esState)esState.set(this,st);
                  var self0=this;
                  ['url','_url'].forEach(function(n){
                    try{O.defineProperty(self0,n,{
                      get:function(){return st.url;},
                      configurable:false,enumerable:true
                    });}catch(e){}
                  });
                  try{O.defineProperty(this,'withCredentials',{
                    get:function(){return st.withCredentials;},
                    configurable:false,enumerable:true
                  });}catch(e){}
                  this.readyState=0;
                  this.onopen=null;this.onmessage=null;this.onerror=null;
                  this._closed=false;this._controller=null;
                  this._lastId='';this._retry=3000;this._timer=null;
                  track(liveSources,this);
                  this._connect(false);
                }
                _fire(type,ev){
                  ev=ev||new win.Event(type);
                  try{this.dispatchEvent(ev);}catch(e){}
                  var h=this['on'+type];
                  if(typeof h==='function'){try{h.call(this,ev);}catch(e){}}
                }
                _connect(isReconnect){
                  if(this._closed)return;
                  var st=esState?esState.get(this):null;
                  var abs=st?checked(st.url,'event'):null;
                  if(!abs){this._fail();return;}
                  var self=this;
                  var headers={'Accept':'text/event-stream'};
                  if(isReconnect&&this._lastId)headers['Last-Event-ID']=this._lastId;
                  var controller=null;
                  try{
                    if(win.AbortController){
                      controller=new win.AbortController();
                      this._controller=controller;
                    }
                  }catch(e){}
                  var init={
                    method:'GET',headers:headers,redirect:'error',
                    credentials:st.withCredentials?'include':'same-origin',
                    cache:'no-store'
                  };
                  if(controller)init.signal=controller.signal;
                  if(!NativeFetch){this._fail();return;}
                  NativeFetch.call(win,abs,init).then(function(resp){
                    var ctype='';
                    try{ctype=(resp.headers.get('content-type')||'').toLowerCase();}catch(e){}
                    if(resp.status!==200||ctype.indexOf('text/event-stream')<0){
                      try{if(resp.body&&resp.body.cancel)resp.body.cancel();}catch(e){}
                      self._fail();
                      return null;
                    }
                    self.readyState=1;
                    self._fire('open');
                    if(!resp.body||!resp.body.getReader){
                      return resp.text().then(function(t){
                        self._feed(t,true);
                        self._dropped();
                      });
                    }
                    var reader=resp.body.getReader();
                    var decoder=new win.TextDecoder('utf-8');
                    var pump=function(){
                      return reader.read().then(function(r){
                        if(self._closed)return null;
                        if(r.done){
                          self._feed(decoder.decode(),true);
                          self._dropped();
                          return null;
                        }
                        self._feed(decoder.decode(r.value,{stream:true}),false);
                        return pump();
                      });
                    };
                    return pump();
                  }).catch(function(e){
                    if(self._closed)return;
                    if(self.readyState===1)self._dropped();
                    else self._fail();
                  });
                }
                _feed(chunk,flush){
                  this._buf=(this._buf||'')+chunk;
                  var lines=this._buf.split(/\r\n|\n|\r/);
                  if(flush){this._buf='';}
                  else{this._buf=lines.pop();}
                  for(var i=0;i<lines.length;i++)this._line(lines[i]);
                  if(flush)this._line('');
                }
                _line(line){
                  if(line===''){
                    if(this._data!==undefined&&this._data!==null){
                      var data=this._data;if(data.charAt(data.length-1)==='\n')data=data.slice(0,-1);
                      var type=this._eventType||'message';
                      var ev;
                      try{
                        ev=new win.MessageEvent(type,{
                          data:data,origin:new U((esState&&esState.get(this))?esState.get(this).url:this.url).origin,
                          lastEventId:this._lastId
                        });
                      }catch(e){
                        ev=new win.Event(type);ev.data=data;
                      }
                      this._fire(type,ev);
                    }
                    this._data=null;this._eventType=null;
                    return;
                  }
                  if(line.charAt(0)===':')return;
                  var idx=line.indexOf(':');
                  var field=idx<0?line:line.slice(0,idx);
                  var value=idx<0?'':line.slice(idx+1).replace(/^ /,'');
                  if(field==='data'){
                    this._data=(this._data===undefined||this._data===null?'':this._data)+value+'\n';
                  }else if(field==='event'){
                    this._eventType=value;
                  }else if(field==='id'){
                    if(value.indexOf('\u0000')<0)this._lastId=value;
                  }else if(field==='retry'){
                    var n=parseInt(value,10);
                    if(!isNaN(n))this._retry=Math.min(30000,Math.max(1000,n));
                  }
                }
                _dropped(){
                  if(this._closed)return;
                  this.readyState=0;
                  this._fire('error');
                  var self=this;
                  this._timer=win.setTimeout(function(){self._connect(true);},this._retry);
                }
                _fail(){
                  if(this._closed)return;
                  this._closed=true;
                  this.readyState=2;
                  untrack(liveSources,this);
                  this._fire('error');
                }
                close(){
                  this._closed=true;
                  this.readyState=2;
                  if(this._timer)win.clearTimeout(this._timer);
                  if(this._controller){try{this._controller.abort();}catch(e){}}
                  untrack(liveSources,this);
                }
              }
              ['CONNECTING','OPEN','CLOSED'].forEach(function(k,i){
                lock(GuardedEventSource,k,i);
                lock(GuardedEventSource.prototype,k,i);
              });
              try{
                O.defineProperty(GuardedEventSource.prototype,win.Symbol.toStringTag,{
                  value:'EventSource',configurable:false
                });
              }catch(e){}
              lockBoth('EventSource',GuardedEventSource);
            }
            // sendBeacon 改 fetch keepalive(redirect error)。
            if(win.navigator&&win.navigator.sendBeacon){
              var guardedBeacon=function(u,data){
                var abs=checked(u,'connect');
                if(!abs||!NativeFetch)return false;
                try{
                  var size=0;
                  if(typeof data==='string')size=data.length;
                  else if(data&&typeof data.size==='number')size=data.size;
                  else if(data&&typeof data.byteLength==='number')size=data.byteLength;
                  if(size>60000)return false;
                  NativeFetch.call(win,abs,{
                    method:'POST',body:data===undefined?null:data,
                    redirect:'error',credentials:'include',keepalive:true
                  }).then(function(){},function(){});
                  return true;
                }catch(e){return false;}
              };
              if(win.Navigator&&win.Navigator.prototype){
                lock(win.Navigator.prototype,'sendBeacon',guardedBeacon);
                lock(win.navigator,'sendBeacon',guardedBeacon,false);
              }else{
                lock(win.navigator,'sendBeacon',guardedBeacon);
              }
            }
            ['Worker','SharedWorker','RTCPeerConnection','WebTransport','WebSocketStream',
             'webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel'].forEach(function(name){
              if(name in win)lockBoth(name,blocked);
            });
            if(win.document&&'fetchLater' in win.document){
              if(win.Document&&win.Document.prototype){
                lock(win.Document.prototype,'fetchLater',blocked);
                lock(win.document,'fetchLater',blocked,false);
              }else lock(win.document,'fetchLater',blocked);
            }
            if('fetchLater' in win)lockBoth('fetchLater',blocked);
            try{
              if(win.CacheStorage&&win.CacheStorage.prototype)lock(win.CacheStorage.prototype,'open',rejected);
              if(win.Cache&&win.Cache.prototype){
                lock(win.Cache.prototype,'add',rejected);
                lock(win.Cache.prototype,'addAll',rejected);
                lock(win.Cache.prototype,'put',rejected);
              }
            }catch(e){failures.push('cache');}
            // ServiceWorker:register/ready/push/sync 全拒,已有注册注销,
            // controller 恒 null。ready 用 getter 每次新 rejected promise。
            try{
              var swc=win.navigator&&win.navigator.serviceWorker;
              if(swc){
                var nativeGetRegs=null;
                try{
                  if(win.ServiceWorkerContainer&&win.ServiceWorkerContainer.prototype){
                    var grDesc=O.getOwnPropertyDescriptor(win.ServiceWorkerContainer.prototype,'getRegistrations');
                    if(grDesc&&grDesc.value)nativeGetRegs=grDesc.value;
                  }
                }catch(e){}
                if(nativeGetRegs){
                  try{
                    nativeGetRegs.call(swc).then(function(rs){
                      rs.forEach(function(r){try{r.unregister();}catch(e){}});
                    }).catch(function(){});
                  }catch(e){}
                }
                var pushBlocked={
                  subscribe:rejected,
                  getSubscription:function(){return P.resolve(null);},
                  permissionState:function(){return P.resolve('denied');}
                };
                var syncBlocked={
                  register:rejected,
                  getTags:function(){return P.resolve([]);}
                };
                if(win.ServiceWorkerContainer&&win.ServiceWorkerContainer.prototype){
                  var SCP=win.ServiceWorkerContainer.prototype;
                  lock(SCP,'register',rejected);
                  lock(SCP,'getRegistration',function(){return P.resolve(undefined);});
                  lock(SCP,'getRegistrations',function(){return P.resolve([]);});
                  lockGetter(SCP,'controller',function(){return null;});
                  lockGetter(SCP,'ready',function(){return rejected();});
                  if(SCP.startMessages)lock(SCP,'startMessages',blocked);
                }
                lock(swc,'register',rejected,false);
                lock(swc,'getRegistration',function(){return P.resolve(undefined);},false);
                lock(swc,'getRegistrations',function(){return P.resolve([]);},false);
                lockGetter(swc,'controller',function(){return null;},false);
                lockGetter(swc,'ready',function(){return rejected();},false);
                if(win.ServiceWorkerRegistration&&win.ServiceWorkerRegistration.prototype){
                  var SRP=win.ServiceWorkerRegistration.prototype;
                  lock(SRP,'update',rejected);
                  lock(SRP,'unregister',function(){return P.resolve(true);});
                  if(SRP.showNotification)lock(SRP,'showNotification',rejected);
                  if(SRP.getNotifications)lock(SRP,'getNotifications',function(){return P.resolve([]);});
                  lockGetter(SRP,'pushManager',function(){return pushBlocked;});
                  lockGetter(SRP,'sync',function(){return syncBlocked;});
                  lockGetter(SRP,'periodicSync',function(){return syncBlocked;},false);
                  lockGetter(SRP,'navigationPreload',function(){
                    return {
                      enable:rejected,disable:rejected,setHeaderValue:rejected,
                      getState:function(){return P.resolve({enabled:false});}
                    };
                  },false);
                }
                if(win.ServiceWorker&&win.ServiceWorker.prototype){
                  lock(win.ServiceWorker.prototype,'postMessage',blocked);
                }
                if(win.PushManager&&win.PushManager.prototype){
                  lock(win.PushManager.prototype,'subscribe',rejected);
                  lock(win.PushManager.prototype,'getSubscription',function(){return P.resolve(null);});
                  lock(win.PushManager.prototype,'permissionState',function(){return P.resolve('denied');});
                }
                if(win.SyncManager&&win.SyncManager.prototype){
                  lock(win.SyncManager.prototype,'register',rejected);
                  lock(win.SyncManager.prototype,'getTags',function(){return P.resolve([]);});
                }
                if(win.PeriodicSyncManager&&win.PeriodicSyncManager.prototype){
                  lock(win.PeriodicSyncManager.prototype,'register',rejected);
                  lock(win.PeriodicSyncManager.prototype,'getTags',function(){return P.resolve([]);});
                }
              }
              if(win.navigator&&'pushManager' in win.navigator){
                lockGetter(win.navigator,'pushManager',function(){
                  return {
                    subscribe:rejected,
                    getSubscription:function(){return P.resolve(null);},
                    permissionState:function(){return P.resolve('denied');}
                  };
                },false);
              }
            }catch(e){failures.push('serviceWorker');}
            // ---- DOM 插入/属性守卫 ----
            var nativeCW=null,nativeCD=null;
            var observedRoots=[];
            try{
              if(win.HTMLIFrameElement&&win.HTMLIFrameElement.prototype){
                var cwD=O.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype,'contentWindow');
                if(cwD&&cwD.get)nativeCW=cwD.get;
                var cdD=O.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype,'contentDocument');
                if(cdD&&cdD.get)nativeCD=cdD.get;
              }
            }catch(e){}
            function installFrame(frame){
              try{
                if(!frame||!nativeCW)return;
                var w=nativeCW.call(frame);
                if(w)install(w);
              }catch(e){}
            }
            function observeRoot(root){
              try{
                if(!root||!win.MutationObserver)return;
                if(observedRoots.indexOf(root)>=0)return;
                observedRoots.push(root);
                var mo=new win.MutationObserver(function(records){
                  for(var i=0;i<records.length;i++){
                    var rec=records[i];
                    if(rec.type==='attributes'&&rec.target){
                      sanitizeNode(rec.target,false);
                      if(rec.target.tagName&&rec.target.tagName.toLowerCase()==='iframe'){
                        installFrame(rec.target);
                      }
                    }
                    var added=rec.addedNodes||[];
                    for(var j=0;j<added.length;j++){
                      sanitizeNode(added[j],true);
                      scanFrames(added[j]);
                    }
                  }
                });
                mo.observe(root,{
                  childList:true,subtree:true,attributes:true,
                  attributeFilter:['src','srcdoc','href','action','formaction','data','ping','srcset','poster','background','xlink:href','content','http-equiv','rel']
                });
              }catch(e){}
            }
            function scanFrames(root){
              try{
                if(!root)return;
                if(root.tagName&&root.tagName.toLowerCase()==='iframe')installFrame(root);
                if(root.shadowRoot){observeRoot(root.shadowRoot);scanFrames(root.shadowRoot);}
                if(root.querySelectorAll){
                  var fs=root.querySelectorAll('iframe');
                  for(var i=0;i<fs.length;i++)installFrame(fs[i]);
                  var all=root.querySelectorAll('*');
                  for(var j=0;j<all.length&&j<3000;j++){
                    if(all[j].shadowRoot){
                      observeRoot(all[j].shadowRoot);
                      scanFrames(all[j].shadowRoot);
                    }
                  }
                }
              }catch(e){}
            }
            // 分离(detached)子树根:沿 parentNode/shadow host 上溯
            // 到顶,outerHTML 替换节点在父/分离根下而非 this 子树,
            // 只扫 this 会漏掉新 iframe。
            function rootOf(node){
              var cur=node,guard=0;
              while(cur&&guard++<300){
                if(cur.parentNode){cur=cur.parentNode;continue;}
                var root=null;
                try{root=cur.getRootNode?cur.getRootNode():null;}catch(e){}
                if(root&&root.host&&root.host!==cur){cur=root.host;continue;}
                break;
              }
              return cur||node;
            }
            function sanitizeAndScanRoot(node){
              if(!node)return;
              var root=rootOf(node);
              // 分离根整树扫;已连接文档只扫父子树(outerHTML
              // 替换节点所在层),不全文档重复净化。
              var target=(root&&root.nodeType!==9)?root:(node.parentNode||node);
              sanitizeNode(target,true);
              scanFrames(target);
              if(target!==node){sanitizeNode(node,true);scanFrames(node);}
            }
            function attrVal(el,name){
              try{
                if(!el.getAttribute)return null;
                return el.getAttribute(name);
              }catch(e){return null;}
            }
            function stripAttr(el,name){
              try{if(el.removeAttribute)el.removeAttribute(name);}catch(e){}
            }
            function urlAttrBad(el,tag){
              var v;
              if(tag==='iframe'||tag==='frame'){
                if(attrVal(el,'srcdoc')!==null)stripAttr(el,'srcdoc');
                v=attrVal(el,'src');
                if(v!==null&&v!==''&&!checked(v,'frame'))stripAttr(el,'src');
              }else if(tag==='script'){
                v=attrVal(el,'src');
                if(v!==null&&v!==''&&!checked(v,'script'))stripAttr(el,'src');
              }else if(tag==='link'){
                v=attrVal(el,'href');
                var rel=(attrVal(el,'rel')||'').toLowerCase();
                if(v!==null&&v!==''&&(!checked(v,'sub')||
                    ((rel.indexOf('stylesheet')>=0||rel.indexOf('preload')>=0||
                      rel.indexOf('modulepreload')>=0)&&/^data:/i.test(v.trim())))){
                  stripAttr(el,'href');
                }
              }else if(tag==='img'||tag==='input'||tag==='source'||
                       tag==='video'||tag==='audio'||tag==='track'){
                v=attrVal(el,'src');
                if(v!==null&&v!==''&&!checked(v,'sub'))stripAttr(el,'src');
                v=attrVal(el,'srcset');
                if(v!==null&&v!==''&&srcsetBad(v))stripAttr(el,'srcset');
                v=attrVal(el,'poster');
                if(v!==null&&v!==''&&!checked(v,'sub'))stripAttr(el,'poster');
              }else if(tag==='embed'){
                v=attrVal(el,'src');
                if(v!==null&&v!==''&&!checked(v,'frame'))stripAttr(el,'src');
              }else if(tag==='object'){
                v=attrVal(el,'data');
                if(v!==null&&v!==''&&!checked(v,'frame'))stripAttr(el,'data');
              }else if(tag==='form'){
                v=attrVal(el,'action');
                if(v!==null&&v!==''&&!checked(v,'form'))stripAttr(el,'action');
              }else if(tag==='button'||tag==='input'){
                v=attrVal(el,'formaction');
                if(v!==null&&v!==''&&!checked(v,'form'))stripAttr(el,'formaction');
              }else if(tag==='base'){
                v=attrVal(el,'href');
                if(v!==null&&v!==''&&!checked(v,'nav'))stripAttr(el,'href');
              }else if(tag==='meta'){
                var he=(attrVal(el,'http-equiv')||'').toLowerCase();
                if(he==='refresh'){
                  var content=attrVal(el,'content')||'';
                  var m=content.match(/url\s*=\s*(.+)/i);
                  if(m){
                    var target=m[1].trim();
                    if(target.length>1&&(target.charAt(0)==="'"||target.charAt(0)==='"')&&target.charAt(target.length-1)===target.charAt(0))target=target.slice(1,-1);
                    if(!checked(target,'nav')){
                    stripAttr(el,'content');
                  }
                  }
                }
              }
              if(tag==='a'||tag==='area'){
                v=attrVal(el,'ping');
                if(v){
                  var pings=v.trim().split(/\s+/),bad=false;
                  for(var i=0;i<pings.length;i++){
                    if(pings[i]&&!checked(pings[i],'connect'))bad=true;
                  }
                  if(bad)stripAttr(el,'ping');
                }
              }
              var bg=attrVal(el,'background');
              if(bg!==null&&bg!==''&&!checked(bg,'sub'))stripAttr(el,'background');
              var xl=null;
              try{
                if(el.getAttributeNS)xl=el.getAttributeNS('http://www.w3.org/1999/xlink','href');
              }catch(e){}
              if(xl!==null&&xl!==''&&!checked(xl,'sub')){
                try{el.removeAttributeNS('http://www.w3.org/1999/xlink','href');}catch(e){}
              }
            }
            function srcsetBad(v){
              var s=String(v);
              if(/^\s*data:/i.test(s))return false;
              var parts=s.split(',');
              for(var i=0;i<parts.length;i++){
                var tok=parts[i].trim().split(/\s+/)[0];
                if(tok&&!checked(tok,'sub'))return true;
              }
              return false;
            }
            function sanitizeNode(root,deep){
              try{
                if(!root||root.nodeType!==1&&root.nodeType!==9&&root.nodeType!==11)return;
                if(root.nodeType===1&&root.tagName){
                  urlAttrBad(root,root.tagName.toLowerCase());
                }
                if(!deep)return;
                if(root.shadowRoot)sanitizeNode(root.shadowRoot,true);
                if(root.content&&root.tagName&&root.tagName.toLowerCase()==='template'){
                  sanitizeNode(root.content,true);
                }
                if(root.querySelectorAll){
                  var all=root.querySelectorAll('*');
                  for(var i=0;i<all.length;i++){
                    if(all[i].tagName)urlAttrBad(all[i],all[i].tagName.toLowerCase());
                    if(all[i].shadowRoot)sanitizeNode(all[i].shadowRoot,true);
                    if(all[i].content&&all[i].tagName&&
                       all[i].tagName.toLowerCase()==='template'){
                      sanitizeNode(all[i].content,true);
                    }
                  }
                }
              }catch(e){}
            }
            function sanitizeArgs(args){
              for(var i=0;i<args.length;i++){
                if(args[i]&&typeof args[i]==='object')sanitizeNode(args[i],true);
              }
            }
            var nativeInnerHtmlSet=null,nativeInnerHtmlGet=null;
            try{
              var ihDesc=O.getOwnPropertyDescriptor(win.Element.prototype,'innerHTML');
              if(ihDesc){nativeInnerHtmlSet=ihDesc.set;nativeInnerHtmlGet=ihDesc.get;}
            }catch(e){}
            function sanitizeHtmlString(html){
              var s=String(html);
              try{
                var doc=win.document;
                if(!doc||!doc.createElement)return s;
                var tpl=doc.createElement('template');
                if(nativeInnerHtmlSet)nativeInnerHtmlSet.call(tpl,s);
                else tpl.innerHTML=s;
                var before=nativeInnerHtmlGet?nativeInnerHtmlGet.call(tpl):tpl.innerHTML;
                sanitizeNode(tpl.content,true);
                var after=nativeInnerHtmlGet?nativeInnerHtmlGet.call(tpl):tpl.innerHTML;
                // 无坏节点时回原串,不改变页面标记语义;有坏节点
                // 才用净化后序列化串。
                return before===after?s:after;
              }catch(e){return '';}
            }
            function wrapInsert(proto,name){
              if(!proto||!proto[name])return;
              var nativeM=proto[name];
              lock(proto,name,function(){
                sanitizeArgs(arguments);
                var r=nativeM.apply(this,arguments);
                for(var i=0;i<arguments.length;i++){
                  if(arguments[i]&&typeof arguments[i]==='object'){
                    sanitizeAndScanRoot(arguments[i]);
                  }
                }
                sanitizeAndScanRoot(this);
                return r;
              });
            }
            function wrapHtmlSetter(proto,prop){
              if(!proto)return;
              var d=null;
              try{d=O.getOwnPropertyDescriptor(proto,prop);}catch(e){}
              if(!d||!d.set)return;
              var nativeSet=d.set;
              try{
                O.defineProperty(proto,prop,{
                  get:d.get,
                  set:function(v){
                    var s=sanitizeHtmlString(v);
                    // outerHTML 新节点落在父节点/分离根下:设置前
                    // 记根,设置后整根净化+帧同步安装守卫(含
                    // detached 子树 iframe),不只扫 this。
                    var rootBefore=rootOf(this);
                    nativeSet.call(this,s);
                    sanitizeAndScanRoot(rootBefore);
                    sanitizeAndScanRoot(this);
                  },
                  configurable:false,enumerable:d.enumerable
                });
                var nd=O.getOwnPropertyDescriptor(proto,prop);
                if(!nd||nd.configurable!==false)failures.push(prop);
              }catch(e){failures.push(prop);}
            }
            try{
              if(win.HTMLIFrameElement&&win.HTMLIFrameElement.prototype){
                var IFP=win.HTMLIFrameElement.prototype;
                if(nativeCW){
                  try{
                    O.defineProperty(IFP,'contentWindow',{
                      get:function(){
                        var w=nativeCW.call(this);
                        try{install(w);}catch(e){}
                        return w;
                      },
                      configurable:false,enumerable:true
                    });
                  }catch(e){failures.push('contentWindow');}
                }
                if(nativeCD){
                  try{
                    O.defineProperty(IFP,'contentDocument',{
                      get:function(){
                        var d=nativeCD.call(this);
                        try{if(d)install(d.defaultView);}catch(e){}
                        return d;
                      },
                      configurable:false,enumerable:true
                    });
                  }catch(e){failures.push('contentDocument');}
                }
              }
              // URL 属性 property setter 同 setAttribute 口径:
              // 一次求值、绝对化后传原生,非白名单拒绝赋值。
              var urlProps=[
                ['HTMLIFrameElement','src','frame'],
                ['HTMLFrameElement','src','frame'],
                ['HTMLScriptElement','src','script'],
                ['HTMLLinkElement','href','sub'],
                ['HTMLImageElement','src','sub'],
                ['HTMLInputElement','src','sub'],
                ['HTMLInputElement','formAction','form'],
                ['HTMLButtonElement','formAction','form'],
                ['HTMLFormElement','action','form'],
                ['HTMLEmbedElement','src','frame'],
                ['HTMLObjectElement','data','frame'],
                ['HTMLMediaElement','src','sub'],
                ['HTMLSourceElement','src','sub'],
                ['HTMLTrackElement','src','sub'],
                ['HTMLVideoElement','poster','sub'],
                ['HTMLBaseElement','href','nav'],
                ['HTMLAnchorElement','ping','connect'],
                ['HTMLAnchorElement','href','nav'],
                ['HTMLAreaElement','href','nav']
              ];
              urlProps.forEach(function(spec){
                var ctor=win[spec[0]];
                if(!ctor||!ctor.prototype)return;
                var d=null;
                try{d=O.getOwnPropertyDescriptor(ctor.prototype,spec[1]);}catch(e){}
                if(!d||!d.set){
                  // iframe src setter 无从安装即 fail-closed,不留
                  // 无校验赋值面。
                  if(spec[0]==='HTMLIFrameElement'&&spec[1]==='src'){
                    failures.push('HTMLIFrameElement.src');
                  }
                  return;
                }
                var nativeSet=d.set,nativeGet=d.get,purpose=spec[2];
                var isFrameSrc=(spec[0]==='HTMLIFrameElement'||spec[0]==='HTMLFrameElement')&&spec[1]==='src';
                try{
                  O.defineProperty(ctor.prototype,spec[1],{
                    get:nativeGet,
                    set:function(v){
                      if(v===undefined||v===null||String(v)===''){
                        var r0=nativeSet.call(this,'');
                        if(isFrameSrc)installFrame(this);
                        return r0;
                      }
                      // link href property 路径同 attr 口径(A7):
                      // rel=stylesheet/preload/modulepreload 时
                      // data: 一律拒,先设 rel 再设 href 不绕过。
                      if(spec[0]==='HTMLLinkElement'&&spec[1]==='href'){
                        var relNow='';
                        try{relNow=((this.getAttribute&&this.getAttribute('rel'))||this.rel||'').toLowerCase();}catch(e){}
                        if((relNow.indexOf('stylesheet')>=0||
                            relNow.indexOf('preload')>=0||
                            relNow.indexOf('modulepreload')>=0)&&
                           /^data:/i.test(String(v).trim()))return;
                      }
                      var abs=checked(v,purpose);
                      if(!abs)return;
                      var r=nativeSet.call(this,abs);
                      // src 设置后同步给帧窗注入守卫:页面随即经
                      // frames[]/contentWindow 访问前守卫已在。
                      if(isFrameSrc)installFrame(this);
                      return r;
                    },
                    configurable:false,enumerable:d.enumerable
                  });
                  var nd2=O.getOwnPropertyDescriptor(ctor.prototype,spec[1]);
                  if(isFrameSrc&&(!nd2||nd2.configurable!==false)){
                    failures.push(spec[0]+'.'+spec[1]);
                  }
                }catch(e){failures.push(spec[0]+'.'+spec[1]);}
              });
              // link rel property setter 同 attr 口径(A7):
              // href 已是 data: 时改 rel 为 stylesheet/
              // preload/modulepreload 一律拒,先设 href 再
              // 设 rel 不绕过。
              if(win.HTMLLinkElement&&win.HTMLLinkElement.prototype){
                var relD=null;
                try{relD=O.getOwnPropertyDescriptor(win.HTMLLinkElement.prototype,'rel');}catch(e){}
                if(relD&&relD.set){
                  var nativeRelSet=relD.set;
                  try{
                    O.defineProperty(win.HTMLLinkElement.prototype,'rel',{
                      get:relD.get,
                      set:function(v){
                        var relNew=String(v).toLowerCase();
                        var hrefNow='';
                        try{hrefNow=(this.getAttribute&&this.getAttribute('href'))||'';}catch(e){}
                        if((relNew.indexOf('stylesheet')>=0||
                            relNew.indexOf('preload')>=0||
                            relNew.indexOf('modulepreload')>=0)&&
                           /^data:/i.test(hrefNow.trim()))return;
                        return nativeRelSet.call(this,v);
                      },
                      configurable:false,enumerable:relD.enumerable
                    });
                  }catch(e){failures.push('HTMLLinkElement.rel');}
                }
              }
              ['HTMLImageElement','HTMLSourceElement'].forEach(function(name){
                var ctor=win[name];
                if(!ctor||!ctor.prototype)return;
                var d=null;
                try{d=O.getOwnPropertyDescriptor(ctor.prototype,'srcset');}catch(e){}
                if(!d||!d.set)return;
                var nativeSet=d.set;
                try{
                  O.defineProperty(ctor.prototype,'srcset',{
                    get:d.get,
                    set:function(v){
                      var s=String(v);
                      if(s&&srcsetBad(s))return;
                      return nativeSet.call(this,s);
                    },
                    configurable:false,enumerable:d.enumerable
                  });
                }catch(e){failures.push(name+'.srcset');}
              });
              if(win.HTMLIFrameElement&&win.HTMLIFrameElement.prototype){
                var sdD=null;
                try{sdD=O.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype,'srcdoc');}catch(e){}
                if(!sdD||!sdD.set)failures.push('HTMLIFrameElement.srcdoc');
                if(sdD&&sdD.set){
                  try{
                    O.defineProperty(win.HTMLIFrameElement.prototype,'srcdoc',{
                      get:sdD.get,set:function(v){return;},
                      configurable:false,enumerable:sdD.enumerable
                    });
                  }catch(e){failures.push('srcdoc');}
                }
              }
              if(win.Element&&win.Element.prototype){
                var EP=win.Element.prototype;
                function attrAllowed(tag,n,v,el){
                  if(tag==='iframe'||tag==='frame'){
                    if(n==='srcdoc')return false;
                    if(n==='src')return v===''||!!checked(v,'frame');
                  }
                  if(tag==='script'&&n==='src')return v===''||!!checked(v,'script');
                  if(tag==='link'&&n==='href'){
                    if(v===''||!checked(v,'sub'))return v==='';
                    var rel2=((el&&el.getAttribute&&el.getAttribute('rel'))||'').toLowerCase();
                    if((rel2.indexOf('stylesheet')>=0||rel2.indexOf('preload')>=0||
                        rel2.indexOf('modulepreload')>=0)&&/^data:/i.test(v.trim()))return false;
                    return true;
                  }
                  if(tag==='link'&&n==='rel'){
                    var href2=(el&&el.getAttribute&&el.getAttribute('href'))||'';
                    var rel3=v.toLowerCase();
                    if((rel3.indexOf('stylesheet')>=0||rel3.indexOf('preload')>=0||
                        rel3.indexOf('modulepreload')>=0)&&/^data:/i.test(href2.trim()))return false;
                    return true;
                  }
                  if((tag==='a'||tag==='area')&&n==='href'){
                    return v===''||v.charAt(0)==='#'||!!checked(v,'nav');
                  }
                  if(tag==='meta'&&(n==='content'||n==='http-equiv')){
                    var he2=(n==='http-equiv'?v:((el&&el.getAttribute&&el.getAttribute('http-equiv'))||'')).toLowerCase();
                    if(he2!=='refresh')return true;
                    var content2=n==='content'?v:((el&&el.getAttribute&&el.getAttribute('content'))||'');
                    var mm=content2.match(/url\s*=\s*(.+)/i);
                    if(!mm)return true;
                    var target2=mm[1].trim();
                    if(target2.length>1&&(target2.charAt(0)==="'"||target2.charAt(0)==='"')&&target2.charAt(target2.length-1)===target2.charAt(0))target2=target2.slice(1,-1);
                    return !!checked(target2,'nav');
                  }
                  if((tag==='img'||tag==='input'||tag==='source'||tag==='video'||
                      tag==='audio'||tag==='track')&&n==='src'){
                    return v===''||!!checked(v,'sub');
                  }
                  if((tag==='img'||tag==='source')&&n==='srcset'){
                    return v===''||!srcsetBad(v);
                  }
                  if(tag==='video'&&n==='poster')return v===''||!!checked(v,'sub');
                  if(tag==='embed'&&n==='src')return v===''||!!checked(v,'frame');
                  if(tag==='object'&&n==='data')return v===''||!!checked(v,'frame');
                  if(tag==='form'&&n==='action')return v===''||!!checked(v,'form');
                  if((tag==='button'||tag==='input')&&n==='formaction'){
                    return v===''||!!checked(v,'form');
                  }
                  if(tag==='base'&&n==='href')return v===''||!!checked(v,'nav');
                  if((tag==='a'||tag==='area')&&n==='ping'){
                    if(!v)return true;
                    var parts=v.trim().split(/\s+/);
                    for(var i=0;i<parts.length;i++){
                      if(parts[i]&&!checked(parts[i],'connect'))return false;
                    }
                    return true;
                  }
                  if(n==='background')return v===''||!!checked(v,'sub');
                  if(n==='href'&&(tag==='use'||tag==='image')){
                    return v===''||v.charAt(0)==='#'||!!checked(v,'sub');
                  }
                  return true;
                }
                var nativeSetAttr=EP.setAttribute;
                if(nativeSetAttr){
                  lock(EP,'setAttribute',function(name,value){
                    var n=String(name).toLowerCase();
                    var v=String(value);
                    var tag=this&&this.tagName?this.tagName.toLowerCase():'';
                    if(!attrAllowed(tag,n,v,this))return;
                    var r=nativeSetAttr.call(this,n,v);
                    if(tag==='iframe'&&n==='src')installFrame(this);
                    return r;
                  });
                }
                if(EP.setAttributeNS){
                  var nativeSetAttrNS=EP.setAttributeNS;
                  lock(EP,'setAttributeNS',function(ns,name,value){
                    var q=String(name);
                    var local=q.indexOf(':')>=0?q.split(':').pop().toLowerCase():q.toLowerCase();
                    var v=String(value);
                    var tag=this&&this.tagName?this.tagName.toLowerCase():'';
                    if(!attrAllowed(tag,local,v,this))return;
                    var r=nativeSetAttrNS.call(this,ns,q,v);
                    if(tag==='iframe'&&local==='src')installFrame(this);
                    return r;
                  });
                }
                ['setAttributeNode','setAttributeNodeNS'].forEach(function(m){
                  if(!EP[m])return;
                  var nativeM=EP[m];
                  lock(EP,m,function(attr){
                    try{
                      var local=String(attr.localName||attr.name||'').toLowerCase();
                      var v=String(attr.value);
                      var tag=this&&this.tagName?this.tagName.toLowerCase():'';
                      if(!attrAllowed(tag,local,v,this))return null;
                    }catch(e){return null;}
                    var r=nativeM.apply(this,arguments);
                    if(this&&this.tagName&&this.tagName.toLowerCase()==='iframe')installFrame(this);
                    return r;
                  });
                });
                if(win.NamedNodeMap&&win.NamedNodeMap.prototype){
                  var NMP=win.NamedNodeMap.prototype;
                  ['setNamedItem','setNamedItemNS'].forEach(function(m){
                    if(!NMP[m])return;
                    var nativeNM=NMP[m];
                    lock(NMP,m,function(attr){
                      try{
                        var owner=this&&this.ownerElement;
                        var local2=String(attr.localName||attr.name||'').toLowerCase();
                        var tag2=owner&&owner.tagName?owner.tagName.toLowerCase():'';
                        if(!attrAllowed(tag2,local2,String(attr.value),owner))return null;
                      }catch(e){return null;}
                      var r=nativeNM.apply(this,arguments);
                      try{
                        var ow=this&&this.ownerElement;
                        if(ow&&ow.tagName&&ow.tagName.toLowerCase()==='iframe')installFrame(ow);
                      }catch(e){}
                      return r;
                    });
                  });
                }
                wrapHtmlSetter(EP,'innerHTML');
                wrapHtmlSetter(EP,'outerHTML');
                if(EP.insertAdjacentHTML){
                  var nativeIAH=EP.insertAdjacentHTML;
                  lock(EP,'insertAdjacentHTML',function(pos,html){
                    var p=String(pos);
                    var s=sanitizeHtmlString(html);
                    var r=nativeIAH.call(this,p,s);
                    sanitizeAndScanRoot(this);
                    return r;
                  });
                }
                if(EP.insertAdjacentElement){
                  var nativeIAE=EP.insertAdjacentElement;
                  lock(EP,'insertAdjacentElement',function(pos,el){
                    var p=String(pos);
                    sanitizeNode(el,true);
                    var r=nativeIAE.call(this,p,el);
                    scanFrames(el);
                    scanFrames(this);
                    return r;
                  });
                }
                ['append','prepend','replaceChildren','before','after','replaceWith'].forEach(function(m){
                  wrapInsert(EP,m);
                });
                if(EP.attachShadow){
                  var nativeAttach=EP.attachShadow;
                  lock(EP,'attachShadow',function(init){
                    var root=nativeAttach.apply(this,arguments);
                    try{
                      sanitizeNode(root,true);
                      observeRoot(root);
                      scanFrames(root);
                    }catch(e){}
                    return root;
                  });
                }
              }
              if(win.CharacterData&&win.CharacterData.prototype){
                ['before','after','replaceWith'].forEach(function(m){
                  wrapInsert(win.CharacterData.prototype,m);
                });
              }
              if(win.DocumentFragment&&win.DocumentFragment.prototype){
                ['append','prepend','replaceChildren'].forEach(function(m){
                  wrapInsert(win.DocumentFragment.prototype,m);
                });
              }
              if(win.ShadowRoot&&win.ShadowRoot.prototype){
                ['append','prepend','replaceChildren'].forEach(function(m){
                  wrapInsert(win.ShadowRoot.prototype,m);
                });
                wrapHtmlSetter(win.ShadowRoot.prototype,'innerHTML');
              }
              if(win.Node&&win.Node.prototype){
                ['appendChild','insertBefore','replaceChild'].forEach(function(m){
                  wrapInsert(win.Node.prototype,m);
                });
              }
              if(win.Document&&win.Document.prototype){
                var DP=win.Document.prototype;
                ['append','prepend','replaceChildren'].forEach(function(m){
                  wrapInsert(DP,m);
                });
                ['write','writeln'].forEach(function(m){
                  if(!DP[m])return;
                  var nativeM=DP[m];
                  lock(DP,m,function(){
                    var args=[];
                    for(var i=0;i<arguments.length;i++){
                      args.push(sanitizeHtmlString(arguments[i]));
                    }
                    return nativeM.apply(this,args);
                  });
                });
                if(DP.createElement){
                  var nativeCE=DP.createElement;
                  lock(DP,'createElement',function(tag){
                    var t=String(tag);
                    var el=nativeCE.apply(this,[t].concat(
                      Array.prototype.slice.call(arguments,1)));
                    return el;
                  },false);
                }
              }
              if(win.Range&&win.Range.prototype){
                var RP=win.Range.prototype;
                ['insertNode','surroundContents'].forEach(function(m){
                  wrapInsert(RP,m);
                });
                ['extractContents','cloneContents'].forEach(function(m){
                  if(!RP[m])return;
                  var nativeM=RP[m];
                  lock(RP,m,function(){
                    var frag=nativeM.apply(this,arguments);
                    sanitizeNode(frag,true);
                    return frag;
                  });
                });
                if(RP.createContextualFragment){
                  var nativeCCF=RP.createContextualFragment;
                  lock(RP,'createContextualFragment',function(html){
                    var s=sanitizeHtmlString(html);
                    var frag=nativeCCF.call(this,s);
                    sanitizeNode(frag,true);
                    return frag;
                  });
                }
              }
              if(win.DOMParser&&win.DOMParser.prototype&&win.DOMParser.prototype.parseFromString){
                var nativeParse=win.DOMParser.prototype.parseFromString;
                lock(win.DOMParser.prototype,'parseFromString',function(str,type){
                  var s=String(str),t=String(type);
                  var doc=nativeParse.call(this,s,t);
                  try{
                    sanitizeNode(doc,true);
                    if(doc.defaultView)install(doc.defaultView);
                  }catch(e){}
                  return doc;
                });
              }
              if(win.DocumentImplementation&&win.DocumentImplementation.prototype&&
                 win.DocumentImplementation.prototype.createHTMLDocument){
                var nativeCHD=win.DocumentImplementation.prototype.createHTMLDocument;
                lock(win.DocumentImplementation.prototype,'createHTMLDocument',function(){
                  var doc=nativeCHD.apply(this,arguments);
                  try{
                    if(doc.defaultView)install(doc.defaultView);
                    sanitizeNode(doc,true);
                  }catch(e){}
                  return doc;
                });
              }
              if(win.HTMLFormElement&&win.HTMLFormElement.prototype){
                var FP=win.HTMLFormElement.prototype;
                ['submit','requestSubmit'].forEach(function(m){
                  if(!FP[m])return;
                  var nativeM=FP[m];
                  lock(FP,m,function(submitter){
                    var action='';
                    try{
                      if(submitter&&submitter.formAction)action=String(submitter.formAction);
                    }catch(e){}
                    if(!action){
                      try{action=String(this.action||'');}catch(e){}
                    }
                    if(action&&!checked(action,'form'))blocked();
                    return nativeM.apply(this,arguments);
                  });
                });
              }
            }catch(e){failures.push('domGuard');}
            // 表单/锚点原生提交与点击:capture 先于页面监听校验,
            // 重定向跳由 CSP form-action 与原生导航拦截兜底。
            try{
              win.addEventListener('submit',function(ev){
                try{
                  var form=ev.target;
                  try{
                    var path=ev.composedPath&&ev.composedPath();
                    if(path&&path[0])form=path[0];
                  }catch(e){}
                  var action='';
                  if(ev.submitter&&ev.submitter.formAction){
                    action=String(ev.submitter.formAction);
                  }
                  if(!action&&form)action=String(form.action||'');
                  if(action&&!checked(action,'form')){
                    ev.preventDefault();ev.stopPropagation();
                  }
                }catch(e){
                  try{ev.preventDefault();}catch(x){}
                }
              },true);
              win.addEventListener('click',function(ev){
                try{
                  var node=ev.target;
                  try{
                    var path=ev.composedPath&&ev.composedPath();
                    if(path&&path[0])node=path[0];
                  }catch(e){}
                  var anchor=null;
                  while(node&&node!==win.document){
                    if(node.tagName&&(node.tagName.toLowerCase()==='a'||
                       node.tagName.toLowerCase()==='area')){
                      anchor=node;break;
                    }
                    node=node.parentNode||(node.getRootNode&&node.getRootNode().host);
                  }
                  if(!anchor)return;
                  var href=String(anchor.href||'');
                  if(!href)return;
                  if(href.indexOf(win.location.href.split('#')[0]+'#')===0)return;
                  if(!checked(href,'nav')){
                    ev.preventDefault();ev.stopPropagation();
                  }
                }catch(e){}
              },true);
            }catch(e){failures.push('eventGuard');}
            if(win.open){
              var nativeOpen=win.open;
              var guardedOpen=function(u){
                var abs=null;
                if(u===undefined||u===null||String(u)===''){
                  abs='about:blank';
                }else{
                  abs=checked(u,'nav');
                  if(!abs)return null;
                }
                var args=[abs].concat(Array.prototype.slice.call(arguments,1));
                var w=nativeOpen.apply(win,args);
                try{if(w)install(w);}catch(e){}
                return w;
              };
              lockBoth('open',guardedOpen);
            }
            try{
              if(win.Location&&win.Location.prototype){
                var LP=win.Location.prototype;
                ['assign','replace'].forEach(function(m){
                  if(!LP[m])return;
                  var nativeM=LP[m];
                  lock(LP,m,function(u){
                    var abs=checked(u,'nav');
                    if(!abs)blocked();
                    return nativeM.call(this,abs);
                  },false);
                });
                var hrefD=null;
                try{hrefD=O.getOwnPropertyDescriptor(LP,'href');}catch(e){}
                if(hrefD&&hrefD.set){
                  var nativeHrefSet=hrefD.set;
                  try{
                    O.defineProperty(LP,'href',{
                      get:hrefD.get,
                      set:function(v){
                        var abs=checked(v,'nav');
                        if(!abs)blocked();
                        return nativeHrefSet.call(this,abs);
                      },
                      configurable:false,enumerable:hrefD.enumerable
                    });
                  }catch(e){}
                }
              }
              if(win.History&&win.History.prototype){
                ['pushState','replaceState'].forEach(function(m){
                  if(!win.History.prototype[m])return;
                  var nativeM=win.History.prototype[m];
                  lock(win.History.prototype,m,function(state,title,url){
                    if(url!==undefined&&url!==null&&String(url)!==''){
                      var abs=checked(url,'nav');
                      if(!abs)blocked();
                      return nativeM.call(this,state,title,abs);
                    }
                    return nativeM.apply(this,arguments);
                  },false);
                });
              }
            }catch(e){}
            installCsp();
            try{
              if(win.document)observeRoot(win.document);
              scanFrames(win.document);
            }catch(e){}
            if(failures.length)throw new Error('guard install failed: '+failures.join(','));
            lock(win,'__dshTrafficGuard',1);
            if(failures.length)throw new Error('guard flag lock failed');
            if(installedWins)installedWins.add(win);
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
    private val guards = mutableListOf<(String, Boolean) -> Boolean>()
    private var installed = false

    @Synchronized
    fun install(guard: (String, Boolean) -> Boolean): () -> Unit {
        if (!installed) {
            val controller = ServiceWorkerController.getInstance()
            try {
                controller.setServiceWorkerClient(object : ServiceWorkerClient() {
                    override fun shouldInterceptRequest(request: WebResourceRequest): android.webkit.WebResourceResponse? {
                        val url = request.url.toString()
                        val allowed = synchronized(this@ServiceWorkerGuard) {
                            if (guards.size == 1) {
                                try { guards[0](url, request.isForMainFrame) } catch (_: Exception) { false }
                            } else {
                                false
                            }
                        }
                        return if (allowed) null else android.webkit.WebResourceResponse(
                            "text/plain", "utf-8", java.io.ByteArrayInputStream(ByteArray(0)),
                        )
                    }
                })
            } catch (e: Exception) {
                // 安装失败恢复原客户端后上抛,调用方 fail-closed
                // 不加载页面;恢复亦失败时保留 installed 状态
                // (守卫表空=全拦),下次 install 复用本客户端,
                // 不假报已卸载丢句柄。
                try {
                    controller.setServiceWorkerClient(null)
                    installed = false
                } catch (_: Exception) {
                    installed = true
                }
                throw e
            }
            installed = true
        }
        guards.add(guard)
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        return {
            if (!done.get()) {
                synchronized(this) {
                    if (!done.get()) {
                        guards.remove(guard)
                        try {
                            if (guards.isEmpty() && installed) {
                                // 公开 API 无原客户端 getter,卸载置 null
                                // 恢复默认(本应用别处不装 SW 客户端)。
                                ServiceWorkerController.getInstance()
                                    .setServiceWorkerClient(null)
                                installed = false
                            }
                            done.set(true)
                        } catch (e: Exception) {
                            // 卸载失败恢复登记可重试,不丢句柄。
                            if (!guards.contains(guard)) guards.add(guard)
                            throw e
                        }
                    }
                }
            }
        }
    }

    /** 安装失败保留的全拦客户端清理:无活守卫时重试恢复
     *  默认客户端,成功才算 SW 已卸载;失败保留状态可重试,
     *  调用方不得记墓碑假结算。已有活守卫时客户端已交接
     *  给活守卫(单守卫按其门判、多守卫全拦),失败孤儿
     *  结算不摘客户端——否则重开守卫在场时 clear 永久
     *  拒绝自锁,孤儿与新面互等。 */
    @Synchronized
    fun clearFailedInstall(): Boolean {
        if (guards.isNotEmpty()) return true
        if (!installed) return true
        return try {
            ServiceWorkerController.getInstance().setServiceWorkerClient(null)
            installed = false
            true
        } catch (_: Exception) {
            false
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
            if (loginDestroyed) return
            // teardown 交接重试:SW 卸载/失败清理/WebView 销毁
            // 任一未确认时 watchdog 不退出,周期重试 teardown
            // 直到结算(孤儿不因无面/门开无 watchdog 待永久)。
            if (teardownPending) {
                // teardownLogin 自带退避续排,watchdog 不再补
                // 发(A3 去重双发)。
                teardownLogin(!gateOpenNow(), fromWatchdog = true)
                return
            }
            if (webView == null && children.isEmpty() &&
                orphanedWebViews.isEmpty()
            ) return
            if (!gateOpenNow()) {
                destroyForGate(fromWatchdog = true)
                return
            }
            handler.postDelayed(this, 250)
        }
    }
    private var loginDestroyed = false
    private var swUninstalled = false
    private var swInstallFailed = false
    // 登记前失败待条件墓碑:teardown 确认后以登记字段结算,
    // watchdog 异步重试成功亦走此路,不只 init 同步路径。
    private var pendingBaseTombstone: (() -> Unit)? = null
    private var teardownPending = false
    // teardown 重试退避/帽(A3):500ms→30s,总时长 10min
    // 后停重试保留登记/pending 不假结算;人工重试
    // (destroyMatching/dispose)重置窗口。
    private var teardownRetryDelayMs = 500L
    private var teardownRetryDeadlineMs = 0L
    private var teardownCapExhausted = false
    // 建面半成品销毁失败保留句柄,teardown 重试;未确认销毁前
    // 不记墓碑假结算。
    private val orphanedWebViews = mutableListOf<WebView>()
    private var gateMessageShown = false
    private var statusView: TextView? = null
    // 白屏自愈(真机 2.6.53):云测同包渲染正常,真机存量
    // profile 旧 SW/缓存或网络拦 JS chunk 时 SPA 白屏且无
    // 任何提示。onPageFinished 后查正文,空白则清 SW/缓存
    // 自动重载一次,仍空白显示可见重试+网络提示,不再无声白。
    @Volatile private var loginProfileId: String? = null
    private var blankAutoReloaded = false
    private var subresourceErrors = 0
    private fun showStatus(text: String, retry: Boolean = false) {
        handler.post {
            val tv = statusView ?: TextView(context).apply {
                setPadding(48, 48, 48, 48); textSize = 16f
                setBackgroundColor(0xFFFFFFFF.toInt())
                container.addView(this, FrameLayout.LayoutParams(-1, -2))
                statusView = this
            }
            tv.text = text
            tv.setOnClickListener(if (retry) {
                {
                    blankAutoReloaded = false
                    webView?.let { wv ->
                        try { wv.clearCache(true) } catch (_: Exception) { }
                        wv.settings.cacheMode = WebSettings.LOAD_NO_CACHE
                        wv.reload()
                    }
                    showStatus("正在加载登录页…")
                }
            } else null)
            tv.visibility = View.VISIBLE
            container.bringChildToFront(tv)
        }
    }
    private fun hideStatus() { handler.post { statusView?.visibility = View.GONE } }

    // 销毁可重试:任一步失败保留 WebView/子窗/SW 句柄与登记,
    // 不 unregister 丢弃;销毁前关活 WS/EventSource/XHR/fetch。
    private fun teardownLogin(
        showMessage: Boolean,
        fromWatchdog: Boolean = false,
    ): Boolean {
        if (loginDestroyed) return true
        if (teardownCapExhausted && !fromWatchdog) {
            // 帽后人工重试:重置退避窗口再试(A3)。
            teardownCapExhausted = false
            teardownRetryDelayMs = 500L
            teardownRetryDeadlineMs = 0L
        }
        handler.removeCallbacks(gateWatchdog)
        var ok = true
        if (!swUninstalled) {
            try {
                if (swInstallFailed) {
                    if (!ServiceWorkerGuard.clearFailedInstall()) {
                        ok = false
                    } else {
                        swInstallFailed = false
                        swUninstalled = true
                    }
                } else {
                    uninstallSw?.invoke()
                    swUninstalled = true
                    uninstallSw = null
                }
            } catch (_: Exception) { ok = false }
        }
        for (c in orphanedWebViews.toList()) {
            try {
                c.evaluateJavascript(
                    "try{window.__dshCloseLive&&window.__dshCloseLive()}catch(e){}",
                    null,
                )
            } catch (_: Exception) { }
            try {
                c.stopLoading(); container.removeView(c); c.destroy()
                orphanedWebViews.remove(c)
            } catch (_: Exception) { ok = false }
        }
        for (c in children.toList()) {
            try {
                c.evaluateJavascript(
                    "try{window.__dshCloseLive&&window.__dshCloseLive()}catch(e){}",
                    null,
                )
            } catch (_: Exception) { }
            try {
                c.stopLoading(); container.removeView(c); c.destroy()
                children.remove(c)
            } catch (_: Exception) { ok = false }
        }
        webView?.let { wv ->
            try {
                wv.evaluateJavascript(
                    "try{window.__dshCloseLive&&window.__dshCloseLive()}catch(e){}",
                    null,
                )
            } catch (_: Exception) { }
            try {
                wv.stopLoading(); container.removeView(wv); wv.destroy()
                webView = null
            } catch (_: Exception) { ok = false }
        }
        if (ok && (swUninstalled || uninstallSw == null && !swInstallFailed) &&
            webView == null && children.isEmpty() && orphanedWebViews.isEmpty()
        ) {
            loginDestroyed = true
            if (scopeKey != null) {
                WebViewScopeRegistry.markDestroyed(scopeKey, gateOrigin)
            } else {
                pendingBaseTombstone?.invoke()
                pendingBaseTombstone = null
            }
            if (showMessage && !gateMessageShown) {
                gateMessageShown = true
                container.addView(TextView(context).apply {
                    text = "渠道门已关闭,登录页已销毁。"
                    setPadding(48, 48, 48, 48)
                })
            }
        }
        teardownPending = !loginDestroyed
        if (loginDestroyed) {
            teardownRetryDelayMs = 500L
            teardownRetryDeadlineMs = 0L
            teardownCapExhausted = false
        }
        // 交接自带:任一调用方(destroyMatching/dispose/init/
        // watchdog)teardown 未确认都续排 watchdog 重试,
        // 不靠调用方补 post——destroyForGate 路径曾移除
        // watchdog 后无人续排,孤儿永久待结算。退避
        // 500ms→30s+总帽 10min(A3):帽后停排但保留登记/
        // pending 不假结算,人工重试重置窗口;排程前
        // removeCallbacks 去重。
        handler.removeCallbacks(gateWatchdog)
        if (teardownPending) {
            val now = System.currentTimeMillis()
            if (teardownRetryDeadlineMs == 0L) {
                teardownRetryDeadlineMs = now + 600_000L
            }
            val remaining = teardownRetryDeadlineMs - now
            if (remaining <= 0L) {
                teardownCapExhausted = true
            } else {
                handler.postDelayed(
                    gateWatchdog,
                    minOf(teardownRetryDelayMs, remaining),
                )
                teardownRetryDelayMs =
                    minOf(teardownRetryDelayMs * 2, 30_000L)
            }
        }
        return loginDestroyed
    }

    private fun destroyForGate(fromWatchdog: Boolean = false): Boolean =
        teardownLogin(true, fromWatchdog = fromWatchdog)

    private fun isPublicHttps(url: String): Boolean {
        val uri = try { URI(url) } catch (e: Exception) { return false }
        if (uri.scheme != "https" || uri.userInfo != null) return false
        if (uri.port != -1 && uri.port != 443) return false
        val host = uri.host?.lowercase() ?: return false
        if (host == "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return false
        // IPv4 字面量:只放公网段,私网/回环/链路本地拒。
        val parts = host.split(".")
        if (parts.size == 4 && parts.all { it.toIntOrNull() != null }) {
            val a = parts[0].toInt(); val b = parts[1].toInt()
            if (a == 10 || a == 127 || a == 0 || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) || (a == 169 && b == 254) || a >= 224
            ) return false
        }
        if (host.contains(":")) return false
        return host.contains(".")
    }

    private fun allowedUrl(
        url: String?, allowedHosts: List<String>, isMainFrame: Boolean = false,
    ): Boolean {
        // data/blob/about:主帧只放 about:blank,子资源 data/blob 放行。
        val scheme = try { URI(url ?: "").scheme?.lowercase() } catch (e: Exception) { null }
        if (scheme == "about") return url == "about:blank"
        if (scheme == "data" || scheme == "blob") return !isMainFrame
        if (gateChannel == "custom") {
            // custom 精确 origin 不被 IdP/验证码 CDN 白名单扩大。
            return originOfLogin(url) != null && originOfLogin(url) == gateOrigin
        }
        val uri = try { URI(url ?: "") } catch (e: Exception) { return false }
        val host = uri.host?.lowercase() ?: return false
        // IdP 精确主机+渠道域;验证码 CDN 精确主机仅非主帧
        // (子资源/验证码 iframe)放行,主帧导航到验证码域不放。
        return uri.scheme == "https" && uri.userInfo == null &&
            (uri.port == -1 || uri.port == 443) &&
            hostAllowed(host, allowedHosts, true, includeCaptcha = !isMainFrame)
    }

    // 登录面门快照:创建参数 gateEpoch 为准(缺失 fail-closed,
    // 不采纳当前 prefs 新代际),每次导航/拦截复查 master/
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
        val loginNonce = args?.get("nonce") as? String
        @Suppress("UNCHECKED_CAST")
        val allowedHosts = (args?.get("allowedHosts") as? List<String>)
            ?.map { it.lowercase().trim() }?.filter { it.isNotEmpty() }?.distinct() ?: emptyList()
        // 登录面是普通 WebView(2.6.50):不再注入 trafficGuardJs/
        // CSP、不装 SW 守卫——守卫锁 fetch/XHR/WS/Worker+severProto
        // 会掐死 muse.ai 等 SPA(白屏根因之二)。隔离靠每账号
        // 独占 profile+原生 shouldIntercept 公网 https+门控,不靠
        // JS 守卫;故不再要求 DOCUMENT_START_SCRIPT。DOM 发送面
        // 守卫不变。
        val supported = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)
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
        loginProfileId = profileId
        gateOrigin = originOfLogin(loginUrl)
        // Dart 登记 scope 的 epoch 为准:创建途中门翻转不采纳新
        // 代际,缺失 epoch 一律拒绝加载。
        gateEpochAtStart = (args?.get("gateEpoch") as? Number)?.toLong() ?: -1L
        val gateOk = gateOpenNow()
        // 预注册拒绝条件墓碑:Dart login scope 已登记,原生拒绝
        // 加载且无活面时结算 Dart track;同 base 有活面不记墓碑。
        fun markLoginDestroyedBase() {
            WebViewScopeRegistry.markDestroyedBase(
                "login", channel ?: "", accountId ?: "",
                profileId ?: "", gateEpochAtStart, gateOrigin, loginNonce,
            )
        }
        if (!supported || profileId == null || !bindingOk || !authHostsOk || !urlOk || allowedHosts.isEmpty() || !gateOk) {
            markLoginDestroyedBase()
            container.addView(TextView(context).apply {
                text = "隔离登录不可用:设备不支持多 profile、账号绑定不符、登录域不在白名单或渠道门未开启。已拒绝加载,不会使用共享 profile。"
                setPadding(48, 48, 48, 48)
            })
        } else {
            // 先登记 scope 再建面加载:失败都有登记句柄可
            // destroyMatching 重试 + watchdog 交接。
            var registered = false
            try {
                scopeKey = WebViewScopeRegistry.register(
                    WebViewScopeRegistry.Entry(
                        "login", channel ?: "", accountId ?: "",
                        profileId!!, gateEpochAtStart, origin = gateOrigin,
                        nonce = loginNonce,
                    ) { destroyForGate() },
                )
                registered = true
            } catch (e: Exception) {
                // 旧面未确认/待结算拒绝新面:未装守卫未建面,
                // teardown 确认后条件墓碑结算;未确认孤儿登记
                // + watchdog 重试,不与活旧面并发加载。
                pendingBaseTombstone = { markLoginDestroyedBase() }
                if (!teardownLogin(false)) {
                    scopeKey = WebViewScopeRegistry.registerOrphan(
                        WebViewScopeRegistry.Entry(
                            "login", channel ?: "", accountId ?: "",
                            profileId!!, gateEpochAtStart,
                            origin = gateOrigin, nonce = loginNonce,
                        ) { destroyForGate() },
                    )
                    pendingBaseTombstone = null
                    // teardownLogin 已退避续排,不补发(A3 去重)。
                }
                container.addView(TextView(context).apply {
                    text = "隔离登录不可用:旧登录页销毁未确认。已拒绝加载,不会使用共享 profile。"
                    setPadding(48, 48, 48, 48)
                })
            }
            if (registered) {
                // 登录面不装 SW 守卫(2.6.50,见 supported 处注释):
                // 登记后直接建普通 WebView 加载。
                try {
                    val wv = makeWebView(profileId!!, allowedHosts)
                    webView = wv
                    active = this
                    container.addView(wv, FrameLayout.LayoutParams(-1, -1))
                    wv.loadUrl(loginUrl!!)
                    handler.postDelayed(gateWatchdog, 250)
                } catch (e: Exception) {
                    // 建面失败:teardown 确认后墓碑结算;
                    // 未确认登记保留 + teardownLogin 退避续排。
                    teardownLogin(false)
                    container.addView(TextView(context).apply {
                        text = "隔离登录不可用:创建失败。已拒绝加载,不会使用共享 profile。"
                        setPadding(48, 48, 48, 48)
                    })
                }
            }
        }
    }


    private fun scheduleBlankCheck(view: WebView, url: String) {
        handler.postDelayed({
            if (!loginDestroyed && view === webView) view.evaluateJavascript(
                "(function(){var b=document.body;if(!b)return '0:0';" +
                    "var t=(b.innerText||'').trim();" +
                    "return t.length+':'+b.childElementCount})()",
            ) { raw ->
                val parts = (raw ?: "").trim('"').split(":")
                val textLen = parts.getOrNull(0)?.toIntOrNull() ?: -1
                val childCount = parts.getOrNull(1)?.toIntOrNull() ?: -1
                Log.i(
                    "AccountLogin",
                    "blank-check textLen=$textLen children=$childCount " +
                        "subErr=$subresourceErrors url=" +
                        url.substringBefore('?'),
                )
                if (textLen in 0..9 && childCount in 0..1) {
                    if (!blankAutoReloaded) {
                        blankAutoReloaded = true
                        showStatus("页面空白,正在清缓存重试…")
                        view.evaluateJavascript(
                            "try{if(navigator.serviceWorker){" +
                                "navigator.serviceWorker.getRegistrations()" +
                                ".then(function(rs){rs.forEach(function(r){" +
                                "r.unregister()})})}" +
                                "if(window.caches){caches.keys().then(" +
                                "function(ks){ks.forEach(function(k){" +
                                "caches.delete(k)})})}}catch(e){}",
                            null,
                        )
                        handler.postDelayed({
                            if (!loginDestroyed && view === webView) {
                                try { view.clearCache(true) } catch (_: Exception) { }
                                view.settings.cacheMode =
                                    WebSettings.LOAD_NO_CACHE
                                view.reload()
                            }
                        }, 600)
                    } else {
                        showStatus(
                            "登录页空白:多半是网络/VPN 没放行本站。" +
                                "换网络或 VPN 节点后点此重试。",
                            retry = true,
                        )
                    }
                }
            }
        }, 3000)
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun makeWebView(profileId: String, allowedHosts: List<String>): WebView {
        val wv = WebView(context)
        // 登录面普通 WebView(2.6.50):不注入 trafficGuardJs/CSP,
        // 子窗同理;流量约束只走原生 shouldIntercept+门控。
        try {
            // 必须在任何加载前绑定 profile,否则落默认 profile 串号。
            WebViewCompat.setProfile(wv, profileId)
        } catch (e: Exception) {
            // 建面半成品销毁后才抛;销毁失败保留孤儿句柄待
            // teardown 重试,不留无登记活面冒充已销毁。
            try {
                wv.stopLoading(); wv.destroy()
            } catch (_: Exception) {
                orphanedWebViews.add(wv)
            }
            throw e
        }
        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSupportMultipleWindows(true)
            javaScriptCanOpenWindowsAutomatically = true
            databaseEnabled = true
            mediaPlaybackRequiresUserGesture = false
            setSupportZoom(true)
            builtInZoomControls = true
            displayZoomControls = false
            safeBrowsingEnabled = true
            // 去掉 "; wv" 标记:部分站点对 WebView UA 直接白屏/拒登。
            userAgentString = userAgentString.replace("; wv", "")
            loadWithOverviewMode = true
            useWideViewPort = true
        }
        CookieManager.getInstance().setAcceptCookie(true)
        // 登录面第三方 cookie 开:OAuth/验证码跨站帧必需;
        // 隔离靠每账号独占 profile,不靠关第三方 cookie。
        CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true)
        wv.setDownloadListener { _, _, _, _, _ ->
            showStatus("下载已拦截。登录不需要下载,请继续在页面登录。")
        }
        wv.webViewClient = object : WebViewClient() {
            private fun allowed(url: String?, isMainFrame: Boolean = false): Boolean =
                allowedUrl(url, allowedHosts, isMainFrame)
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (!gateOpenNow()) return true
                val u = request.url.toString()
                // 登录导航放公网 https:OAuth 跳转域繁多
                // (GitHub/Facebook/微软/苹果等),白名单必死路;
                // 私网/非 https 仍拦,cookie 捕获仍只认绑定域。
                return !(allowed(u, request.isForMainFrame) || isPublicHttps(u))
            }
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
                if (allowed(request.url.toString(), request.isForMainFrame)) return null
                // 登录面子资源:站点 JS/CSS/字体在 CDN 域,全拦必白屏。
                // 只放 https GET/HEAD 公网主机(私网/localhost 拒);
                // 主帧导航与非 GET(fetch POST 等)仍严格白名单,
                // 第三方 cookie 已关,隔离不放开。
                // 登录面全公网 https 放行(含 fetch POST 到 API 域/
                // 验证码域);私网/localhost/非 https 仍拦。
                if (isPublicHttps(request.url.toString())) return null
                return empty
            }
            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                if (!gateOpenNow() || !(allowed(url, true) || isPublicHttps(url))) { view.stopLoading(); return }
                showStatus("正在加载登录页…")
            }
            override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                // 渲染进程退出后该 WebView 不可复用:摘面+可见提示,
                // 返回重进新建;teardown 仍负责销毁句柄结算。
                Log.w("AccountLogin", "render process gone crashed=${detail.didCrash()}")
                container.removeView(view)
                val wasMain = view === webView
                if (wasMain) webView = null else children.remove(view)
                try { view.destroy() } catch (_: Exception) { orphanedWebViews.add(view) }
                // 子窗退出只摘子窗回主面,不拿状态条盖住主面;
                // 主面退出才可见提示重进(子窗还在则先露子窗)。
                if (wasMain && children.isEmpty()) {
                    showStatus("登录页渲染进程已退出。返回上一页,重新点「登录」再试。")
                } else if (!wasMain) {
                    webView?.let { it.visibility = View.VISIBLE; it.requestFocus() }
                }
                return true
            }
            override fun onPageFinished(view: WebView, url: String) {
                hideStatus()
                if (view === webView) scheduleBlankCheck(view, url)
            }
            override fun onReceivedError(
                view: WebView, request: WebResourceRequest,
                error: android.webkit.WebResourceError,
            ) {
                if (request.isForMainFrame) {
                    showStatus("登录页加载失败(网络或站点拒绝)。点此重试。", retry = true)
                } else {
                    subresourceErrors++
                    Log.w(
                        "AccountLogin",
                        "subresource error " +
                            request.url.toString().substringBefore('?') +
                            " code=${error.errorCode}",
                    )
                }
            }
            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
                handler.cancel()
                showStatus("证书校验失败,已拦截。检查网络/代理后点此重试。", retry = true)
            }
            override fun onReceivedHttpError(
                view: WebView, request: WebResourceRequest,
                errorResponse: android.webkit.WebResourceResponse,
            ) {
                if (request.isForMainFrame && errorResponse.statusCode >= 400) {
                    showStatus("登录页返回 ${errorResponse.statusCode}。点此重试,或换网络再试。", retry = true)
                } else if (errorResponse.statusCode >= 400) {
                    subresourceErrors++
                    Log.w(
                        "AccountLogin",
                        "subresource http ${errorResponse.statusCode} " +
                            request.url.toString().substringBefore('?'),
                    )
                }
            }
        }
        wv.webChromeClient = object : WebChromeClient() {
            override fun onConsoleMessage(consoleMessage: ConsoleMessage): Boolean {
                // 登录页白屏诊断:页面 console 错误进 logcat(只记
                // 级别/来源行号/消息,不记 cookie/凭据)。
                // 来源只留 path 前段(查询串可能带令牌),消息截断。
                val msg = "${consoleMessage.messageLevel()} " +
                    "${consoleMessage.sourceId().substringBefore('?')}" +
                    ":${consoleMessage.lineNumber()} " +
                    consoleMessage.message().take(500)
                if (consoleMessage.messageLevel() == ConsoleMessage.MessageLevel.ERROR) {
                    Log.e("AccountLogin", msg)
                } else {
                    Log.i("AccountLogin", msg)
                }
                return true
            }
            override fun onCreateWindow(
                view: WebView, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message,
            ): Boolean {
                if (!gateOpenNow()) return false // OAuth 弹窗常非手势触发
                // 弹窗同 profile:子 WebView 绑同一 profileId,同白名单。
                // 建面失败孤儿已保留句柄,不抛穿 ChromeClient。
                val child = try {
                    makeWebView(profileId, allowedHosts)
                } catch (_: Exception) {
                    return false
                }
                children.add(child)
                container.addView(child, FrameLayout.LayoutParams(-1, -1))
                val transport = resultMsg.obj as WebView.WebViewTransport
                transport.webView = child
                resultMsg.sendToTarget()
                return true
            }
            override fun onCloseWindow(window: WebView) {
                // 弹窗关闭返回主视图;销毁失败保留子窗句柄待
                // teardown 重试,不丢活连接。
                try {
                    window.evaluateJavascript(
                        "try{window.__dshCloseLive&&window.__dshCloseLive()}catch(e){}",
                        null,
                    )
                } catch (_: Exception) { }
                try {
                    window.stopLoading()
                    container.removeView(window)
                    window.destroy()
                    children.remove(window)
                } catch (_: Exception) { }
                webView?.let { it.visibility = View.VISIBLE; it.requestFocus() }
            }
        }
        return wv
    }

    override fun getView(): View = container

    companion object {
        @Volatile var active: AccountLoginView? = null
        fun destroyActiveForProfile(profileId: String) {
            val v = active ?: return
            if (v.loginProfileId == profileId) {
                active = null
                v.teardownLogin(false)
            }
        }
        fun goBackActive(): Boolean {
            val v = active ?: return false
            val child = v.children.lastOrNull()
            if (child != null && child.canGoBack()) { child.goBack(); return true }
            val wv = v.webView ?: return false
            if (wv.canGoBack()) { wv.goBack(); return true }
            return false
        }
    }

    override fun dispose() {
        if (active === this) active = null
        // dispose 后 teardown 未确认由 teardownLogin 退避
        // 续排续重试(A3 去重),不丢句柄永久待结算;帽后
        // dispose 属人工重试重置窗口。
        teardownLogin(false)
    }
}
