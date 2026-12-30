package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.util.Log
import java.io.File

/**
 * Défaut d'Android 11 seulement. Si le réseau change pendant qu'une application démarre,
 * Android crée l'accès au réseau de toute l'application au nom du système (« android »),
 * puis le refuse à chaque usage : la vue Web s'arrête alors brutalement. Nguba y est exposée,
 * car son VPN local fait changer le réseau quand elle redémarre.
 * Le nom de l'application est remis à la place, avant tout usage du réseau.
 */
@SuppressLint("PrivateApi", "DiscouragedPrivateApi", "SoonBlockedPrivateApi")
object Android11 {
    private const val TAG = "nguba-android11"

    /** À appeler en premier dans [NgubaApp.onCreate] : plus tard, le défaut ne peut plus apparaître. */
    fun reparer(app: Context, essai: Boolean) {
        if (Build.VERSION.SDK_INT != Build.VERSION_CODES.R) return
        if (essai) runCatching { provoquer(app) }.onFailure { Log.w(TAG, "essai", it) }
        if (!refuse(app)) return
        runCatching { champ("mBasePackageName").set(systeme(), app.packageName) }.onFailure { Log.w(TAG, "reparation", it) }
        Log.w(TAG, if (refuse(app)) "refus" else "repare")
    }

    private fun refuse(app: Context) = runCatching {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)
    }.exceptionOrNull() is SecurityException

    /** Contexte du système dans notre processus : c'est lui qu'Android a pris par erreur. */
    private fun systeme(): Any {
        val c = Class.forName("android.app.ActivityThread")
        return c.getMethod("getSystemContext").invoke(c.getMethod("currentActivityThread").invoke(null))!!
    }

    private fun champ(nom: String) = Class.forName("android.app.ContextImpl").getDeclaredField(nom).apply { isAccessible = true }

    /** Version d'essai : reproduit le défaut (l'émulateur doit autoriser les accès internes). */
    private fun provoquer(app: Context) {
        if (!File(app.filesDir, "essai-android11").delete()) return
        val s = systeme() as Context
        champ("mOpPackageName").set(s, null)
        s.getSystemService(ConnectivityManager::class.java)
        Log.w(TAG, if (refuse(app)) "essai-ok" else "essai-ko")
    }
}
