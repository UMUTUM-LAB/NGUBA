package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.util.Log
import java.io.File
import kotlin.system.exitProcess

/**
 * Défaut d'Android 11 seulement. Si le réseau change pendant qu'une application démarre,
 * Android crée l'accès au réseau de tout le processus au nom du système (« android »),
 * puis le refuse à chaque usage : la vue Web s'arrête alors brutalement. Nguba y est exposée,
 * car son VPN local fait changer le réseau quand elle redémarre.
 * Rien ne répare un tel processus sans toucher aux parties interdites d'Android :
 * Nguba le remplace donc par un neuf, avant tout usage du réseau.
 */
object Android11 {
    const val TAG = "nguba-android11"
    private const val ESSAI = "android11"
    /** Relances de suite, au plus. */
    private const val ESSAIS = 3
    /** Un service seul n'a pas d'écran à rouvrir : le processus s'arrête, Android le relance. */
    private const val DELAI = 5000L

    /** Ce processus n'aura jamais accès au réseau. */
    @Volatile var abime = false
        private set

    /** L'écran de relance vit dans son propre processus, sans le noyau. */
    fun relais(app: Application) = Build.VERSION.SDK_INT >= 28 && Application.getProcessName() != app.packageName

    /** À appeler en premier dans [NgubaApp.onCreate] : plus tard, le défaut ne peut plus apparaître. */
    fun verifier(app: Context, essai: Boolean): Boolean {
        if (Build.VERSION.SDK_INT != Build.VERSION_CODES.R) return true
        if (essai) runCatching { provoquer(app) }.onFailure { Log.w(TAG, "essai", it) }
        abime = refuse(app)
        if (abime) {
            Log.w(TAG, "abime")
            Thread { Thread.sleep(DELAI); Process.killProcess(Process.myPid()) }.start()
        }
        return !abime
    }

    /** Rouvre l'écran demandé dans un processus neuf ; `false` : rien à faire, ou trop d'essais. */
    fun rouvrir(a: Activity): Boolean {
        val n = a.intent.getIntExtra(ESSAI, 0)
        if (!abime || n >= ESSAIS) return false
        a.startActivity(Intent(a, Relance::class.java).putExtra(Relance.PID, Process.myPid())
            .putExtra(Relance.SUITE, Intent(a.intent).setClass(a, MainActivity::class.java).putExtra(ESSAI, n + 1)))
        a.finish()
        return true
    }

    private fun refuse(app: Context) = runCatching {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)
    }.exceptionOrNull() is SecurityException

    /** Version d'essai : fait ce qu'Android 11 fait par erreur quand le réseau change trop tôt. */
    @SuppressLint("PrivateApi", "DiscouragedPrivateApi")
    private fun provoquer(app: Context) {
        if (!File(app.filesDir, "essai-android11").delete()) return
        val c = Class.forName("android.app.ActivityThread")
        val systeme = c.getMethod("getSystemContext").invoke(c.getMethod("currentActivityThread").invoke(null)) as Context
        systeme.getSystemService(ConnectivityManager::class.java)
        Log.w(TAG, if (refuse(app)) "essai-ok" else "essai-ko")
    }
}

/** Écran vide, une demi-seconde : arrête le processus abîmé, puis rouvre Nguba. Voir [Android11]. */
class Relance : Activity() {
    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        @Suppress("DEPRECATION")
        val suite = intent.getParcelableExtra<Intent>(SUITE)
        val pid = intent.getIntExtra(PID, 0)
        // Seuls les processus de Nguba peuvent être arrêtés d'ici : Android refuse les autres.
        if (pid > 0 && pid != Process.myPid()) Process.killProcess(pid)
        // Laisse le réseau se poser avant le nouveau départ.
        Handler(Looper.getMainLooper()).postDelayed({
            Log.w(Android11.TAG, "relance")
            suite?.let(::startActivity)
            finish()
        }, 600)
    }

    override fun onDestroy() {
        super.onDestroy()
        if (isFinishing) Handler(Looper.getMainLooper()).post { exitProcess(0) }
    }

    companion object {
        const val PID = "pid"
        const val SUITE = "suite"
    }
}
