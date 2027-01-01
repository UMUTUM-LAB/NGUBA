package com.umutumlab.nguba

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.provider.Settings
import org.json.JSONObject

/**
 * Verrou de l'application : un code ou un mot de passe, et l'empreinte. Il protège l'écran de Nguba, pas la
 * surveillance, qui continue. Le coffre et les mots de passe gardent leur propre mot de passe.
 */
object Verrou {
    /** Attente avant de redemander le code, en secondes. */
    private val DELAIS = setOf(0, 60, 300)
    private const val ESSAIS = 5
    private const val JOUR = 24 * 3600_000L
    /** Une autre application sert à choisir un fichier ou à accorder un droit. */
    private const val DELAI_CHOIX = 600_000L

    /** Seules demandes acceptées tant que Nguba est verrouillée. */
    val PERMIS = setOf("pret", "etat", "discret", "verrouOuvrir", "verrouEmpreinte", "verrouOublie", "urgenceCommencer", "sosLancer", "sosAnnuler", "verrouSos")

    private val ctx: Context get() = NgubaApp.instance
    private val prefs get() = ctx.getSharedPreferences("verrou", Context.MODE_PRIVATE)

    val actif get() = prefs.contains("sceau")
    @Volatile private var ouvert = false
    val ferme get() = actif && !ouvert
    /** Heure de la dernière sortie de l'écran ; 0 : écran affiché. */
    private var quitteA = 0L
    private var pendantChoix = false

    private fun heure() = SystemClock.elapsedRealtime()

    fun etat(): JSONObject = JSONObject().put("actif", actif).put("ferme", ferme).put("chiffres", prefs.getBoolean("chiffres", false))
        .put("delai", prefs.getInt("delai", 60)).put("empreinte", Empreinte.nguba.etat()).put("attente", if (ferme) attente() else 0)
        .put("oubli", if (demande) System.currentTimeMillis() + maxOf(0, JOUR - ecoule()) else 0).put("oubliPret", oubliPret())

    /* ---------- réglages ---------- */

    /** Pose le verrou, ou change le code. [ancien] : le code actuel, s'il y en a un. */
    @Synchronized fun regler(ancien: String, nouveau: String) {
        if (actif) exiger(ancien)
        val change = actif
        prefs.edit().putString("sceau", Noyau.lire(Noyau.verrouSceller(nouveau)) as String).putBoolean("chiffres", nouveau.all { it in '0'..'9' }).apply()
        ouvert = true
        Memoire.journal("ok", if (change) "Code de Nguba changé" else "Verrou de Nguba activé")
    }

    @Synchronized fun enlever(code: String) {
        exiger(code)
        effacer("Verrou de Nguba enlevé")
    }

    fun delai(secondes: Int) {
        require(secondes in DELAIS)
        prefs.edit().putInt("delai", secondes).apply()
    }

    private fun effacer(titre: String) {
        prefs.edit().clear().apply()
        Empreinte.nguba.oublier()
        ouvert = false
        Memoire.journal("attention", titre)
    }

    /* ---------- ouverture ---------- */

    /** Un seul essai à la fois : le nombre d'erreurs ne peut pas être contourné par des demandes simultanées. */
    @Synchronized fun ouvrir(code: String) {
        exiger(code)
        reconnu()
    }

    fun reconnu() {
        ouvert = true
        quitteA = 0
        prefs.edit().remove("echecs").remove("dernier").remove("oubli").remove("oubliVu").remove("oubliBoot").remove("oubliPasse").apply()
    }

    private fun exiger(code: String) {
        val reste = attente()
        if (reste > 0) error("Trop d'essais. Attendez ${(reste + 999) / 1000} s.")
        // Compté avant la vérification : couper Nguba pendant celle-ci ne donne pas d'essai gratuit.
        val n = prefs.getInt("echecs", 0) + 1
        prefs.edit().putInt("echecs", n).putLong("dernier", heure()).commit()
        if (Noyau.lire(Noyau.verrouVerifier(prefs.getString("sceau", "")!!, code)) != true) {
            if (n % ESSAIS == 0) Memoire.journal("attention", "Code de Nguba refusé $n fois")
            error("Code incorrect")
        }
        prefs.edit().remove("echecs").remove("dernier").apply()
    }

    /** Après cinq erreurs : 30 secondes, puis le double à chaque fois, jusqu'à un quart d'heure. */
    private fun attente(): Long {
        val n = prefs.getInt("echecs", 0)
        if (n < ESSAIS) return 0
        val duree = minOf(30_000L shl minOf(n - ESSAIS, 5), 900_000L)
        // Redémarrer le téléphone remet cette horloge à zéro : l'attente recommence.
        val dernier = prefs.getLong("dernier", 0).let { if (it <= heure()) it else heure().also { h -> prefs.edit().putLong("dernier", h).apply() } }
        return maxOf(0, dernier + duree - heure())
    }

    /* ---------- écran ---------- */

    fun quitter(choix: Boolean) {
        quitteA = heure()
        pendantChoix = choix
    }

    /** L'écran revient : vrai s'il faut redemander le code. */
    fun revenir(): Boolean {
        val absence = if (quitteA == 0L) 0 else heure() - quitteA
        if (actif && ouvert && quitteA != 0L && absence >= if (pendantChoix) DELAI_CHOIX else prefs.getInt("delai", 60) * 1000L) ouvert = false
        quitteA = 0
        return ferme
    }

    /* ---------- code oublié ---------- */

    /** Le code du téléphone, s'il y en a un, est demandé au début et à la fin des 24 heures. */
    @Suppress("DEPRECATION")
    fun confirmation(a: Activity): Intent? = a.getSystemService(KeyguardManager::class.java)
        .createConfirmDeviceCredentialIntent("Nguba", Langue.dire("Confirmez que ce téléphone est à vous"))

    private fun oubliPret() = demande && ecoule() >= JOUR

    private val demande get() = prefs.getLong("oubli", 0) != 0L

    /**
     * Temps vraiment écoulé depuis la demande, téléphone allumé. Ni la date, que n'importe qui peut avancer, ni un
     * redémarrage ne raccourcissent les 24 heures. À rappeler de temps en temps : un redémarrage ne fait perdre que le
     * temps passé depuis le dernier appel.
     */
    @Synchronized fun ecoule(): Long {
        if (!demande) return 0
        val demarrage = Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, 0)
        val vu = prefs.getLong("oubliVu", -1)
        val memeDemarrage = vu in 0..heure() && prefs.getInt("oubliBoot", -1) == demarrage
        // Demande d'une ancienne version (pas de « oubliVu ») : le compte repart de zéro.
        val passe = prefs.getLong("oubliPasse", 0) + if (vu < 0) 0 else if (memeDemarrage) heure() - vu else heure()
        prefs.edit().putLong("oubliVu", heure()).putInt("oubliBoot", demarrage).putLong("oubliPasse", passe).apply()
        return passe
    }

    /** Le propriétaire est prévenu dès la demande : si elle ne vient pas de lui, ouvrir Nguba l'annule. */
    fun oublier() {
        if (!ferme) return
        if (oubliPret()) return effacer("Verrou de Nguba enlevé après un code oublié")
        if (demande) return
        prefs.edit().putLong("oubli", System.currentTimeMillis()).remove("oubliVu").remove("oubliPasse").apply()
        ecoule()
        Memoire.journal("attention", "Code de Nguba déclaré oublié")
        Alertes.prevenir(ctx, "verrou", "Le verrou de Nguba pourra être enlevé demain", "Quelqu'un a touché « Code oublié ». Si ce n'est pas vous, ouvrez Nguba avec votre code : la demande sera annulée.", "accueil")
    }

    /** Version d'essai seulement : la demande a été faite il y a un jour. */
    fun vieillir() = prefs.edit().putLong("oubliPasse", JOUR).apply()

    /** Version d'essai seulement : date avancée de deux jours, puis téléphone redémarré. */
    fun redemarrer() = prefs.edit().putLong("oubli", System.currentTimeMillis() - 2 * JOUR).putLong("oubliA", heure() + JOUR).putLong("oubliVu", heure() + JOUR).putInt("oubliBoot", -2).apply()
}
