package com.umutumlab.nguba

import android.app.NotificationManager
import android.content.Context
import android.net.Network
import android.net.VpnService
import org.json.JSONObject

/**
 * Wi-Fi piégé : Internet est coupé tout de suite, puis l'utilisateur choisit. La coupure
 * tombe d'elle-même dès que le téléphone quitte ce Wi-Fi.
 */
object Barrage {
    /** Wi-Fi en cause ; `null` après un redémarrage de Nguba, le temps de le retrouver. */
    @Volatile private var reseau: Network? = null
    /** Wi-Fi gardé malgré l'alerte, jusqu'à la prochaine connexion. */
    @Volatile private var accepte: Network? = null

    val actif get() = Memoire.barrage.isNotEmpty()

    /** { depuis, titre, detail }, ou `null`. */
    fun etat(): JSONObject? = Memoire.barrage.ifEmpty { null }?.let(::JSONObject)

    /** Coupe Internet à cause du réseau [n]. Faux si ce n'est ni voulu ni possible : l'alerte ordinaire suffit alors. */
    @Synchronized fun poser(c: Context, n: Network, titre: String, detail: String): Boolean {
        if (!Memoire.coupureAuto || !Memoire.reseau || n == accepte || VpnService.prepare(c) != null) return false
        reseau = n
        if (actif) return true
        Memoire.barrage = JSONObject().put("depuis", System.currentTimeMillis()).put("titre", titre).put("detail", detail).toString()
        Memoire.journal("danger", "Wi-Fi piégé : Internet coupé", detail)
        GardeReseau.appliquer(c)
        rappeler(c)
        return true
    }

    @Synchronized fun lever(c: Context, raison: String) {
        if (!actif) return
        Memoire.barrage = ""
        reseau = null
        Memoire.journal("ok", "Internet rétabli", raison)
        c.getSystemService(NotificationManager::class.java).cancel(Alertes.BARRAGE)
        GardeReseau.appliquer(c)
    }

    /** L'utilisateur garde ce Wi-Fi malgré l'alerte. */
    @Synchronized fun accepter(c: Context) {
        if (!actif) return
        accepte = reseau ?: Reseau.reseauReel()
        Memoire.journal("attention", "Vous restez sur un Wi-Fi piégé", "Évitez la banque, le mobile money et tout mot de passe.")
        lever(c, "Vous l'avez demandé.")
    }

    /** Le téléphone passe par [n]. */
    @Synchronized fun changer(c: Context, n: Network, wifi: Boolean) {
        if (n != accepte) accepte = null
        if (!actif) return
        // Après un redémarrage de Nguba, ce peut être le même Wi-Fi : le test qui suit le dira.
        if (reseau == null && wifi) reseau = n else if (n != reseau) lever(c, "Vous avez quitté le Wi-Fi piégé.")
    }

    @Synchronized fun perdu(c: Context, n: Network) {
        if (n == reseau) lever(c, "Vous avez quitté le Wi-Fi piégé.")
    }

    /** Une coupure oubliée ressemblerait à une panne : son rappel reste affiché. */
    fun rappeler(c: Context) {
        if (actif) c.getSystemService(NotificationManager::class.java).notify(Alertes.BARRAGE, Alertes.barrage(c))
    }
}
