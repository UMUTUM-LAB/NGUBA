package com.umutumlab.nguba

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

/**
 * Nouvelle version de Nguba : trouvée, téléchargée et contrôlée ici, puis remise à l'installateur d'Android,
 * qui demande toujours l'accord de l'utilisateur. L'avis est signé par Nguba et donne l'empreinte du fichier.
 */
object NouvelleVersion {
    private const val PARTIEL = "nguba-nouvelle.partiel"
    private const val INTERVALLE = 6 * 3600_000L
    /** Place à laisser libre sur le téléphone. */
    private const val MARGE = 50L * 1024 * 1024

    private val ctx: Context get() = NgubaApp.instance
    private val prefs get() = ctx.getSharedPreferences("version", Context.MODE_PRIVATE)
    /** Hors de la file d'analyse, qui peut être longue. */
    private val fil = Executors.newSingleThreadExecutor()

    @Volatile private var enCours = false
    @Volatile private var fait = 0L
    @Volatile private var erreur = ""
    /** Le dernier téléchargement a-t-il repris un fichier commencé ? */
    @Volatile private var repris = false

    private class Abandon(m: String) : IOException(m)

    /** L'avis gardé, tant que cette version, ou une plus récente, n'est pas installée. */
    private fun avis(): JSONObject? {
        val a = JSONObject(Memoire.nouvelleVersion.ifEmpty { return null })
        fun rang(v: String) = v.split('.').fold(0) { n, x -> n * 1000 + (x.toIntOrNull() ?: 0) }
        return a.takeIf { rang(it.getString("version")) > rang(ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "") }
    }

    /** Fichier pour ce téléphone, du même type que l'application installée. */
    private fun fichier(a: JSONObject): JSONObject? {
        val abi = Build.SUPPORTED_ABIS[0]
        return a.optJSONObject("apk")?.optJSONObject(if (abi.startsWith("x86")) abi else if (Process.is64Bit()) "arm64" else "armv7")
    }

    private fun prete(f: JSONObject) = prefs.getString("prete", "") == f.getString("sha256") && ModuleJoint.nouvelle(ctx).length() == f.getLong("size")

    fun etat(): Any {
        val a = avis() ?: return JSONObject.NULL
        val f = fichier(a)
        return JSONObject().put("version", a.getString("version")).put("notes", a.optString("notes")).put("url", a.getString("url"))
            .put("taille", f?.getLong("size") ?: 0).put("prete", f != null && prete(f)).put("enCours", enCours).put("fait", fait).put("erreur", erreur)
    }

    /** Cherche un avis ; vrai s'il y a une version plus récente. Ne pas appeler sur le fil d'affichage. */
    @Synchronized fun chercher(): Boolean {
        Memoire.nouvelleVersion = MisesAJour.avis()
        prefs.edit().putLong("vue", System.currentTimeMillis()).apply()
        val a = avis()
        if (a == null) nettoyer() else suite(a)
        return a != null
    }

    /** À l'ouverture de Nguba, sans attendre la tâche quotidienne que certains téléphones retardent. */
    fun regarder() {
        val vue = prefs.getLong("vue", 0)
        if (!Memoire.majAuto || System.currentTimeMillis() - vue in 0 until INTERVALLE) return
        fil.execute { runCatching { NgubaApp.noyau(); chercher() } }
    }

    /** Wi-Fi ou forfait sans limite : téléchargée tout de suite. Sinon, l'utilisateur choisit. */
    private fun suite(a: JSONObject) {
        val f = fichier(a)
        if (f != null && prete(f)) return
        if (f != null && Memoire.majAuto && sansLimite()) telecharger()
        else annoncer(a, "Nguba ${a.getString("version")} est disponible", a.optString("notes").ifEmpty { "Touchez pour voir." })
    }

    private fun sansLimite(): Boolean {
        val r = Reseau.reseauReel() ?: return false
        return ctx.getSystemService(ConnectivityManager::class.java).getNetworkCapabilities(r)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
    }

    /** Une seule notification pour chaque version et chaque étape. */
    private fun annoncer(a: JSONObject, titre: String, texte: String) {
        val cle = a.getString("version") + titre
        if (prefs.getString("annoncee", "") == cle) return
        prefs.edit().putString("annoncee", cle).apply()
        Alertes.prevenir(ctx, "version", titre, texte, "accueil", Alertes.INFOS)
    }

    fun telecharger() {
        val a = avis() ?: return
        val f = fichier(a) ?: return
        synchronized(fil) {
            if (enCours || prete(f)) return
            enCours = true
        }
        erreur = ""
        fil.execute {
            try {
                recevoir(f)
                controler(a, f)
                prefs.edit().putString("prete", f.getString("sha256")).apply()
                Memoire.journal("ok", "Nguba ${a.getString("version")} téléchargée et contrôlée")
                annoncer(a, "Nguba ${a.getString("version")} est prête", "Touchez pour l'installer. Vos réglages, votre coffre et vos mots de passe sont gardés.")
            } catch (e: Abandon) {
                erreur = e.message!!
            } catch (e: Exception) {
                erreur = "Le téléchargement s'est arrêté. Il reprendra où il en était."
            } finally {
                enCours = false
            }
        }
    }

    /** Reprend un téléchargement coupé, en trois essais. */
    private fun recevoir(f: JSONObject) {
        val partiel = File(ctx.cacheDir, PARTIEL)
        val taille = f.getLong("size")
        if (prefs.getString("partiel", "") != f.getString("sha256") || partiel.length() > taille) partiel.delete()
        prefs.edit().putString("partiel", f.getString("sha256")).apply()
        // L'ancienne version téléchargée ne servira plus.
        ModuleJoint.nouvelle(ctx).delete()
        if (ctx.cacheDir.usableSpace < taille - partiel.length() + MARGE) throw Abandon("Il n'y a plus assez de place sur le téléphone")
        var essai = 0
        while (partiel.length() < taille) try {
            morceau(f.getString("url"), partiel, taille)
        } catch (e: Abandon) {
            throw e
        } catch (e: IOException) {
            if (++essai == 3) throw e
            Thread.sleep(3000L * essai)
        }
    }

    private fun morceau(adresse: String, partiel: File, taille: Long) {
        val deja = partiel.length()
        fait = deja
        repris = false
        val c = URL(adresse).openConnection()
        c.connectTimeout = 15_000
        c.readTimeout = 30_000
        c.setRequestProperty("User-Agent", "Nguba")
        if (deja > 0) c.setRequestProperty("Range", "bytes=$deja-")
        val code = (c as? HttpsURLConnection)?.responseCode
        // Fichier local : essai sur émulateur seulement, le noyau n'accepte qu'une adresse de notre page.
        if (code != null && code != 200 && code != 206) throw IOException("réponse $code du serveur")
        c.getInputStream().use { e ->
            FileOutputStream(partiel, code == 206).use { s ->
                repris = code == 206
                fait = if (repris) deja else 0
                val tampon = ByteArray(64 * 1024)
                while (true) {
                    val n = e.read(tampon)
                    if (n < 0) break
                    fait += n
                    if (fait > taille) { partiel.delete(); throw Abandon(REFUS) }
                    s.write(tampon, 0, n)
                }
            }
        }
        if (partiel.length() < taille) throw IOException("fichier incomplet")
    }

    private fun empreinte(f: File): String {
        val h = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { e ->
            val tampon = ByteArray(64 * 1024)
            while (true) { val n = e.read(tampon); if (n < 0) break; h.update(tampon, 0, n) }
        }
        return h.digest().joinToString("") { "%02x".format(it) }
    }

    /** L'empreinte vient de l'avis signé. Android refuse en plus toute APK signée par une autre clé. */
    private fun controler(a: JSONObject, f: JSONObject) {
        val partiel = File(ctx.cacheDir, PARTIEL)
        val bonne = empreinte(partiel) == f.getString("sha256").lowercase()
        val p = if (bonne) ctx.packageManager.getPackageArchiveInfo(partiel.path, 0) else null
        if (p?.packageName != ctx.packageName || p?.versionName != a.getString("version") || !partiel.renameTo(ModuleJoint.nouvelle(ctx))) {
            partiel.delete()
            throw Abandon(REFUS)
        }
    }

    /** Écran d'installation d'Android. */
    fun installer(c: Context): Intent {
        val f = avis()?.let(::fichier)
        if (f == null || !prete(f)) error("Le fichier n'est plus là : téléchargez-le de nouveau")
        return ModuleJoint.installerNouvelle(c)
    }

    /** Après l'installation, les fichiers téléchargés ne servent plus. */
    fun nettoyer() {
        if (enCours || avis() != null) return
        ModuleJoint.nouvelle(ctx).delete()
        File(ctx.cacheDir, PARTIEL).delete()
    }

    private const val REFUS = "Le fichier reçu n'est pas celui de Nguba. Il a été effacé."

    /** Version d'essai seulement : vrai téléchargement d'une APK publiée, dont le début est déjà là. */
    fun essaiReseau(adresse: String, empreinte: String, taille: Long): String {
        val f = JSONObject().put("url", adresse).put("sha256", empreinte).put("size", taille)
        prefs.edit().putString("partiel", empreinte).apply()
        recevoir(f)
        val partiel = File(ctx.cacheDir, PARTIEL)
        return "repris=$repris exact=${empreinte(partiel) == empreinte}".also { partiel.delete() }
    }

    /** Version d'essai seulement : un avis qui vise un fichier du téléphone. */
    fun essai(empreinte: String) {
        val f = File(ctx.filesDir, "essai-maj.apk")
        val abi = Build.SUPPORTED_ABIS[0]
        val fiche = JSONObject().put("url", "file://${f.path}").put("sha256", empreinte).put("size", f.length())
        Memoire.nouvelleVersion = JSONObject().put("version", "9.9.9").put("url", "https://github.com/UMUTUM-LAB/NGUBA").put("notes", "Essai.")
            .put("apk", JSONObject().put(if (abi.startsWith("x86")) abi else "arm64", fiche)).toString()
        telecharger()
        fil.submit {}.get()
    }
}
