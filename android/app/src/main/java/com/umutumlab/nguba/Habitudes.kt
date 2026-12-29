package com.umutumlab.nguba

import android.content.Context
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * Ce que chaque application fait d'habitude sur le réseau : les sites qu'elle contacte,
 * et quand elle le fait sans être à l'écran. Rien ne quitte le téléphone ; le noyau juge (habits.rs).
 */
object Habitudes {
    private const val JOUR = 86_400_000L
    /** Contacts gardés par site, sites par application, et oubli de ce qui ne sert plus. */
    private const val CONTACTS = 16
    /** Contacts qu'il faut au noyau pour voir un rythme. */
    private const val RYTHME = 9
    private const val SITES_MAX = 100
    private const val OUBLI = 30 * JOUR
    /** Un site reste « nouveau » deux semaines. */
    private const val NOUVEAU = 14 * JOUR
    /** Une même remarque n'est pas répétée avant un mois. */
    private const val REPOS = 30 * JOUR
    /** Comme dans le noyau (habits.rs, LEARNING). */
    private const val APPRENTISSAGE = 5 * JOUR
    private const val APPRENTISSAGE_JOURS = 4
    private const val ENREGISTRER = 120_000L

    /** Applications d'intelligence artificielle : un nouveau site y est noté même si elles viennent d'un magasin. */
    private val ASSISTANTS = setOf(
        "com.openai.chatgpt", "com.anthropic.claude", "com.google.android.apps.bard", "com.deepseek.chat", "ai.x.grok", "com.microsoft.copilot", "ai.perplexity.app.android", "ai.mistral.chat",
    )

    private val ctx: Context get() = NgubaApp.instance

    /** [avant], [joursAvant] : ce que Nguba connaissait de l'application quand elle a contacté ce site pour la première fois. */
    private class Site(val premier: Long, val avant: Long, val joursAvant: Int) {
        var dernier = premier
        val fond = ArrayDeque<Long>()
    }

    private class Appli(val debut: Long) {
        var jours = 0
        var jour = 0L
        val sites = mutableMapOf<String, Site>()
    }

    private val applis: MutableMap<String, Appli> by lazy(::charger)
    private var ecritLe = 0L
    private var modifie = false

    private fun charger(): MutableMap<String, Appli> {
        val m = mutableMapOf<String, Appli>()
        val j = Memoire.habitudesConnues()
        for (p in j.keys()) runCatching {
            val o = j.getJSONObject(p)
            val a = Appli(o.getLong("debut")).apply { jours = o.getInt("jours"); jour = o.getLong("jour") }
            val l = o.getJSONObject("sites")
            for (s in l.keys()) {
                val x = l.getJSONObject(s)
                a.sites[s] = Site(x.getLong("premier"), x.getLong("avant"), x.getInt("joursAvant")).apply {
                    dernier = x.getLong("dernier")
                    x.getJSONArray("fond").let { f -> for (i in 0 until f.length()) fond.add(f.getLong(i)) }
                }
            }
            m[p] = a
        }
        return m
    }

    @Synchronized fun enregistrer() {
        if (!modifie) return
        modifie = false
        ecritLe = System.currentTimeMillis()
        val limite = ecritLe - OUBLI
        applis.values.forEach { a -> a.sites.values.removeAll { it.dernier < limite } }
        applis.values.removeAll { it.sites.isEmpty() && it.jour * JOUR < limite }
        val r = JSONObject()
        for ((p, a) in applis) {
            val l = JSONObject()
            for ((s, x) in a.sites) l.put(s, JSONObject().put("premier", x.premier).put("avant", x.avant).put("joursAvant", x.joursAvant).put("dernier", x.dernier).put("fond", JSONArray(x.fond.toList())))
            r.put(p, JSONObject().put("debut", a.debut).put("jours", a.jours).put("jour", a.jour).put("sites", l))
        }
        runCatching { Memoire.retenirHabitudes(r) }
    }

    @Synchronized fun effacer() {
        applis.clear()
        modifie = false
        Memoire.retenirHabitudes(JSONObject())
    }

    @Synchronized fun oublier(paquet: String) {
        if (applis.remove(paquet) != null) modifie = true
    }

    /** Une connexion acceptée de [paquet] vers [site]. */
    fun noter(paquet: String, site: String) {
        if (!Memoire.habitudes || site.isEmpty()) return
        // Hors du verrou : la question à Android peut prendre un moment.
        val cache = !ctx.getSystemService(PowerManager::class.java).isInteractive || Comportements.devant().let { it != null && it != paquet }
        ajouter(paquet, site, cache, System.currentTimeMillis())?.let { juger(paquet, site, it) }
    }

    /** Faits à juger, ou `null` si ce contact n'apprend rien. */
    @Synchronized private fun ajouter(paquet: String, site: String, cache: Boolean, maintenant: Long): JSONObject? {
        val a = applis.getOrPut(paquet) { Appli(maintenant) }
        val jour = maintenant / JOUR
        val x = a.sites[site]
        val s = x ?: Site(maintenant, maintenant - a.debut, a.jours).also { a.sites[site] = it }
        if (a.jour != jour) { a.jour = jour; a.jours++ }
        s.dernier = maintenant
        modifie = true
        // Plusieurs questions d'une même ouverture comptent pour une.
        val contact = cache && maintenant - (s.fond.lastOrNull() ?: 0) > 30_000
        if (contact) {
            s.fond.add(maintenant)
            while (s.fond.size > CONTACTS) s.fond.removeFirst()
        }
        if (a.sites.size > SITES_MAX) a.sites.entries.filter { it.key != site }.minByOrNull { it.value.dernier }?.let { a.sites.remove(it.key) }
        if (maintenant - ecritLe > ENREGISTRER) enregistrer()
        if (x != null && (!contact || s.fond.size < RYTHME)) return null
        return faits(paquet, site, a, s, maintenant)
    }

    private fun faits(paquet: String, site: String, a: Appli, s: Site, maintenant: Long): JSONObject {
        val nouveau = maintenant - s.premier < NOUVEAU
        return JSONObject().put("site", site).put("assistant", paquet in ASSISTANTS)
            .put("known_for", if (nouveau) maxOf(s.avant, 0) / 1000 else 0).put("known_days", s.joursAvant)
            .put("elsewhere", applis.count { (p, b) -> p != paquet && site in b.sites })
            .put("background", JSONArray(s.fond.map { it / 1000 }))
    }

    private fun juger(paquet: String, site: String, faits: JSONObject) {
        val v = Noyau.lire(Noyau.comportement("habitude", completer(paquet, faits).toString())) as JSONObject? ?: return
        if (!Memoire.nouvelleAlerte("habitude $paquet $site ${v.getString("level")}", REPOS)) return
        Comportements.noter(v.put("genre", "reseau"), REPOS, "comportements")
    }

    private fun completer(paquet: String, faits: JSONObject) = faits.put("app", Comportements.acteur(paquet))
        .put("browser", paquet in Reseau.navigateurs()).put("rights", Memoire.droitsConnus()?.optJSONArray(paquet) ?: JSONArray())

    /** Pour la fiche d'une application : où en est l'apprentissage, sites récents et volume envoyé. */
    fun fiche(paquet: String): JSONObject {
        val envoye = Comportements.envoye(paquet)
        return synchronized(this) {
            val a = applis[paquet]
            val maintenant = System.currentTimeMillis()
            val jours = maxOf((APPRENTISSAGE - (maintenant - (a?.debut ?: maintenant)) + JOUR - 1) / JOUR, (APPRENTISSAGE_JOURS - (a?.jours ?: 0)).toLong(), 0)
            JSONObject().put("active", Memoire.habitudes).put("assistant", paquet in ASSISTANTS).put("reste", jours).put("envoye", envoye ?: JSONObject.NULL)
                .put("nouveaux", JSONArray(a?.sites?.filter { (_, s) -> maintenant - s.premier < NOUVEAU && s.avant >= APPRENTISSAGE && s.joursAvant >= APPRENTISSAGE_JOURS }?.keys.orEmpty().toList()))
        }
    }

    /** Un mois d'habitudes inventées pour [paquet], puis un site neuf contacté toutes les 15 minutes (version d'essai seulement). */
    fun essai(paquet: String): String {
        val maintenant = System.currentTimeMillis()
        oublier(paquet)
        for (j in 30 downTo 1) ajouter(paquet, "habituel.example", false, maintenant - j * JOUR)
        var dernier: JSONObject? = null
        for (i in 11 downTo 0) dernier = ajouter(paquet, "collecte.example", true, maintenant - i * 900_000L)
        juger(paquet, "collecte.example", dernier!!)
        return fiche(paquet).toString()
    }
}
