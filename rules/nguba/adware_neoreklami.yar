// Publiciel Neoreklami (aussi nommé BPlug, Mikey ou Occamy) : une bibliothèque
// au nom tiré au sort, lancée par rundll32 depuis une tâche planifiée.
// Empreintes relevées sur VirusTotal (52 antivirus sur 68 le jugent malveillant).

import "hash"
import "pe"

rule Adware_Win64_Neoreklami_Exact
{
    meta:
        description = "Publiciel Neoreklami : fichier exact, déjà connu"
        severity = "high"
        sha256 = "eed5c861bc3358f097394a218fba79ccb3aadf56f40c3334856cc33943433857"

    condition:
        // La taille d'abord : l'empreinte n'est calculée que sur les fichiers de cette taille.
        filesize == 3140608 and
        uint16(0) == 0x5A4D and
        hash.sha256(0, filesize) == "eed5c861bc3358f097394a218fba79ccb3aadf56f40c3334856cc33943433857"
}

rule Adware_Win64_Neoreklami_Family
{
    meta:
        description = "Publiciel Neoreklami : autre copie du même programme"
        severity = "high"

    condition:
        // Mêmes fonctions importées ET même empreinte de compilation (en-tête « Rich ») :
        // une seule des deux peut se retrouver dans un programme honnête.
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        pe.is_dll() and
        pe.is_64bit() and
        pe.number_of_signatures == 0 and
        pe.number_of_exports > 0 and pe.number_of_exports <= 8 and
        pe.imphash() == "a3af89f6a1a287969203fb9ab9fe2b4c" and
        hash.md5(pe.rich_signature.clear_data) == "beba9e387d8ba7017a8f7b37380d9f86"
}
