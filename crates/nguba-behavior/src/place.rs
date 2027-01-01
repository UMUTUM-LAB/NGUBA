//! Où se trouve un programme, et qui a pu l'y mettre.
//!
//! Nguba n'arrête jamais un composant de Windows. Cette exception ne doit pas
//! profiter à un programme quelconque : ni à celui qui prend le nom d'un
//! composant, ni à celui qui se place dans `C:\WindowsX\`, que n'importe quel
//! compte peut créer, ni dans les quelques dossiers de Windows où tous les
//! comptes ont le droit d'écrire (`C:\Windows\Temp`...).

/// Dossiers de Windows où un compte sans droits peut déposer un fichier.
const OPEN_TO_ALL: &[&str] = &[
    "temp\\",
    "tasks\\",
    "tracing\\",
    "debug\\",
    "registration\\crmlog\\",
    "serviceprofiles\\",
    "system32\\tasks\\",
    "system32\\fxstmp\\",
    "system32\\com\\dmp\\",
    "system32\\microsoft\\crypto\\",
    "system32\\spool\\drivers\\color\\",
    "system32\\spool\\printers\\",
    "system32\\spool\\servers\\",
    "syswow64\\tasks\\",
    "syswow64\\fxstmp\\",
    "syswow64\\com\\dmp\\",
];

/// Chemin d'un fichier sous le dossier de Windows, en minuscules (`system32\cmd.exe`).
fn below_windows(image: &str) -> Option<String> {
    let l = image.trim_matches('"').replace('/', "\\").to_lowercase();
    let l = l.strip_prefix(r"\\?\").unwrap_or(&l);
    let root = std::env::var("SystemRoot").unwrap_or_default().to_lowercase();
    let root = root.trim_end_matches('\\');
    [root, r"c:\windows"].iter().filter(|r| r.len() > 3).find_map(|r| l.strip_prefix(r)?.strip_prefix('\\').map(str::to_string))
}

/// Ce programme fait-il partie de Windows, dans un dossier réservé à Windows et
/// aux administrateurs ? Un nom court (`SERVIC~1`) ou un flux (`Tasks:x`) cacherait
/// le vrai dossier : refusés.
pub fn is_windows_component(image: &str) -> bool {
    below_windows(image).is_some_and(|r| !r.contains([':', '~']) && !r.split('\\').any(|c| c == "..") && !OPEN_TO_ALL.iter().any(|d| r.starts_with(d)))
}

/// Programme de Windows dont le travail est d'exécuter le code d'un autre : en
/// cas d'attaque, l'arrêter ne met pas Windows en danger.
pub fn runs_foreign_code(image: &str) -> bool {
    matches!(
        crate::agentic::base(image).as_str(),
        "powershell.exe" | "powershell_ise.exe" | "cmd.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe" | "rundll32.exe" | "regsvr32.exe"
            | "msbuild.exe" | "installutil.exe" | "regasm.exe" | "regsvcs.exe" | "cipher.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_windows_folders_are_trusted() {
        for p in [r"C:\Windows\explorer.exe", r"c:\WINDOWS\System32\svchost.exe", r"C:/Windows/SysWOW64/cmd.exe", r"\\?\C:\Windows\System32\cmd.exe", r#""C:\Windows\System32\cmd.exe""#] {
            assert!(is_windows_component(p), "{p}");
        }
        for p in [
            r"C:\WindowsX\x.exe",
            r"C:\Windows.old\x.exe",
            r"C:\Windows\Temp\x.exe",
            r"C:\Windows\Tasks\x.exe",
            r"C:\Windows\Tasks:x.exe",
            r"C:\Windows\System32\spool\drivers\color\x.exe",
            r"C:\Windows\..\Users\x.exe",
            r"C:\Windows\SERVIC~1\x.exe",
            r"C:\Users\moi\windows\system32\svchost.exe",
            r"C:\Users\moi\Downloads\explorer.exe",
            "",
        ] {
            assert!(!is_windows_component(p), "{p}");
        }
    }
}
