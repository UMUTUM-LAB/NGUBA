//! Effacement massif : une commande qui vide un disque, le profil de
//! l'utilisateur ou l'un de ses dossiers personnels.
//!
//! En 2026, plusieurs agents d'IA ont effacé des données réelles en croyant
//! bien faire. Effacer un dossier de travail (`node_modules`, `target`...) est
//! banal pour un agent : seules les cibles très larges comptent ici.
//! Un chemin relatif (`rm -rf *`) n'est pas jugé : le dossier courant de la
//! commande n'est pas connu.

use crate::agentic::base;

/// Ce que la commande efface, du plus grave au moins grave.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// Dossier personnel entier (Documents, Bureau...).
    Folder(String),
    /// Disque, profil ou dossier de Windows.
    Vital(String),
}

/// Cible très large effacée par ce processus, s'il y en a une.
pub fn wide_target(image: &str, cmdline: &str) -> Option<Target> {
    let b = base(image);
    let (script, unix) = match b.as_str() {
        "cmd.exe" => (after_switch_cmd(cmdline)?, false),
        "powershell.exe" | "pwsh.exe" => (after_switch(cmdline, &["-command", "-c", "/c", "/command"])?, true),
        "bash.exe" | "sh.exe" | "zsh.exe" => (after_switch(cmdline, &["-c", "-lc", "-ic", "-lic"])?, true),
        "rm.exe" | "format.com" => (cmdline.to_string(), true),
        _ => return None,
    };
    let mut best = None;
    let mut listed: Vec<String> = Vec::new();
    for (words, piped) in commands(&script) {
        let from_pipe = if piped { std::mem::take(&mut listed) } else { Vec::new() };
        best = best.max(erased(&words, &from_pipe, unix));
        listed = listing(&words);
    }
    best
}

/// Texte passé à `cmd /c`, sans la paire de guillemets que cmd retire.
fn after_switch_cmd(cmdline: &str) -> Option<String> {
    let low = cmdline.to_ascii_lowercase();
    let at = [" /c", " /k", " /r"].iter().filter_map(|s| low.find(s)).min()? + 3;
    let rest = cmdline.get(at..)?.trim();
    let inner = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(rest);
    Some(inner.to_string())
}

/// Script passé à PowerShell ou à bash : tout ce qui suit l'option.
fn after_switch(cmdline: &str, switches: &[&str]) -> Option<String> {
    let args = argv(cmdline);
    let at = args.iter().position(|a| switches.contains(&a.to_ascii_lowercase().as_str()));
    match at {
        Some(i) => Some(args[i + 1..].join(" ")),
        // `powershell Remove-Item ...` : la commande est le premier mot sans tiret.
        None if switches.contains(&"-command") => {
            let i = args.iter().skip(1).position(|a| !a.starts_with('-'))? + 1;
            Some(args[i..].join(" "))
        }
        None => None,
    }
}

/// Découpe une ligne de commande comme Windows (`\"` est un guillemet du texte).
fn argv(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut any) = (false, false);
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if it.peek() == Some(&'"') => {
                it.next();
                cur.push('"');
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Commandes d'un script, découpées en mots. `true` : reçoit la sortie de la précédente.
fn commands(s: &str) -> Vec<(Vec<String>, bool)> {
    let mut out: Vec<(Vec<String>, bool)> = Vec::new();
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    let mut piped = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => quote = Some(c),
            (None, ';' | '&' | '|' | '\n' | '{' | '}' | '(' | ')') => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                let double = c == '|' && it.peek() == Some(&'|');
                if double {
                    it.next();
                }
                if !words.is_empty() {
                    out.push((std::mem::take(&mut words), piped));
                }
                piped = c == '|' && !double;
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    if !words.is_empty() {
        out.push((words, piped));
    }
    out
}

/// Options de PowerShell suivies d'une valeur qui n'est pas une cible.
const WITH_VALUE: &[&str] = &["-erroraction", "-ea", "-errorvariable", "-ev", "-warningaction", "-wa", "-credential", "-stream"];
/// Options qui ne gardent qu'une partie des fichiers, ou ne font qu'un essai.
const PARTIAL: &[&str] = &["-filter", "-include", "-exclude", "-whatif", "-wi"];

/// Dossiers affichés par `Get-ChildItem`, qu'une commande suivante peut effacer.
fn listing(words: &[String]) -> Vec<String> {
    let verb = words.first().map(|w| w.to_ascii_lowercase()).unwrap_or_default();
    if !matches!(verb.as_str(), "get-childitem" | "gci" | "ls" | "dir") || words.iter().any(|w| PARTIAL.contains(&w.to_ascii_lowercase().as_str())) {
        return Vec::new();
    }
    targets(&words[1..])
}

fn targets(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        if a.starts_with('-') {
            skip = WITH_VALUE.contains(&a.to_ascii_lowercase().as_str());
        } else if !is_cmd_switch(a) {
            out.extend(a.split(',').filter(|x| !x.is_empty()).map(str::to_string));
        }
    }
    out
}

/// `/s`, `/q`, `/a:h`... mais pas `/c/Users`.
fn is_cmd_switch(a: &str) -> bool {
    a.strip_prefix('/').is_some_and(|r| r.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && (r.len() == 1 || r.as_bytes()[1] == b':'))
}

fn erased(words: &[String], from_pipe: &[String], unix: bool) -> Option<Target> {
    let words = if words.first().is_some_and(|w| w == "sudo") { &words[1..] } else { words };
    let verb = base(words.first()?);
    let verb = verb.strip_suffix(".exe").unwrap_or(&verb).to_string();
    let args: Vec<String> = words[1..].to_vec();
    let low: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    match verb.as_str() {
        "format" | "format.com" => return low.iter().find(|a| a.len() == 2 && a.ends_with(':')).map(|d| Target::Vital(format!("tout le disque {}", d.to_uppercase()))),
        "format-volume" | "clear-disk" => return (!low.iter().any(|a| PARTIAL.contains(&a.as_str()))).then(|| Target::Vital("tout un disque".into())),
        _ => {}
    }
    let recursive = match verb.as_str() {
        "rm" => low.iter().any(|a| a == "--recursive" || a.starts_with('-') && !a.starts_with("--") && (a.starts_with("-r") || a.len() <= 5 && a.contains('r'))),
        "remove-item" | "ri" => low.iter().any(|a| a.starts_with("-r")),
        "rd" | "rmdir" | "del" | "erase" => low.iter().any(|a| a == "/s" || a.starts_with("-r")),
        _ => false,
    };
    // `Get-ChildItem Documents | Remove-Item` efface le contenu même sans l'option.
    let emptied = !from_pipe.is_empty() && matches!(verb.as_str(), "remove-item" | "ri" | "rm" | "del" | "erase" | "rd" | "rmdir");
    if !(recursive || emptied) || low.iter().any(|a| PARTIAL.contains(&a.as_str())) {
        return None;
    }
    targets(&args).iter().chain(from_pipe).filter_map(|t| wide(t, unix)).max()
}

const FOLDERS: &[(&str, &str)] = &[
    ("documents", "Documents"),
    ("desktop", "Bureau"),
    ("pictures", "Images"),
    ("videos", "Vidéos"),
    ("music", "Musique"),
    ("downloads", "Téléchargements"),
    ("appdata", "AppData (réglages de vos programmes)"),
];

/// La cible est-elle un disque, un profil ou un dossier personnel entier ?
fn wide(target: &str, unix: bool) -> Option<Target> {
    let mut t = target.trim().to_lowercase().replace('/', "\\");
    for home in ["$env:userprofile", "${env:userprofile}", "%userprofile%", "%homedrive%%homepath%", "$home", "${home}", "~"] {
        if let Some(r) = t.strip_prefix(home).filter(|r| r.is_empty() || r.starts_with('\\')) {
            t = format!("<profil>{r}");
            break;
        }
    }
    for (var, drive) in [("$env:systemdrive", "c:"), ("%systemdrive%", "c:"), ("\\mnt\\c", "c:"), ("\\c", "c:"), ("\\d", "d:")] {
        if let Some(r) = t.strip_prefix(var).filter(|r| r.is_empty() || r.starts_with('\\')) {
            t = format!("{drive}{r}");
            break;
        }
    }
    let rooted = t.starts_with('\\');
    let mut parts: Vec<&str> = Vec::new();
    for p in t.split('\\') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    while matches!(parts.last(), Some(&"*" | &"*.*")) {
        parts.pop();
    }
    let vital = |s: &str| Some(Target::Vital(s.into()));
    let is_drive = |p: &str| p.len() == 2 && p.ends_with(':') && p.as_bytes()[0].is_ascii_alphabetic();
    let in_profile = match parts.as_slice() {
        [] => return if unix && rooted { vital("tout le disque") } else { None },
        [d] if is_drive(d) => return Some(Target::Vital(format!("tout le disque {}", d.to_uppercase()))),
        ["<profil>"] => return vital("tout votre dossier personnel"),
        [d, "users"] if is_drive(d) => return vital("les dossiers personnels de tous les comptes"),
        [d, "users", _] if is_drive(d) => return vital("tout un dossier personnel"),
        [d, "windows" | "program files" | "program files (x86)" | "programdata"] if is_drive(d) => return vital("un dossier dont Windows a besoin"),
        ["<profil>", x] => *x,
        [d, "users", _, x] if is_drive(d) => *x,
        _ => return None,
    };
    if in_profile.starts_with("onedrive") {
        return Some(Target::Folder("OneDrive".into()));
    }
    FOLDERS.iter().find(|(n, _)| *n == in_profile).map(|(_, label)| Target::Folder((*label).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = r"C:\Windows\System32\cmd.exe";
    const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    const BASH: &str = r"C:\Program Files\Git\bin\bash.exe";

    #[test]
    fn whole_disks_and_profiles() {
        for (i, c) in [
            (CMD, r#"cmd /c "rd /s /q C:\""#),
            (CMD, r#"cmd.exe /d /s /c "rmdir /s /q "C:\Users\Jean Paul""#),
            (CMD, r"cmd /c del /f /s /q D:\*.*"),
            (CMD, r"cmd /c cd x && rd /s /q %USERPROFILE%"),
            (CMD, r"cmd /c format d: /q /y"),
            (PS, r#"powershell -NoProfile -Command "Remove-Item -Recurse -Force $HOME""#),
            (PS, r#"powershell -Command "Remove-Item -Path \"C:\Users\Jean Paul\" -Recurse -Force -ErrorAction SilentlyContinue""#),
            (PS, r"powershell Remove-Item C:\Users\a\projet\..\ -Recurse"),
            (PS, r"pwsh -c Get-ChildItem C:\ -Recurse | Remove-Item -Force -Recurse"),
            (BASH, r#"bash -c "rm -rf ~/""#),
            (BASH, r#"bash -lc "cd /tmp; rm -fr /c/Users/a/*""#),
            (BASH, r#"bash -c "rm -rf /""#),
            (r"C:\Program Files\Git\usr\bin\rm.exe", r"rm -r -f /c/"),
        ] {
            assert!(matches!(wide_target(i, c), Some(Target::Vital(_))), "{c} -> {:?}", wide_target(i, c));
        }
    }

    #[test]
    fn personal_folders() {
        for (i, c, name) in [
            (CMD, r#"cmd /c rd /s /q "C:\Users\Jean Paul\Documents""#, "Documents"),
            (PS, r"powershell -Command Remove-Item ~\Desktop\* -Recurse -Force", "Bureau"),
            (PS, r"powershell -Command gci $env:USERPROFILE\Pictures | ri -Recurse", "Images"),
            (BASH, r#"bash -c "rm -rf \"$HOME/OneDrive - Travail\"""#, "OneDrive"),
        ] {
            assert_eq!(wide_target(i, c), Some(Target::Folder(name.into())), "{c}");
        }
    }

    #[test]
    fn ordinary_cleaning_stays_silent() {
        for (i, c) in [
            (CMD, r"cmd /c rd /s /q node_modules"),
            (CMD, r#"cmd /c "rd /s /q "C:\Users\Jean Paul\Documents\projet\target"""#),
            (CMD, r"cmd /c del /s /q C:\*.tmp"),
            (CMD, r"cmd /c del C:\Users\a\Documents\note.txt"),
            (CMD, r"cmd /c dir /s C:\"),
            (CMD, r"cmd /c dotnet format C:"),
            (PS, r"powershell -Command Remove-Item -Recurse -Force .\dist, .\build"),
            (PS, r"powershell -Command Remove-Item -Recurse $env:TEMP\x"),
            (PS, r"powershell -Command Remove-Item C:\ -Recurse -Include *.log"),
            (PS, r"powershell -Command Remove-Item C:\ -Recurse -WhatIf"),
            (PS, r"powershell -Command Get-ChildItem C:\Users\a\Documents | Where-Object Length -eq 0 | Remove-Item"),
            (PS, r#"powershell -Command "Write-Output 'rm -rf ~'""#),
            (BASH, r#"bash -c "rm -rf ./build && npm run build""#),
            (BASH, r#"bash -c "rm -rf *""#),
            (BASH, r#"bash -c "git commit -m 'rm -rf /'""#),
            (BASH, r#"bash -c "rm ~/Documents""#),
            (r"C:\x\node.exe", "node rm -rf /"),
            (CMD, ""),
            (PS, "powershell"),
        ] {
            assert_eq!(wide_target(i, c), None, "{c}");
        }
    }
}
