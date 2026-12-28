//! Rapport d'activité facultatif : ce que Nguba a signalé et ce que
//! l'utilisateur en a fait, pour corriger les versions suivantes.
//!
//! Rien ne part sans l'accord de l'utilisateur. Le rapport est construit champ
//! par champ : un texte du journal n'est jamais recopié tel quel, donc une
//! nouvelle donnée ne peut pas s'y glisser sans être ajoutée ici.

mod report;
mod send;

pub use report::{build, Alert, Context, Decision, Report};
pub use send::{discard, last_sent, next_due, preview, send_now, Receiver, RECEIVER};

/// Version de ce que contient le rapport. L'accord de l'utilisateur vaut pour
/// cette version : l'augmenter à chaque nouvelle donnée envoyée, et Nguba
/// redemandera l'accord avant tout envoi.
pub const CONTENT_VERSION: u32 = 1;

/// Un rapport par semaine au plus.
pub const PERIOD: u64 = 7 * 86_400;
/// Le premier rapport couvre au plus les 30 derniers jours.
pub const FIRST_WINDOW: u64 = 30 * 86_400;
