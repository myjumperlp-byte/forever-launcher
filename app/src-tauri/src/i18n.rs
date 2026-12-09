//! Messages shown to the player (steps, errors, journal) in French, English, Spanish and Portuguese (Latin America).
//! The UI sends the language it uses (`set_language`); English is the fallback.

use std::fmt::Display;
use std::sync::atomic::{AtomicUsize, Ordering};

static LANG: AtomicUsize = AtomicUsize::new(1);

/// fr, en, es, pt (anything else: en).
pub fn set(lang: &str) {
    let i = match lang.get(..2).unwrap_or("").to_ascii_lowercase().as_str() {
        "fr" => 0,
        "es" => 2,
        "pt" => 3,
        _ => 1,
    };
    LANG.store(i, Ordering::Relaxed);
}

/// The message in the current language.
pub fn t(key: &str) -> &'static str {
    let texts = MESSAGES.iter().find(|(k, _)| *k == key).map(|(_, v)| v).unwrap_or(&[""; 4]);
    texts[LANG.load(Ordering::Relaxed)]
}

/// The message with each `{}` replaced by the next argument.
pub fn tf(key: &str, args: &[&dyn Display]) -> String {
    let mut out = String::new();
    let mut args = args.iter();
    let mut parts = t(key).split("{}").peekable();
    while let Some(part) = parts.next() {
        out.push_str(part);
        if parts.peek().is_some() {
            if let Some(a) = args.next() {
                out.push_str(&a.to_string());
            }
        }
    }
    out
}

type Texts = [&'static str; 4];

#[rustfmt::skip]
const MESSAGES: &[(&str, Texts)] = &[
    // launch steps
    ("step_connecting", ["Connexion au serveur…", "Connecting to the server…", "Conectando con el servidor…", "Conectando ao servidor…"]),
    ("step_preparing", ["Préparation du jeu…", "Preparing the game…", "Preparando el juego…", "Preparando o jogo…"]),
    ("cert_renewed", ["certificat du serveur renouvelé", "server certificate renewed", "certificado del servidor renovado", "certificado do servidor renovado"]),
    ("step_launching", ["Lancement de World of Warcraft…", "Starting World of Warcraft…", "Iniciando World of Warcraft…", "Iniciando World of Warcraft…"]),
    ("running", ["Jeu lancé : connectez-vous au royaume", "Game started: log in to the realm", "Juego iniciado: entra al reino", "Jogo iniciado: entre no reino"]),
    ("ready", ["Clé du serveur en place : entrez dans le royaume", "Server key in place: enter the realm", "Clave del servidor lista: entra al reino", "Chave do servidor pronta: entre no reino"]),
    ("closed", ["Le jeu est fermé", "The game is closed", "El juego se cerró", "O jogo foi fechado"]),
    ("not_started", ["Le jeu n'a pas démarré (aucun Wow.exe trouvé en 3 minutes)", "The game did not start (no Wow.exe found within 3 minutes)", "El juego no arrancó (no se encontró Wow.exe en 3 minutos)", "O jogo não iniciou (nenhum Wow.exe encontrado em 3 minutos)"]),
    ("mac_copying", ["Copie du jeu pour Forever (première fois ou après une mise à jour)…", "Copying the game for Forever (first time or after an update)…", "Copiando el juego para Forever (primera vez o tras una actualización)…", "Copiando o jogo para o Forever (primeira vez ou após uma atualização)…"]),
    ("mac_signing", ["Signature de la copie du jeu…", "Signing the game copy…", "Firmando la copia del juego…", "Assinando a cópia do jogo…"]),
    // macOS: why the game may access the local network (shown in the system's permission dialog)
    ("local_network_reason", ["Se connecter au serveur Forever sur votre réseau local", "Connect to the Forever server on your local network", "Conectarse al servidor Forever en su red local", "Conectar-se ao servidor Forever na sua rede local"]),
    // preparation: a value that did not end up where the client reads it
    ("wtf_not_written", ["le portail n'a pas pu être écrit dans {}", "the portal could not be written to {}", "no se pudo escribir el portal en {}", "não foi possível gravar o portal em {}"]),
    ("ticket_broken", ["ticket de connexion non relu dans le registre ({})", "login ticket could not be read back from the registry ({})", "no se pudo releer el ticket de inicio del registro ({})", "não foi possível reler o ticket de login do registo ({})"]),
    ("prefs_not_written", ["la préférence {} n'a pas été enregistrée", "preference {} was not stored", "la preferencia {} no se guardó", "a preferência {} não foi gravada"]),
    // macOS: the loopback relay the game connects to (Local Network privacy would block the server's address)
    ("relay_busy", ["{} est déjà utilisé par un autre programme", "{} is already in use by another program", "{} ya está en uso por otro programa", "{} já está em uso por outro programa"]),
    ("relay_bind", ["le port {} est déjà utilisé ({})", "port {} is already in use ({})", "el puerto {} ya está en uso ({})", "a porta {} já está em uso ({})"]),
    // launch errors
    ("already_running", ["le jeu est déjà lancé", "the game is already running", "el juego ya está abierto", "o jogo já está aberto"]),
    ("linux_only", ["réservé à Linux", "Linux only", "solo Linux", "somente Linux"]),
    ("game_not_found", ["{} introuvable : choisis le dossier qui contient Wow.exe", "{} not found: choose the folder that holds Wow.exe", "{} no encontrado: elige la carpeta que contiene Wow.exe", "{} não encontrado: escolha a pasta que contém o Wow.exe"]),
    ("login_first", ["connectez-vous d'abord", "log in first", "inicia sesión primero", "entre na sua conta primeiro"]),
    ("session_expired", ["session expirée : reconnectez-vous", "session expired: log in again", "sesión caducada: vuelve a iniciar sesión", "sessão expirada: entre novamente"]),
    ("session_save", ["enregistrement de la session : {}", "saving the session: {}", "guardando la sesión: {}", "salvando a sessão: {}"]),
    // a new login epoch: the saved token was dropped once, so the server stores the 64-byte key again
    ("login_after_migration", ["Reconnexion nécessaire : saisissez votre mot de passe une fois — le serveur a été migré.", "Sign in again: enter your password once — the server was migrated.", "Vuelve a iniciar sesión: introduce tu contraseña una vez — el servidor se migró.", "Entre novamente: digite sua senha uma vez — o servidor foi migrado."]),
    ("launch_failed", ["lancement de {} : {}", "starting {}: {}", "iniciando {}: {}", "iniciando {}: {}"]),
    ("wtf_folder", ["dossier WTF : {}", "WTF folder: {}", "carpeta WTF: {}", "pasta WTF: {}"]),
    ("registry", ["registre : {}", "registry: {}", "registro: {}", "registro: {}"]),
    ("mac_failed", ["{} a échoué : {}", "{} failed: {}", "{} falló: {}", "{} falhou: {}"]),
    ("mac_not_started", ["le jeu n'a pas pu démarrer (open : {})", "the game could not start (open: {})", "el juego no pudo arrancar (open: {})", "o jogo não pôde iniciar (open: {})"]),
    ("mac_module", ["le module Forever ne s'est pas chargé dans le jeu", "the Forever module was not loaded into the game", "el módulo Forever no se cargó en el juego", "o módulo Forever não foi carregado no jogo"]),
    ("mac_key", ["dérivation de la clé du ticket impossible", "could not derive the ticket key", "no se pudo derivar la clave del ticket", "não foi possível derivar a chave do ticket"]),
    ("mac_encrypt", ["chiffrement du ticket impossible ({})", "could not encrypt the ticket ({})", "no se pudo cifrar el ticket ({})", "não foi possível criptografar o ticket ({})"]),
    ("mac_user", ["nom d'utilisateur inconnu", "unknown user name", "nombre de usuario desconocido", "nome de usuário desconhecido"]),
    // server API
    ("address_not_found", ["adresse du serveur introuvable ({})", "server address not found ({})", "dirección del servidor no encontrada ({})", "endereço do servidor não encontrado ({})"]),
    ("unexpected_answer", ["réponse inattendue du serveur", "unexpected answer from the server", "respuesta inesperada del servidor", "resposta inesperada do servidor"]),
    ("authenticator", ["ce compte utilise un authentificateur, non géré par le launcher", "this account uses an authenticator, which the launcher does not support", "esta cuenta usa un autenticador, que el launcher no admite", "esta conta usa um autenticador, que o launcher não suporta"]),
    ("bad_login", ["e-mail ou mot de passe incorrect", "wrong e-mail or password", "correo o contraseña incorrectos", "e-mail ou senha incorretos"]),
    ("remember_refused", ["le serveur refuse la connexion automatique (HTTP {})", "the server refuses automatic login (HTTP {})", "el servidor rechaza el inicio de sesión automático (HTTP {})", "o servidor recusa o login automático (HTTP {})"]),
    ("banned", ["compte banni", "account banned", "cuenta suspendida", "conta banida"]),
    ("server_error", ["erreur du serveur (HTTP {})", "server error (HTTP {})", "error del servidor (HTTP {})", "erro do servidor (HTTP {})"]),
    ("unreachable", ["serveur injoignable", "server unreachable", "servidor inaccesible", "servidor inacessível"]),
    ("network_error", ["erreur réseau : {}", "network error: {}", "error de red: {}", "erro de rede: {}"]),
    ("no_news", ["pas de nouveautés (HTTP {})", "no news (HTTP {})", "sin novedades (HTTP {})", "sem novidades (HTTP {})"]),
    ("unexpected_site", ["réponse inattendue du site", "unexpected answer from the website", "respuesta inesperada del sitio", "resposta inesperada do site"]),
    // PC checks and setup
    ("wine_system", ["Wine (système)", "Wine (system)", "Wine (sistema)", "Wine (sistema)"]),
    ("no_resolve", ["{} ne se résout pas", "{} does not resolve", "{} no se resuelve", "{} não é resolvido"]),
    ("hosts_wrong", ["{} → {} (attendu {})", "{} → {} (expected {})", "{} → {} (se esperaba {})", "{} → {} (esperado {})"]),
    ("hosts_missing", ["{} n'est pas dans le fichier hosts", "{} is not in the hosts file", "{} no está en el archivo hosts", "{} não está no arquivo hosts"]),
    ("cert_store_unreadable", ["magasin de certificats illisible", "certificate store unreadable", "almacén de certificados ilegible", "repositório de certificados ilegível"]),
    ("cert_ok_windows", ["certificat du serveur reconnu par Windows", "server certificate trusted by Windows", "certificado del servidor reconocido por Windows", "certificado do servidor reconhecido pelo Windows"]),
    ("cert_missing", ["certificat du serveur non installé", "server certificate not installed", "certificado del servidor no instalado", "certificado do servidor não instalado"]),
    ("cert_ok_macos", ["certificat du serveur approuvé par macOS", "server certificate trusted by macOS", "certificado del servidor aprobado por macOS", "certificado do servidor aprovado pelo macOS"]),
    ("cert_not_trusted", ["certificat du serveur non approuvé", "server certificate not trusted", "certificado del servidor no aprobado", "certificado do servidor não aprovado"]),
    ("cert_not_installed", ["certificat du serveur différent de celui installé ici", "server certificate differs from the one installed here", "certificado del servidor distinto del instalado aquí", "certificado do servidor diferente do instalado aqui"]),
    ("cert_ok_prefix", ["certificat installé dans le préfixe Wine", "certificate installed in the Wine prefix", "certificado instalado en el prefijo de Wine", "certificado instalado no prefixo do Wine"]),
    ("prefix_missing", ["préfixe Wine pas encore créé", "Wine prefix not created yet", "prefijo de Wine aún no creado", "prefixo do Wine ainda não criado"]),
    ("cert_not_in_prefix", ["certificat absent du préfixe Wine", "certificate missing from the Wine prefix", "certificado ausente del prefijo de Wine", "certificado ausente do prefixo do Wine"]),
    ("bad_portal", ["portail invalide", "invalid portal", "portal no válido", "portal inválido"]),
    ("admin_refused", ["autorisation administrateur refusée", "administrator permission refused", "permiso de administrador denegado", "permissão de administrador recusada"]),
    ("install_wait", ["attente de l'installation impossible", "could not wait for the installation", "no se pudo esperar a la instalación", "não foi possível aguardar a instalação"]),
    ("install_failed", ["échec de l'installation (code {})", "installation failed (code {})", "la instalación falló (código {})", "a instalação falhou (código {})"]),
    ("hosts_prompt", ["Legacy of Azeroth : ajout du serveur dans le fichier hosts.", "Legacy of Azeroth: adding the server to the hosts file.", "Legacy of Azeroth: añadiendo el servidor al archivo hosts.", "Legacy of Azeroth: adicionando o servidor ao arquivo hosts."]),
    ("hosts_refused", ["autorisation refusée pour le fichier hosts", "permission refused for the hosts file", "permiso denegado para el archivo hosts", "permissão recusada para o arquivo hosts"]),
    ("hosts_write_failed", ["écriture du fichier hosts impossible : {}", "could not write the hosts file: {}", "no se pudo escribir el archivo hosts: {}", "não foi possível gravar o arquivo hosts: {}"]),
    ("hosts_write_failed_pkexec", ["écriture du fichier hosts impossible (pkexec)", "could not write the hosts file (pkexec)", "no se pudo escribir el archivo hosts (pkexec)", "não foi possível gravar o arquivo hosts (pkexec)"]),
    ("hosts_denied_hint", [" — le fichier hosts est verrouillé ou protégé : désactive la protection du fichier hosts de l'antivirus et l'« Accès contrôlé aux dossiers » de Windows Defender, puis réessaie", " — the hosts file is locked or protected: turn off the antivirus' hosts protection and Windows Defender's \"Controlled folder access\", then try again", " — el archivo hosts está bloqueado o protegido: desactiva la protección del archivo hosts del antivirus y el «Acceso controlado a carpetas» de Windows Defender, y vuelve a intentarlo", " — o arquivo hosts está bloqueado ou protegido: desative a proteção do arquivo hosts do antivírus e o «Acesso controlado a pastas» do Windows Defender e tente de novo"]),
    ("cert_trust_failed", ["certificat non approuvé : {}", "certificate not trusted: {}", "certificado no aprobado: {}", "certificado não aprovado: {}"]),
    ("prefix_error", ["préfixe {} : {}", "prefix {}: {}", "prefijo {}: {}", "prefixo {}: {}"]),
    ("wine_not_found", ["wine est introuvable", "wine not found", "no se encontró wine", "wine não encontrado"]),
    ("umu_not_found", ["umu-run est introuvable (paquet umu-launcher)", "umu-run not found (umu-launcher package)", "no se encontró umu-run (paquete umu-launcher)", "umu-run não encontrado (pacote umu-launcher)"]),
    ("proton_not_found", ["Proton introuvable : {}", "Proton not found: {}", "Proton no encontrado: {}", "Proton não encontrado: {}"]),
    ("umu_namespace", ["umu ne peut pas démarrer son conteneur : les « user namespaces » non privilégiés sont désactivés sur ce système (sysctl kernel.unprivileged_userns_clone=1, puis relancer)", "umu cannot start its container: unprivileged user namespaces are disabled on this system (sysctl kernel.unprivileged_userns_clone=1, then start again)", "umu no puede iniciar su contenedor: los «user namespaces» sin privilegios están desactivados en este sistema (sysctl kernel.unprivileged_userns_clone=1 y volver a iniciar)", "o umu não consegue iniciar o seu contêiner: os «user namespaces» sem privilégios estão desativados neste sistema (sysctl kernel.unprivileged_userns_clone=1 e iniciar de novo)"]),
    ("command_failed", ["{} a échoué : {}", "{} failed: {}", "{} falló: {}", "{} falhou: {}"]),
    ("no_update", ["aucune mise à jour disponible", "no update available", "no hay actualización disponible", "nenhuma atualização disponível"]),
    ("update_bad_file", ["le fichier téléchargé n'est pas un build du launcher", "the downloaded file is not a launcher build", "el archivo descargado no es una compilación del launcher", "o arquivo baixado não é uma compilação do launcher"]),
    // key patcher (journal)
    ("bad_public_key", ["clé publique du serveur invalide", "invalid server public key", "clave pública del servidor no válida", "chave pública do servidor inválida"]),
    ("bad_region_group", ["groupe de région invalide (2-12, sauf 9)", "invalid region group (2-12, except 9)", "grupo de región no válido (2-12, excepto 9)", "grupo de região inválido (2-12, exceto 9)"]),
    ("write_refused", ["écriture refusée", "write refused", "escritura rechazada", "gravação recusada"]),
    ("verify_failed", ["vérification échouée", "check failed", "verificación fallida", "verificação falhou"]),
    ("memory_changed", ["la mémoire a changé pendant l'écriture", "memory changed while writing", "la memoria cambió durante la escritura", "a memória mudou durante a gravação"]),
    ("key_restored", ["clé du serveur remise en place", "server key put back", "clave del servidor restablecida", "chave do servidor restaurada"]),
    ("key_write_error", ["écriture de la clé : {}", "writing the key: {}", "escribiendo la clave: {}", "gravando a chave: {}"]),
    ("key_store_freed", ["magasin de clés libéré, nouvelle recherche à la prochaine connexion", "key store freed, searching again at the next login", "almacén de claves liberado, nueva búsqueda en el próximo inicio de sesión", "repositório de chaves liberado, nova busca no próximo login"]),
    ("key_write_closed", ["fenêtre d'écriture fermée, accès en écriture libéré", "write window closed, write access released", "ventana de escritura cerrada, acceso de escritura liberado", "janela de escrita fechada, acesso de escrita liberado"]),
    ("key_store_late", ["magasin de clés trouvé après la fenêtre d'écriture, non écrit : {}", "key store found after the write window, not written: {}", "almacén de claves encontrado tras la ventana de escritura, sin escribir: {}", "repositório de chaves encontrado após a janela de escrita, não gravado: {}"]),
    ("game_process", ["processus du jeu : PID {}", "game process: PID {}", "proceso del juego: PID {}", "processo do jogo: PID {}"]),
    ("key_written", ["clé du serveur écrite (groupe {})", "server key written (group {})", "clave del servidor escrita (grupo {})", "chave do servidor gravada (grupo {})"]),
    ("key_write_retry", ["écriture de la clé : {}, nouvel essai", "writing the key: {}, retrying", "escribiendo la clave: {}, reintentando", "gravando a chave: {}, tentando de novo"]),
    ("waiting_realm", ["en attente de l'entrée dans le royaume…", "waiting for the realm login…", "esperando la entrada al reino…", "aguardando a entrada no reino…"]),
    ("key_store_missing", ["magasin de clés pas encore trouvé, recherche en cours", "key store not found yet, still searching", "almacén de claves aún no encontrado, seguimos buscando", "repositório de chaves ainda não encontrado, continuamos a procurar"]),
    ("key_store_broad_scan", ["magasin de clés pas encore dans le tas, recherche dans toutes les zones modifiables", "key store not on the heap so far, scanning every writable region", "almacén de claves aún no en el heap, buscando en todas las zonas escribibles", "repositório de chaves ainda não no heap, procurando em todas as zonas graváveis"]),
    ("many_key_stores_patched", ["{} magasins de clés, tous corrigés", "{} key stores, all patched", "{} almacenes de claves, todos corregidos", "{} repositórios de chaves, todos corrigidos"]),
    ("key_store_at", ["magasin de clés à {}", "key store at {}", "almacén de claves en {}", "repositório de chaves em {}"]),
    ("key_store_shared", ["magasin de clés dans une image d'un fichier sur disque, non écrit : {}", "key store in a mapping of a file on disk, not written: {}", "almacén de claves en una proyección de un archivo en disco, sin escribir: {}", "repositório de chaves numa projeção de um ficheiro em disco, não gravado: {}"]),
    ("key_store_readonly", ["magasin de clés dans une page en lecture seule, non écrit : {}", "key store in a read-only page, not written: {}", "almacén de claves en una página de solo lectura, sin escribir: {}", "repositório de chaves numa página só de leitura, não gravado: {}"]),
    ("key_write_failed_at", ["clé non écrite à {} : {}", "key not written at {}: {}", "clave no escrita en {}: {}", "chave não gravada em {}: {}"]),
    ("no_game_account", ["le serveur n'a indiqué aucun compte de jeu", "the server named no game account", "el servidor no indicó ninguna cuenta de juego", "o servidor não indicou nenhuma conta de jogo"]),
    // preflight: the certificate the client will see, checked before the client is started
    ("step_tls", ["Vérification du certificat du serveur…", "Checking the server certificate…", "Comprobando el certificado del servidor…", "Verificando o certificado do servidor…"]),
    ("tls_failed", ["connexion TLS au serveur impossible : {}", "TLS connection to the server failed: {}", "conexión TLS con el servidor fallida: {}", "ligação TLS ao servidor falhou: {}"]),
    ("cert_expiring", ["le certificat du serveur expire dans {} jour(s)", "the server certificate expires in {} day(s)", "el certificado del servidor caduca en {} día(s)", "o certificado do servidor expira em {} dia(s)"]),
    // key store gate at the login and what a session did (session.log)
    ("key_store_found", ["magasin de clés trouvé après {} ms", "key store found after {} ms", "almacén de claves encontrado tras {} ms", "repositório de chaves encontrado após {} ms"]),
    ("key_store_patched", ["magasin de clés corrigé avant le login ({} thread(s) arrêté(s), {} relancé(s))", "key store patched before login ({} thread(s) stopped, {} resumed)", "almacén de claves corregido antes del inicio de sesión ({} hilo(s) detenido(s), {} reanudado(s))", "repositório de chaves corrigido antes do login ({} thread(s) parado(s), {} retomado(s))"]),
    ("key_patch_incomplete", ["pas entièrement corrigé : {} : {}", "not fully patched: {}: {}", "no corregido del todo: {}: {}", "não corrigido por completo: {}: {}"]),
    ("key_store_abort", ["aucun magasin de clés après {} s : démarrage annulé (strict)", "no key store after {} s: start cancelled (strict)", "sin almacén de claves tras {} s: inicio cancelado (strict)", "nenhum repositório de chaves após {} s: início cancelado (strict)"]),
    ("key_store_unwritable", ["magasin de clés trouvé mais non écrit : {} ({})", "key store found but not written: {} ({})", "almacén de claves encontrado pero no escrito: {} ({})", "repositório de chaves encontrado mas não gravado: {} ({})"]),
    ("key_store_abort_unwritable", ["aucun magasin de clés inscriptible après {} s ({} : {}) : démarrage annulé (strict)", "no writable key store after {} s ({}: {}): start cancelled (strict)", "ningún almacén de claves escribible tras {} s ({}: {}): inicio cancelado (strict)", "nenhum repositório de chaves gravável após {} s ({}: {}): início cancelado (strict)"]),
    ("budget_exhausted", ["budget de temps du correctif épuisé", "patch time budget used up", "presupuesto de tiempo del parche agotado", "orçamento de tempo do patch esgotado"]),
    ("session_summary", ["corrigé en {} ms, {} restauration(s), fermé après {} s", "patched in {} ms, {} restore(s), closed after {} s", "corregido en {} ms, {} restauración(es), cerrado tras {} s", "corrigido em {} ms, {} restauração(ões), fechado após {} s"]),
    ("session_exit", ["jeu fermé (code {}) après {} s", "game closed (code {}) after {} s", "juego cerrado (código {}) tras {} s", "jogo fechado (código {}) após {} s"]),
    ("session_closed", ["jeu fermé après {} s", "game closed after {} s", "juego cerrado tras {} s", "jogo fechado após {} s"]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_has_four_texts_with_the_same_placeholders() {
        for (key, texts) in MESSAGES {
            let n = texts[0].matches("{}").count();
            for text in texts {
                assert!(!text.is_empty(), "{key}");
                assert_eq!(text.matches("{}").count(), n, "{key}: {text}");
            }
        }
    }

    #[test]
    fn formats_in_the_chosen_language() {
        set("es-419");
        assert_eq!(tf("server_error", &[&503]), "error del servidor (HTTP 503)");
        set("pt-BR");
        assert_eq!(t("banned"), "conta banida");
        set("de");
        assert_eq!(t("banned"), "account banned");
        set("fr");
    }
}
