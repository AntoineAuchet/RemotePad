#!/usr/bin/env python3
"""RemotePad Server — contrôle souris/clavier depuis mobile (WebSocket).

Résumé des fonctionnalités :
- Appairage : code 6 chiffres généré aléatoirement à chaque lancement,
  transporté dans le hash de l'URL du QR (jamais envoyé au serveur HTTP).
- Sécurité : échecs d'appairage cumulés PAR IP (fenêtre 10 min), 3 échecs
  → ban exponentiel (30 s, doublé à chaque récidive, plafond 1 h) ; le QR
  n'est servi qu'en local — le code ne quitte jamais le PC (srv-v14).
- Souris : SendInput natif (déplacement relatif, clics, double-clic atomique,
  molette verticale et horizontale), relâchement ciblé : RemotePad ne
  relâche QUE les boutons qu'il a lui-même enfoncés (un UP orphelin,
  notamment RIGHTUP, fait apparaître le menu contextuel de la fenêtre
  sous le curseur — c'était la cause du bug du menu contextuel).
- Clavier : saisie Unicode via KEYEVENTF_UNICODE (accents, emoji), \\n = Shift+Entrée.
- Média : volume, muet, play/pause, piste précédente/suivante.
- Raccourcis : Copier/Coller/Couper/Ctrl+Z (et Ctrl+A/Ctrl+Y), onglets
  navigateur (Ctrl+Tab), Alt+Tab (bascule fenêtre), touche Windows,
  Win+A/Tab/I/E (réglages rapides, vue des tâches, Paramètres,
  explorateur — srv-v14.8) — appuis simultanés de modificateurs en UNE
  salve SendInput atomique.
- Aperçu écran : capture (mss) → JPEG (Pillow) → base64, envoyé sur
  demande au client concerné (jamais en continu).
- Latence : ping/pong (uniquement après authentification).
- HTTP : page d'accueil avec QR, /client (no-store), /qr — serveur
  multi-threadé, une requête par appareil en parallèle.
- Multi-appareils : décompte d'appareils actifs diffusé à chaque écran
  (« N appareils actifs », srv-v14.6).
"""
import asyncio
import secrets
import socket
import string
import subprocess
import time
import webbrowser
import qrcode
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler   # srv-v14.6 : HTTP multi-thread — l'ancien HTTPServer ne servait qu'UNE requête à la fois
import threading
import os

CODE = "".join(secrets.choice(string.digits) for _ in range(6))
SERVER_VERSION = "srv-v17.3"   # v17.3 : correctifs audit (injection WS_PORT, garde _MSS, import sans effets de bord, _owner_of_port LISTENING/PID!=0, SendMessageTimeoutW, garde b0;3 sans UP orphelin) + molette fine 'f'
import sys   # srv-v15.0 : détection de plateforme
PLATFORM = sys.platform          # 'win32' / 'linux*' / 'darwin'
IS_WINDOWS = PLATFORM.startswith("win")
IS_LINUX = PLATFORM.startswith("linux")
IS_MAC = PLATFORM == "darwin"
print(f"[RemotePad] Plateforme détectée : {PLATFORM}")
MAX_ATTEMPTS = 3        # échecs cumulés PAR IP (fenêtre FAIL_WINDOW) avant ban
BAN_SECONDS = 30        # durée du 1er ban — doublée à chaque récidive
FAIL_WINDOW = 600       # fenêtre de cumul des échecs : 10 min
banned = {}             # ip -> date d'expiration du ban
failures = {}           # ip -> horodatages des échecs d'appairage récents
strikes = {}            # ip -> nombre de bans déjà subis (ban exponentiel)


def record_failure(ip):
    """Échec d'appairage cumulé PAR IP, plus par connexion (srv-v14).

    L'ancien compteur était local au handler : envoyer 2 mauvais codes puis
    rouvrir la socket ne déclenchait JAMAIS le ban — un code à 4 chiffres
    tombait en minutes. Ici les échecs se cumulent sur une fenêtre glissante,
    même répartis sur plusieurs connexions.
    """
    now = time.time()
    recent = [t for t in failures.get(ip, []) if now - t < FAIL_WINDOW]
    recent.append(now)
    failures[ip] = recent
    return len(recent) >= MAX_ATTEMPTS


def ban_ip(ip):
    """Ban exponentiel : 30 s, puis 1 min, 2 min, 4 min… plafond 1 h."""
    strikes[ip] = strikes.get(ip, 0) + 1
    duration = min(BAN_SECONDS * 2 ** (strikes[ip] - 1), 3600)
    banned[ip] = time.time() + duration
    return duration


def purge_expired():
    """Purge à chaque connexion (audit P3) : bans expirés, échecs et récidives
    hors fenêtre glissante — les dictionnaires ne grossissent plus indéfiniment,
    et une IP qui se tient à carreau pendant FAIL_WINDOW repart de zéro."""
    now = time.time()
    for ip in [i for i, t in banned.items() if t <= now]:
        banned.pop(ip, None)
    for ip in list(failures):
        recent = [t for t in failures[ip] if now - t < FAIL_WINDOW]
        if recent:
            failures[ip] = recent
        elif ip not in banned:
            failures.pop(ip, None)
            strikes.pop(ip, None)


def cleanup_security_state():
    """Purge les bans expirés et les historiques d'échecs obsolètes.

    Appelée par la boucle de surveillance (1 s) : plus aucune entrée IP
    ne s'accumule indéfiniment en mémoire.
    """
    now = time.time()
    for ip in [ip for ip, until in banned.items() if now >= until]:
        del banned[ip]
    for ip in [ip for ip, lst in failures.items() if all(now - t >= FAIL_WINDOW for t in lst)]:
        del failures[ip]
        # srv-v14.6 : les récidives suivent les échecs — sans ce pop, une IP
        # qui avait un jour échoué gardait ses strikes pour toujours (ban
        # exponentiel de plus en plus sévère + fuite mémoire lente) : la
        # promesse « une IP sage pendant FAIL_WINDOW repart de zéro »
        # n'était pas tenue pour les strikes.
        strikes.pop(ip, None)
authorized = set()   # clients authentifiés (pour diffuser le titre de fenêtre)

# Marqueur posé dans dwExtraInfo de TOUS nos SendInput : distinguait nos
# événements de ceux d'une autre source pendant le diagnostic du hook souris.
# Conservé (inoffensif, et utile si un nouvel outil interroge l'origine).
INJECT_MAGIC = 0x52504144

HOST = "0.0.0.0"
WS_PORT_PREF = 8765
HTTP_PORT_PREF = 8766
WS_PORT = WS_PORT_PREF
HTTP_PORT = HTTP_PORT_PREF
PORT_HOPS = 10                     # repli : 8765→8774 et 8766→8775 max (srv-v16.0)
RC_MARKER = "<title>RemotePad"     # signature des pages HTTP de RemotePad (appairage)
WORKSPACE = os.path.dirname(os.path.abspath(__file__))
QR_PATH = os.path.join(WORKSPACE, "remotepad_qr.png")
CLIENT_PATH = os.path.join(WORKSPACE, "client.html")

# srv-v17.0 : fichiers PWA servis depuis WORKSPACE (même dossier que server.py).
# Format : chemin URL -> (type MIME, nom de fichier dans WORKSPACE).
PWA_FILES = {
    "/manifest.webmanifest": ("application/manifest+json", "manifest.webmanifest"),
    "/sw.js": ("text/javascript; charset=utf-8", "sw.js"),
    "/icon.svg": ("image/svg+xml", "icon.svg"),
    "/icon-maskable.svg": ("image/svg+xml", "icon-maskable.svg"),
}


def _ipv6_ok():
    """L'IPv6 est-il utilisable sur cette machine ? (évalué une seule fois)"""
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


IPV6_OK = _ipv6_ok()


def _port_bindable(port, host=None, family=socket.AF_INET):
    """Le bind (host, port) réussit-il ? (socket neuve, sans SO_REUSEADDR :
    le test échoue si QUICONQUE écoute déjà cette ADRESSE + port.)"""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            if family == socket.AF_INET6:
                try:   # port IPv6 indépendant du port IPv4 (comportement Windows)
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            s.bind((host or HOST, port))
            return True
    except OSError:
        return False


def _http_probe(port):
    """GET http://127.0.0.1:port — le corps de la page si un serveur HTTP
    répond, sinon None (port fermé, non-HTTP, ou démarrage en cours)."""
    try:
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1.5) as r:
            return r.read(65536).decode("utf-8", "ignore")
    except Exception:
        return None


def _parse_netstat_pid(out, port, ipv6=None):
    """Extrait le PID d'un socket TCP en écoute sur `port` depuis `netstat -ano`.

    Filtre : protocole TCP, port distant `:0` (exclut TIME_WAIT/ESTABLISHED
    quelle que soit la langue de l'OS), et PID != 0. `ipv6` (True/False/None)
    permet de cibler spécifiquement IPv6 (`[...]`) ou IPv4.
    """
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4 or cols[0].upper() != "TCP":
            continue
        local, remote, pid = cols[1], cols[2], cols[-1]
        if not local.endswith(f":{port}") or not remote.endswith(":0"):
            continue
        if not pid.isdigit() or pid == "0":
            continue
        is_v6 = local.startswith("[")
        if ipv6 is not None and is_v6 != ipv6:
            continue
        return pid
    return None


def _owner_of_port(port, ipv6=None):
    """(pid, nom) du processus qui écoute sur `port` — netstat + tasklist."""
    if not IS_WINDOWS:
        return None, "?"
    try:
        out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True,
                             timeout=10).stdout
        pid = _parse_netstat_pid(out, port, ipv6=ipv6)
        if pid:
            name = "?"
            try:
                tl = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                    capture_output=True, text=True, timeout=10).stdout
                if tl and "," in tl:
                    name = tl.split(",")[0].strip('" ')
            except Exception:
                pass
            return pid, name
    except Exception:
        pass
    return None, "?"


def _kill_old_instance(pid):
    """Arrête une ANCIENNE instance RemotePad — appelée UNIQUEMENT quand son
    identité est confirmée par la signature de sa page d'appairage."""
    try:
        subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                       capture_output=True, text=True, timeout=10)
        time.sleep(1.0)   # laisser l'OS libérer réellement les ports
    except Exception:
        pass


def resolve_ports():
    """srv-v16.0 : politique de ports — jamais de kill à l'aveugle.

    Symptôme déclaré : au lancement, le navigateur ouvrait localhost:8766
    sur un AUTRE projet. Sous Windows, un bind 0.0.0.0 coexiste avec un bind
    127.0.0.1 du même port, et « localhost » va à l'écoute la plus
    spécifique : webbrowser.open montrait donc l'autre application.
    L'ancien correctif (le .bat tuait tout processus présent sur 8765/8766)
    était brutal : il tuait aussi des applications tierces sans le savoir.

    Désormais :
      1. ports préférés 8765 (WebSocket) et 8766 (HTTP) ;
      2. si l'un est pris, on IDENTIFIE l'occupant : si sa page HTTP porte
         la signature RemotePad, c'est une ancienne instance de NOUS, on
         l'arrête (évite le « serveur à moitié démarré » de srv-v14.1) ;
         sinon on NE TOUCHE PAS à l'application tierce ;
      3. repli automatique sur les ports libres suivants (10 essais),
         annoncé clairement en console ;
      4. après démarrage HTTP : auto-vérification — ce qui répond sur
         localhost:HTTP_PORT DOIT être RemotePad, sinon on refuse d'ouvrir
         le navigateur (pas de page étrangère présentée à l'utilisateur).
    """
    global WS_PORT, HTTP_PORT

    def pick(preferred, busy, avoid=None, extra_ok=None):
        if not busy:
            return preferred
        for cand in range(preferred + 1, preferred + 1 + PORT_HOPS):
            if cand == avoid or not _port_bindable(cand):
                continue
            if extra_ok and not extra_ok(cand):
                continue
            print(f"[RemotePad] Repli : le port {preferred} est indisponible → {cand}")
            return cand
        print(f"[RemotePad] ERREUR : aucun port libre de {preferred + 1} "
              f"à {preferred + PORT_HOPS}.")
        raise SystemExit(1)

    def http_ok(cand):
        # srv-v16.1 : un port HTTP candidat doit aussi être libre sur [::1]
        return not IPV6_OK or _port_bindable(cand, host="::1",
                                             family=socket.AF_INET6)

    def http_conflict():
        # srv-v16.1 : le port HTTP doit être libre en IPv4 (0.0.0.0) ET sur
        # [::1] — les navigateurs résolvent « localhost » en ::1 D'ABORD, et
        # un voisin sur [::1]:8766 suffit à envoyer le navigateur du PC sur
        # une AUTRE application (symptôme constaté en v16.0 sur le port 8766).
        if not _port_bindable(HTTP_PORT_PREF):
            return True
        if IPV6_OK and not http_ok(HTTP_PORT_PREF):
            pid, pname = _owner_of_port(HTTP_PORT_PREF, ipv6=True)
            print(f"[RemotePad] Une application écoute aussi sur [::1]:"
                  f"{HTTP_PORT_PREF} ({pname}, PID {pid}) — « localhost » "
                  f"irait chez elle ; le serveur va replier sur un autre port.")
            return True
        return False

    ws_busy = not _port_bindable(WS_PORT_PREF)
    http_v4_busy = not _port_bindable(HTTP_PORT_PREF)
    http_busy = http_conflict()
    if ws_busy or http_busy:
        if http_v4_busy:
            pid, name = _owner_of_port(HTTP_PORT_PREF, ipv6=False)
            body = _http_probe(HTTP_PORT_PREF)
            if pid and body and RC_MARKER in body:
                print(f"[RemotePad] Une ancienne instance RemotePad tourne déjà "
                      f"(PID {pid}, {name}) — arrêt de celle-ci…")
                _kill_old_instance(pid)
                ws_busy = not _port_bindable(WS_PORT_PREF)
                http_busy = http_conflict()
                if ws_busy or http_busy:
                    print("[RemotePad] L'ancienne instance n'a pas pu être arrêtée "
                          "(accès refusé ?) — repli sur d'autres ports.")
            else:
                print(f"[RemotePad] Le port {HTTP_PORT_PREF} est occupé par une AUTRE "
                      f"application : {name} (PID {pid}) — elle ne sera pas touchée.")
        if ws_busy:
            wspid, wname = _owner_of_port(WS_PORT_PREF)
            print(f"[RemotePad] Le port {WS_PORT_PREF} est occupé : {wname} "
                  f"(PID {wspid}) — le WebSocket essaiera un autre port.")
        WS_PORT = pick(WS_PORT_PREF, ws_busy, avoid=HTTP_PORT_PREF)
        HTTP_PORT = pick(HTTP_PORT_PREF, http_busy, avoid=WS_PORT,
                         extra_ok=http_ok)
        if WS_PORT != WS_PORT_PREF or HTTP_PORT != HTTP_PORT_PREF:
            print(f"[RemotePad] Ports retenus : WebSocket {WS_PORT}, HTTP {HTTP_PORT}.")


def get_lan_ip():
    """IP LAN robuste : aucun paquet n'est réellement envoyé (UDP)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


host_ip = "127.0.0.1"

import websockets
import websockets.exceptions   # srv-v17.1 : websockets ≥ 12 charge ses modules en paresseux — sans cet import explicite, `except websockets.exceptions.ConnectionClosed` levait lui-même un AttributeError (websockets 17.3 sur le PC : découvert par la suite de tests) au moment où un client se déconnecte en pleine session

# ============================================================
# srv-v15.0 : MULTI-PLATEFORME. Trois backends d'entrée derrière
# les MÊMES noms de fonctions (mouse_move, key_press, do_shortcut,
# media_*/volume_*/power_*/get_active_window_title) :
#   Windows : SendInput (historique, inchangé) — APPCOMMAND média
#             EN PRIORITÉ (correctif WMP, srv-v15.0).
#   Linux   : xdotool (X11) — `sudo apt install xdotool`. Wayland :
#             non couvert (permissions uinput, voir plan).
#   macOS   : osascript + pyautogui optionnel — BEST EFFORT, NON
#             TESTÉ (l'utilisateur n'a pas de Mac pour vérifier).
# ============================================================
if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes, Structure, Union, c_void_p, c_ulonglong, POINTER, sizeof
    
    # --- SendInput ---
    MOUSEEVENTF_MOVE = 0x0001
    MOUSEEVENTF_WHEEL = 0x0800
    MOUSEEVENTF_HWHEEL = 0x1000
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_EXTENDEDKEY = 0x0001   # touches étendues (flèches…) — sans ce drapeau, Windows ignore l'événement (srv-v13)
    user32 = ctypes.windll.user32
    
    
    class MOUSEINPUT(Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", c_ulonglong)]
    
    
    class KEYBDINPUT(Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", c_ulonglong)]
    
    
    class _INPUTunion(Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]
    
    
    class INPUT(Structure):
        _fields_ = [("type", wintypes.DWORD), ("union", _INPUTunion)]
    
    
    INPUT_MOUSE = 0
    INPUT_KEYBOARD = 1
    
    user32.SendInput.argtypes = [wintypes.UINT, POINTER(INPUT), wintypes.INT]
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, wintypes.INT]
    
    
    def get_active_window_title():
        """Titre de la fenêtre au premier plan (affiché sur le téléphone)."""
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return ""
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, buf, 256)
        return buf.value
    
    
    def _send_input(n, inputs):
        arr = (INPUT * n)(*inputs)
        user32.SendInput(n, arr, sizeof(INPUT))
    
    
    def mouse_move(dx, dy):
        mi = MOUSEINPUT(dx, dy, 0, MOUSEEVENTF_MOVE, 0, INJECT_MAGIC)
        _send_input(1, [INPUT(INPUT_MOUSE, _INPUTunion(mi=mi))])
    
    
    # Boutons actuellement enfoncés PAR RemotePad (0=gauche, 1=milieu, 2=droit).
    # Règle d'or : ne JAMAIS envoyer un UP pour un bouton qu'on n'a pas enfoncé.
    # Windows ouvre le menu contextuel dès qu'il voit un RIGHTUP orphelin :
    # c'était la cause du bug du menu contextuel qui apparaissait tout seul.
    buttons_down = {}   # bouton -> connexion propriétaire (srv-v14.4 : par connexion)
    
    
    def mouse_click(button=0, down=True, owner=None):
        if button == 0:
            flag = 0x0002 if down else 0x0004  # gauche : LEFTDOWN / LEFTUP
            name = "GAUCHE"
        elif button == 2:
            flag = 0x0008 if down else 0x0010
            name = "DROIT "
        else:
            flag = 0x0020 if down else 0x0040
            name = "MILIEU"
        mi = MOUSEINPUT(0, 0, 0, flag, 0, INJECT_MAGIC)
        _send_input(1, [INPUT(INPUT_MOUSE, _INPUTunion(mi=mi))])
        if down:
            buttons_down[button] = owner
        else:
            buttons_down.pop(button, None)
    
    
    def mouse_double_click(owner=None):
        # 10 ms entre les événements : séquence plus proche d'un vrai double-clic
        # humain (certains logiciels détectent mal les salves instantanées).
        mouse_click(0, True, owner)
        time.sleep(0.01)
        mouse_click(0, False, owner)
        time.sleep(0.01)
        mouse_click(0, True, owner)
        time.sleep(0.01)
        mouse_click(0, False, owner)
    
    
    def mouse_wheel(delta):
        mi = MOUSEINPUT(0, 0, delta * 120, MOUSEEVENTF_WHEEL, 0, INJECT_MAGIC)
        _send_input(1, [INPUT(INPUT_MOUSE, _INPUTunion(mi=mi))])


    def mouse_wheel_fine(delta):
        """Molette verticale fine en unités WHEEL_DELTA (120 = 1 cran complet)."""
        mi = MOUSEINPUT(0, 0, delta, MOUSEEVENTF_WHEEL, 0, INJECT_MAGIC)
        _send_input(1, [INPUT(INPUT_MOUSE, _INPUTunion(mi=mi))])
    
    
    def mouse_wheel_h(delta):
        mi = MOUSEINPUT(0, 0, delta * 120, MOUSEEVENTF_HWHEEL, 0, INJECT_MAGIC)
        _send_input(1, [INPUT(INPUT_MOUSE, _INPUTunion(mi=mi))])
    
    
    def release_all_buttons(owner=None):
        """Relâche UNIQUEMENT les boutons encore enfoncés par RemotePad.
    
        Un UP orphelin (bouton jamais enfoncé) suffit à déclencher le menu
        contextuel de la fenêtre sous le curseur : l'ancienne version
        relâchait aveuglément gauche+droit+milieu à chaque clic et à
        l'appairage — d'où les menus contextuels spontanés.
        srv-v14.4 : les boutons sont détenus PAR CONNEXION — owner=None
        relâche tout (appairage), sinon seule la connexion qui les a enfoncés
        relâche les siens : deux téléphones ne se perturbent plus.
        """
        released = sorted(btn for btn, w in buttons_down.items()
                          if owner is None or w is owner)
        for btn in released:
            mouse_click(btn, down=False)
        return len(released)
    
    
    def key_press(vk, scan=0, extended=False):
        flags = KEYEVENTF_EXTENDEDKEY if extended else 0
        ki_down = KEYBDINPUT(vk, scan, flags, 0, INJECT_MAGIC)
        ki_up = KEYBDINPUT(vk, scan, flags | KEYEVENTF_KEYUP, 0, INJECT_MAGIC)
        _send_input(2, [INPUT(INPUT_KEYBOARD, _INPUTunion(ki=ki_down)), INPUT(INPUT_KEYBOARD, _INPUTunion(ki=ki_up))])
    
    
    def key_combo(modifiers, vk, vk_extended=False):
        """Combo type Ctrl+C : modificateurs enfoncés, touche, puis tout relâché.
    
        Toute la séquence part dans UNE SEULE salve SendInput (atomique) :
        modificateurs DOWN, touche DOWN/UP, modificateurs UP en ordre inverse.
        Un modificateur ne peut donc jamais rester enfoncé, même en cas d'erreur.
        vk_extended : la touche est une touche ÉTENDUE (flèches…) — sans
        KEYEVENTF_EXTENDEDKEY, Windows IGNORE l'événement (bug ±15 s, srv-v13).
        """
        vkf = KEYEVENTF_EXTENDEDKEY if vk_extended else 0
        downs = [_ki(m) for m in modifiers]
        downs.append(_ki(vk, vkf))
        ups = [_ki(vk, vkf | KEYEVENTF_KEYUP)]
        ups.extend(_ki(m, KEYEVENTF_KEYUP) for m in reversed(modifiers))
        _send_input(len(downs) + len(ups), downs + ups)
    
    
    # --- Saisie texte Unicode (KEYEVENTF_UNICODE) ---
    KEYEVENTF_UNICODE = 0x0004
    VK_SHIFT = 0x10
    VK_RETURN = 0x0D
    
    
    def _ki(vk, flags=0):
        return INPUT(INPUT_KEYBOARD, _INPUTunion(ki=KEYBDINPUT(vk, 0, flags, 0, INJECT_MAGIC)))
    
    
    def normalize_newlines(text):
        return text.replace("\r\n", "\n").replace("\r", "\n")
    
    
    def _ki_unicode(unit, up=False):
        """Un événement Unicode : wVk=0, wScan=unité UTF-16, drapeau UNICODE."""
        flags = KEYEVENTF_UNICODE | (KEYEVENTF_KEYUP if up else 0)
        return INPUT(INPUT_KEYBOARD, _INPUTunion(ki=KEYBDINPUT(0, unit, flags, 0, INJECT_MAGIC)))
    
    
    def type_text(text):
        """Saisie directe via KEYEVENTF_UNICODE — gère \n (Shift+Entrée), accents, emoji.
    
        srv-v14.2 : les caractères hors plan BMP (la plupart des emoji, ex. 🎯
        U+1F3AF) sont envoyés en PAIRES DE SUBSTITUTS UTF-16 — wScan est un WORD
        de 16 bits, l'ancien ord(ch) tronquait tout caractère > U+FFFF et
        produisait un caractère erroné.
        """
        text = normalize_newlines(text)
        inputs = []
        for ch in text:
            if ch == '\n':
                # Shift+Entrée = saut de ligne sans valider le message
                inputs.append(_ki(VK_SHIFT))
                inputs.append(_ki(VK_RETURN))
                inputs.append(_ki(VK_RETURN, KEYEVENTF_KEYUP))
                inputs.append(_ki(VK_SHIFT, KEYEVENTF_KEYUP))
            else:
                units = ch.encode("utf-16-le")
                for i in range(0, len(units), 2):
                    unit = units[i] | (units[i + 1] << 8)
                    inputs.append(_ki_unicode(unit))
                    inputs.append(_ki_unicode(unit, up=True))
        if inputs:
            _send_input(len(inputs), inputs)
    
    
    # Touches média
    VK_VOLUME_MUTE = 0xAD
    VK_VOLUME_DOWN = 0xAE
    VK_VOLUME_UP = 0xAF
    VK_MEDIA_NEXT_TRACK = 0xB0
    VK_MEDIA_PREV_TRACK = 0xB1
    VK_MEDIA_PLAY_PAUSE = 0xB3
    
    # --- Raccourcis clavier (Ctrl+…) ---
    VK_CONTROL = 0x11
    VK_MENU = 0x12        # Alt
    VK_KEY_Z = 0x5A
    VK_KEY_Y = 0x59
    VK_KEY_A = 0x41
    VK_KEY_C = 0x43
    VK_KEY_V = 0x56
    VK_KEY_X = 0x58
    VK_KEY_W = 0x57
    VK_KEY_T = 0x54
    VK_KEY_I = 0x49        # srv-v14.8 : Win+I (Paramètres Windows)
    VK_KEY_E = 0x45        # srv-v14.8 : Win+E (Explorateur de fichiers)
    VK_TAB = 0x09
    VK_LWIN = 0x5B
    VK_LEFT = 0x25         # flèche gauche — touche ÉTENDUE : drapeau KEYEVENTF_EXTENDEDKEY obligatoire
    VK_RIGHT = 0x27        # flèche droite — idem
    
    
    # --- Commandes multimédia « shell » (WM_APPCOMMAND) — srv-v14.3 ---
    # Les touches média (VK_MEDIA_*) sont GLOBALES, mais il n'existe pas
    # d'équivalent pour reculer/avancer la BANDE SON : la flèche simple ne fait
    # un seek QUE si la fenêtre du lecteur a le focus — et tous les lecteurs ne
    # la gèrent pas. WM_APPCOMMAND (le message que génère une touche média) est
    # le canal officiel : APPCOMMAND_MEDIA_REWIND / FASTFORWARD est le
    # « reculer/avancer » attendu par les lecteurs qui le gèrent (Lecteur
    # Windows, WMP…). La fenêtre renvoie True si elle a TRAITÉ la commande,
    # False sinon → repli sur la flèche étendue (YouTube, VLC…).
    WM_APPCOMMAND = 0x0319
    APPCOMMAND_MEDIA_FASTFORWARD = 49
    APPCOMMAND_MEDIA_REWIND = 50
    FAPPCOMMAND_KEY = 2   # périphérique clavier : bits 28-31 du lParam
    
    SMTO_ABORTIFHUNG = 0x0002
    _DWORD_PTR = ctypes.c_size_t
    user32.SendMessageTimeoutW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
        wintypes.UINT, wintypes.UINT, POINTER(_DWORD_PTR),
    ]
    user32.SendMessageTimeoutW.restype = wintypes.LPARAM

    def app_command(cmd):
        """Commande média shell à la fenêtre au premier plan (timeout 200 ms) ; True si traitée."""
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        lparam = (FAPPCOMMAND_KEY << 28) | (cmd << 16)
        res = _DWORD_PTR(0)
        ok = user32.SendMessageTimeoutW(
            hwnd, WM_APPCOMMAND, hwnd, lparam, SMTO_ABORTIFHUNG, 200, ctypes.byref(res)
        )
        return bool(ok and res.value)
    
    
    def do_shortcut(sid):
        """Exécute un raccourci par identifiant : copy, paste, cut, undo, redo, all,
        tabprev/tabnext (onglets navigateur), closetab (fermer l'onglet, Ctrl+W),
        reopen (réouvrir le dernier onglet fermé, Ctrl+Maj+T), alttab (bascule
        fenêtre), winkey (Démarrer), back/fwd (page précédente/suivante,
        Alt+flèches), settings (réglages rapides, Win+A), wintab (vue des
        tâches, Win+Tab — srv-v14.8), params (Paramètres Windows, Win+I —
        srv-v14.8), explorer (Explorateur de fichiers, Win+E — srv-v14.8),
        left/right (reculer/
        avancer la bande son : commande shell WM_APPCOMMAND en priorité,
        flèche étendue en repli — srv-v14.3)."""
        table = {
            "copy":     lambda: key_combo([VK_CONTROL], VK_KEY_C),
            "paste":    lambda: key_combo([VK_CONTROL], VK_KEY_V),
            "cut":      lambda: key_combo([VK_CONTROL], VK_KEY_X),
            "undo":     lambda: key_combo([VK_CONTROL], VK_KEY_Z),
            "redo":     lambda: key_combo([VK_CONTROL], VK_KEY_Y),
            "all":      lambda: key_combo([VK_CONTROL], VK_KEY_A),
            "tabprev":  lambda: key_combo([VK_CONTROL, VK_SHIFT], VK_TAB),
            "tabnext":  lambda: key_combo([VK_CONTROL], VK_TAB),
            "closetab": lambda: key_combo([VK_CONTROL], VK_KEY_W),
            "reopen":   lambda: key_combo([VK_CONTROL, VK_SHIFT], VK_KEY_T),
            "alttab":   lambda: key_combo([VK_MENU], VK_TAB),
            "winkey":   lambda: key_press(VK_LWIN),
            "back":     lambda: key_combo([VK_MENU], VK_LEFT, vk_extended=True),
            "fwd":      lambda: key_combo([VK_MENU], VK_RIGHT, vk_extended=True),
            "settings": lambda: key_combo([VK_LWIN], VK_KEY_A),
            "wintab":   lambda: key_combo([VK_LWIN], VK_TAB),     # srv-v14.8 : vue des tâches — relâché long du bouton Démarrer
            "params":   lambda: key_combo([VK_LWIN], VK_KEY_I),   # srv-v14.8 : Paramètres Windows — appui court ou relâché long de ⚙
            "explorer": lambda: key_combo([VK_LWIN], VK_KEY_E),    # srv-v14.8 : Explorateur de fichiers — relâché long du titre RemotePad
            "left":     lambda: (app_command(APPCOMMAND_MEDIA_REWIND) or key_press(VK_LEFT, extended=True)),
            "right":    lambda: (app_command(APPCOMMAND_MEDIA_FASTFORWARD) or key_press(VK_RIGHT, extended=True)),
        }
        fn = table.get(sid)
        if fn:
            fn()

    # srv-v15.0 : COMMANDES MULTIMÉDIA via APPCOMMAND EN PRIORITÉ.
    # Constat utilisateur : aucune commande média ne marchait dans le Lecteur
    # Windows Media. Explication : un clavier physique multimédia ne produit
    # PAS de WM_KEYDOWN de VK_MEDIA_* — son pilote poste WM_APPCOMMAND, et
    # c'est CE canal que traitent WMP et la plupart des lecteurs ; un SendInput
    # de VK_MEDIA_PLAY_PAUSE n'est qu'un WM_KEYDOWN que WMP ignore.
    # Repli VK pour les applications qui ne traitent que le clavier.
    APPCOMMAND_VOLUME_MUTE = 8
    APPCOMMAND_VOLUME_DOWN = 9
    APPCOMMAND_VOLUME_UP = 10
    APPCOMMAND_MEDIA_NEXTTRACK = 11
    APPCOMMAND_MEDIA_PREVTRACK = 12
    APPCOMMAND_MEDIA_PLAY_PAUSE = 14

    def media_play_pause():
        app_command(APPCOMMAND_MEDIA_PLAY_PAUSE) or key_press(VK_MEDIA_PLAY_PAUSE)

    def media_next_track():
        app_command(APPCOMMAND_MEDIA_NEXTTRACK) or key_press(VK_MEDIA_NEXT_TRACK)

    def media_prev_track():
        app_command(APPCOMMAND_MEDIA_PREVTRACK) or key_press(VK_MEDIA_PREV_TRACK)

    def volume_up():
        app_command(APPCOMMAND_VOLUME_UP) or key_press(VK_VOLUME_UP)

    def volume_down():
        app_command(APPCOMMAND_VOLUME_DOWN) or key_press(VK_VOLUME_DOWN)

    def volume_mute():
        # srv-v17.2 : VK UNIQUEMENT — le muet est un réglage GLOBAL du mixeur,
        # pas une commande d'application. Via WM_APPCOMMAND il pouvait être
        # traité DEUX FOIS (application au premier plan qui rend la main au
        # shell, chacun basculant l'état) → le muet « se réactivait » aussitôt,
        # constaté avec 2 appareils connectés (le navigateur au premier plan
        # pendant le 2ᵉ scan de QR est le cas type). SendInput est déterministe :
        # exactement UN toggle, quelle que soit la fenêtre au premier plan.
        key_press(VK_VOLUME_MUTE)

    def power_off():
        subprocess.run(["shutdown", "/s", "/t", "5"], capture_output=True)

    def power_reboot():
        subprocess.run(["shutdown", "/r", "/t", "5"], capture_output=True)

    def power_sleep():
        subprocess.run(["rundll32", "powrprof.dll,SetSuspendState", "0,1,0"], capture_output=True)

else:
    # ============================================================
    # srv-v15.0 : backend LINUX (xdotool/X11) et macOS (osascript,
    # pyautogui optionnel). Mêmes signatures que le backend Windows —
    # le reste du serveur (handler, HTTP, watchdog) est inchangé.
    # Linux : `sudo apt install xdotool` ; session X11 requise
    # (Wayland : xdotool ne peut pas injecter, voir plan de travail).
    # macOS : BEST EFFORT, NON TESTÉ — la souris exige pyautogui
    # (`pip install pyautogui`), le clavier passe par osascript.
    # ============================================================
    def _run(args):
        try:
            subprocess.run(args, capture_output=True, timeout=5)
        except Exception as exc:
            print(f"[RemotePad] Échec de la commande {' '.join(args[:3])!r} : {exc!r}")

    def _out(args):
        try:
            r = subprocess.run(args, capture_output=True, timeout=5, text=True)
            return r.stdout.strip()
        except Exception:
            return ""

    if IS_LINUX:
        print("[RemotePad] Backend entrées : xdotool (X11) — à installer sinon AUCUNE entrée ne fonctionnera : sudo apt install xdotool")

        # Boutons actuellement enfoncés PAR RemotePad, par connexion (règle d'or
        # de srv-v14.4 : jamais d'UP orphelin, jamais pour une autre connexion).
        buttons_down = {}
        _XDO_BUTTON = {0: "1", 1: "2", 2: "3"}   # client (0=gauche, 1=milieu, 2=droit) → X11 (1/2/3)

        def mouse_move(dx, dy):
            _run(["xdotool", "mousemove_relative", "--", str(dx), str(dy)])

        def mouse_click(button=0, down=True, owner=None):
            b = _XDO_BUTTON.get(button, "1")
            _run(["xdotool", "mousedown" if down else "mouseup", b])
            if down:
                buttons_down[button] = owner
            else:
                buttons_down.pop(button, None)

        def mouse_double_click(owner=None):
            for _ in range(2):
                mouse_click(0, True, owner)
                time.sleep(0.01)
                mouse_click(0, False, owner)
                time.sleep(0.01)

        def mouse_wheel(delta):
            # delta > 0 = molette vers le haut ; clics X11 4 (haut) / 5 (bas)
            for _ in range(min(abs(delta), 10)):
                _run(["xdotool", "click", "4" if delta > 0 else "5"])

        _wheel_accum = 0

        def mouse_wheel_fine(delta):
            global _wheel_accum
            _wheel_accum += delta
            clicks = int(_wheel_accum / 120)
            if clicks:
                _wheel_accum -= clicks * 120
                mouse_wheel(clicks)

        def mouse_wheel_h(delta):
            for _ in range(min(abs(delta), 10)):
                _run(["xdotool", "click", "7" if delta > 0 else "6"])

        def release_all_buttons(owner=None):
            released = sorted(btn for btn, w in buttons_down.items()
                              if owner is None or w is owner)
            for btn in released:
                mouse_click(btn, down=False)
            return len(released)

        # 'k' : le client envoie des codes VK Windows bruts — mappe les plus
        # utiles, ignore le reste SANS crash (toujours journalisé).
        _VK_TO_XDO = {0x08: "BackSpace", 0x09: "Tab", 0x0D: "Return", 0x1B: "Escape",
                      0x20: "space", 0x25: "Left", 0x26: "Up", 0x27: "Right", 0x28: "Down",
                      0x2E: "Delete", 0x70: "F1", 0x71: "F2", 0x72: "F3", 0x73: "F4",
                      0x74: "F5", 0x75: "F6", 0x76: "F7", 0x77: "F8", 0x78: "F9", 0x79: "F10"}

        def key_press(vk, scan=0, extended=False):
            k = _VK_TO_XDO.get(vk)
            if k:
                _run(["xdotool", "key", k])
            else:
                print(f"[RemotePad] Touche VK 0x{vk:02X} non mappée sur Linux — ignorée")

        def key_combo(modifiers, vk, vk_extended=False):
            # Les raccourcis réels passent par do_shortcut ; ce chemin brut ne
            # sert qu'au repli — on envoie la touche seule.
            key_press(vk, extended=vk_extended)

        def type_text(text):
            if text:
                _run(["xdotool", "type", "--clearmodifiers", "--delay", "0", "--", text])

        def media_play_pause():
            _run(["xdotool", "key", "XF86AudioPlay"])

        def media_next_track():
            _run(["xdotool", "key", "XF86AudioNext"])

        def media_prev_track():
            _run(["xdotool", "key", "XF86AudioPrev"])

        def volume_up():
            _run(["xdotool", "key", "XF86AudioRaiseVolume"])

        def volume_down():
            _run(["xdotool", "key", "XF86AudioLowerVolume"])

        def volume_mute():
            _run(["xdotool", "key", "XF86AudioMute"])

        def do_shortcut(sid):
            """srv-v15.0 Linux : mêmes identifiants que Windows, touches X11.
            settings/params/wintab/explorer sont best-effort (Super+A/I/Tab/E —
            le raccourci exact dépend de l'environnement de bureau)."""
            table = {
                "copy": "ctrl+c", "paste": "ctrl+v", "cut": "ctrl+x",
                "undo": "ctrl+z", "redo": "ctrl+y", "all": "ctrl+a",
                "tabprev": "ctrl+shift+Tab", "tabnext": "ctrl+Tab",
                "closetab": "ctrl+w", "reopen": "ctrl+shift+t",
                "alttab": "alt+Tab", "winkey": "super",
                "back": "alt+Left", "fwd": "alt+Right",
                "left": "XF86AudioRewind", "right": "XF86AudioForward",
                "settings": "super+a", "wintab": "super+Tab",
                "params": "super+i", "explorer": "super+e",
            }
            keys = table.get(sid)
            if keys:
                _run(["xdotool", "key", keys])
            else:
                print(f"[RemotePad] Raccourci {sid!r} inconnu — ignoré")

        def get_active_window_title():
            return _out(["xdotool", "getactivewindow", "getwindowname"])

        def power_off():
            _run(["systemctl", "poweroff"])   # nécessite les droits (polkit) — documenté

        def power_reboot():
            _run(["systemctl", "reboot"])

        def power_sleep():
            _run(["systemctl", "suspend"])

    else:   # macOS — BEST EFFORT, NON TESTÉ
        print("[RemotePad] Backend entrées : osascript (macOS, best effort NON TESTÉ) — souris : pip install pyautogui")
        try:
            import pyautogui
            _PYA = True
        except ImportError:
            _PYA = False
            print("[RemotePad] pyautogui absent : la SOURIS est indisponible (pip install pyautogui)")

        buttons_down = {}

        def _osascript(script):
            _run(["osascript", "-e", script])

        def mouse_move(dx, dy):
            if _PYA:
                pyautogui.moveRel(dx, dy, duration=0)

        def mouse_click(button=0, down=True, owner=None):
            if not _PYA:
                return
            b = {0: "left", 1: "middle", 2: "right"}.get(button, "left")
            if down:
                buttons_down[button] = owner
                pyautogui.mouseDown(button=b)
            else:
                buttons_down.pop(button, None)
                pyautogui.mouseUp(button=b)

        def mouse_double_click(owner=None):
            if _PYA:
                pyautogui.doubleClick()

        def mouse_wheel(delta):
            if _PYA:
                pyautogui.scroll(delta)

        _wheel_accum = 0

        def mouse_wheel_fine(delta):
            global _wheel_accum
            _wheel_accum += delta
            clicks = int(_wheel_accum / 120)
            if clicks:
                _wheel_accum -= clicks * 120
                mouse_wheel(clicks)

        def mouse_wheel_h(delta):
            if _PYA:
                pyautogui.hscroll(delta)

        def release_all_buttons(owner=None):
            released = sorted(btn for btn, w in buttons_down.items()
                              if owner is None or w is owner)
            for btn in released:
                mouse_click(btn, down=False)
            return len(released)

        def key_press(vk, scan=0, extended=False):
            print(f"[RemotePad] Touche VK 0x{vk:02X} non mappée sur macOS — ignorée")

        def key_combo(modifiers, vk, vk_extended=False):
            key_press(vk, extended=vk_extended)

        def type_text(text):
            # osascript keystroke : fiable et Unicode (pyautogui est US-ASCII)
            if text:
                safe = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\r")
                _osascript(f'tell application "System Events" to keystroke "{safe}"')

        # Codes clavier média Apple : F7=reculer (99), F8=lecture/pause (100),
        # F9=avancer (101) — lecture/pause n'a pas de VK, le pilote poste ces
        # codes ; la piste suivante/précédente n'a pas de touche dédiée fiable :
        # non mappée (journalisée) plutôt qu'inventée.
        def media_play_pause():
            _osascript('tell application "System Events" to key code 100')

        def media_next_track():
            print("[RemotePad] Piste suivante non mappée sur macOS — ignoré")

        def media_prev_track():
            print("[RemotePad] Piste précédente non mappée sur macOS — ignoré")

        def volume_up():
            _osascript("set volume output volume ((output volume of (get volume settings)) + 8)")

        def volume_down():
            _osascript("set volume output volume ((output volume of (get volume settings)) - 8)")

        def volume_mute():
            _osascript("set volume output muted not (output muted of (get volume settings))")

        def do_shortcut(sid):
            """srv-v15.0 macOS : Ctrl devient Cmd ; raccourcis système Windows
            (Démarrer, Win+E…) sans équivalent : journalisés, jamais de crash."""
            combos = {
                "copy": "keystroke \"c\" using command down",
                "paste": "keystroke \"v\" using command down",
                "cut": "keystroke \"x\" using command down",
                "undo": "keystroke \"z\" using command down",
                "redo": "keystroke \"z\" using {command down, shift down}",
                "all": "keystroke \"a\" using command down",
                "tabprev": "keystroke \"tab\" using {command down, shift down}",
                "tabnext": "keystroke \"tab\" using command down",
                "closetab": "keystroke \"w\" using command down",
                "reopen": "keystroke \"t\" using {command down, shift down}",
                "alttab": "key code 48 using command down",
                "back": "key code 123 using command down",
                "fwd": "key code 124 using command down",
                "left": "key code 99",
                "right": "key code 101",
            }
            s = combos.get(sid)
            if s:
                _osascript(f'tell application "System Events" to {s}')
            else:
                print(f"[RemotePad] Raccourci {sid!r} non mappé sur macOS — ignoré")

        def get_active_window_title():
            return _out(["osascript", "-e",
                         'tell application "System Events" to get name of first application process whose frontmost is true'])

        def power_off():
            _osascript('tell application "System Events" to shut down')

        def power_reboot():
            _osascript('tell application "System Events" to restart')

        def power_sleep():
            _osascript('tell application "System Events" to sleep')


# --- Aperçu écran (mss + Pillow — pip install mss pillow) ---
try:
    import base64
    import io
    import mss
    from PIL import Image
    _MSS = getattr(mss, "MSS", None) or mss.mss
    SCREEN_PREVIEW_OK = True
except ImportError:
    _MSS = None
    SCREEN_PREVIEW_OK = False
    print("[RemotePad] Aperçu écran indisponible : pip install mss pillow")


CAPTURE_MIN_INTERVAL = 1.0    # secondes entre deux aperçus 'g' (srv-v14.4)
capture_state = {"last": 0.0}  # dict mutable : pas de mot-clé global dans le handler

def grab_screen():
    """Capture l'écran principal → JPEG base64 (largeur max 480 px, ~50 Ko).

    Robustesse : écran principal (monitors[1]), repli sur monitors[0] si
    absent — et JAMAIS d'échec silencieux (le handler 'g' remonte l'erreur).
    """
    # Rate-limit (srv-v14.4, audit P3) : mss + Pillow + JPEG base64 coûte du
    # CPU à chaque requête 'g' — minimum 1 s entre deux captures, les
    # requêtes trop rapprochées sont ignorées silencieusement (le client
    # retapera l'aperçu). Le pointeur est posé AVANT la capture : le temps
    # de traitement de la capture ne compte pas dans l'intervalle.
    with _MSS() as sct:   # srv-v14.7 : MSS (mss.mss déprécié — plus de DeprecationWarning à chaque capture)
        monitor = sct.monitors[1] if len(sct.monitors) > 1 else sct.monitors[0]
        shot = sct.grab(monitor)
        img = Image.frombytes('RGB', shot.size, shot.rgb, 'raw', 'RGB', shot.size[0] * 3)
        img.thumbnail((480, 480))
        buf = io.BytesIO()
        img.save(buf, 'JPEG', quality=70)
        return base64.b64encode(buf.getvalue()).decode('ascii')


def client_ip(websocket):
    try:
        return websocket.remote_address[0]
    except Exception:
        return "?"


async def broadcast_device_count():
    """srv-v14.6 : annonce le décompte d'appareils actifs à chaque écran.

    Appelée à chaque appairage réussi et à chaque déconnexion authentifiée :
    le client affiche « N appareils actifs » dès N > 1 (v33 côté client —
    l'affichage était mort depuis sa création, le serveur ne lui envoyait
    jamais n<N>).
    """
    n = len(authorized)
    for client in list(authorized):
        try:
            await client.send(f"n{n}")
        except Exception:
            authorized.discard(client)


async def send_preview(websocket):
    """srv-v14.7 : capture d'aperçu HORS du fil des messages.

    Le handler traite les messages SÉQUENTIELLEMENT (async for) : pendant une
    capture, le « ping » du client restait en file et le « pong » partait en
    retard — le watchdog client (4 s) coupait alors une connexion parfaitement
    saine (scénario observé : déconnexion au moment d'un aperçu). La capture
    part désormais en tâche : le ping est répondu immédiatement, le client
    traite en plus tout message entrant comme preuve de vie (v42).
    """
    try:
        data = await asyncio.get_running_loop().run_in_executor(None, grab_screen)
        await websocket.send("i" + data)
    except Exception as exc:
        print(f"[RemotePad] Aperçu : échec de la capture — {exc!r}")
        try:
            await websocket.send("i!")   # jamais d'échec silencieux (le socket peut être déjà fermé)
        except Exception:
            pass


async def handler(websocket):
    ip = client_ip(websocket)
    purge_expired()   # srv-v14.4 : ban/échecs/récidives périmés ne s'accumulent plus
    until = banned.get(ip, 0)
    if time.time() < until:
        # IP bannie : message explicite (le téléphone affiche le motif au
        # lieu de boucler en reconnexion) puis fermeture.
        # srv-v14.7 : durée RESTANTE transmise (« banned:<s> ») — le client
        # suspend sa reconnexion jusqu'à expiration au lieu de boucler
        # « Déconnecté — reconnexion… » pendant tout le ban.
        try:
            await websocket.send(f"banned:{max(0, int(until - time.time()))}")
        except Exception:
            pass
        await websocket.close(code=1008, reason="banni")
        return

    print(f"[RemotePad] Client {ip} connecté — en attente du code...")
    auth_ok = False
    try:
        await websocket.send("need-code")
        async for message in websocket:
            if not isinstance(message, str):
                # Trame binaire ignorée proprement : un message bytes ferait
                # échouer message.strip() et cracher le handler (srv-v14.2).
                continue
            if not auth_ok:
                # L'auth passe AVANT tout — y compris le ping.
                # Formats acceptés : "join:CODE" ou "join:CODE:vX" (version client).
                parts = message.strip().split(":")
                if len(parts) >= 2 and parts[0] == "join" and parts[1] == CODE:
                    auth_ok = True
                    failures.pop(ip, None)   # appairage réussi : échecs oubliés
                    ver = parts[2] if len(parts) > 2 else "?"
                    print(f"[RemotePad] Code validé — {ip} autorisé (client {ver})")
                    await websocket.send("ok")
                    authorized.add(websocket)
                    n = release_all_buttons()      # sécurité : libère tout bouton encore enfoncé (rien sinon)
                    print(f"[RemotePad] {n} bouton(s) encore enfoncé(s) relâché(s)" if n
                          else "[RemotePad] Aucun bouton enfoncé — rien à relâcher")
                    await websocket.send("w" + get_active_window_title())
                    await broadcast_device_count()   # srv-v14.6 : « N appareils actifs » sur chaque écran, le nouveau compris
                else:
                    # Échec : cumul PAR IP (fenêtre glissante) — répartir
                    # les essais sur plusieurs connexions ne contourne
                    # plus le ban (srv-v14, audit P1).
                    # srv-v14.7 : log explicite — le code refusé est presque
                    # toujours un QR PÉRIMÉ (serveur relancé entre-temps),
                    # l'utilisateur doit scanner le QR affiché sur le PC.
                    print(f"[RemotePad] Code refusé — {ip} (QR périmé ? "
                          f"rescannez le QR affiché sur le PC)")
                    if record_failure(ip):
                        duration = ban_ip(ip)
                        print(f"[RemotePad] {ip} banni {duration:.0f}s "
                              f"({MAX_ATTEMPTS} échecs cumulés, ban n°{strikes[ip]})")
                        await websocket.send(f"banned:{duration:.0f}")   # srv-v14.7 : durée restante — le client suspend sa reconnexion au lieu de boucler
                        await websocket.close(code=1008, reason="banned")
                        return
                    await websocket.send("error")
                continue
            if message == "ping":
                await websocket.send("pong")
                continue
            # Journal : tout sauf les mouvements (trop verbeux).
            # Les clics "b" SONT journalisés temporairement pour diagnostiquer
            # le bug du menu contextuel — à retirer une fois résolu.
            if not message.startswith("m"):
                print(f"[RemotePad] <- {message[:48]!r}")
            cmd = message[:1]
            if cmd == "m":
                parts = message[1:].split(";")
                if len(parts) == 2:
                    try:
                        mouse_move(int(parts[0]), int(parts[1]))
                    except ValueError:
                        pass
            elif cmd == "b":
                parts = message[1:].split(";")
                if len(parts) == 2:
                    try:
                        btn, state = int(parts[0]), int(parts[1])
                        if btn not in (0, 1, 2) or state not in (0, 1, 2):
                            continue
                        if btn == 0 and state == 2:
                            mouse_double_click(owner=websocket)
                        elif state == 0:
                            # Relâche les boutons de CETTE connexion — jamais d'UP
                            # orphelin, et jamais le bouton d'une autre
                            # connexion (srv-v14.4 : état par connexion).
                            release_all_buttons(websocket)
                        elif state == 1:
                            mouse_click(btn, down=True, owner=websocket)
                    except ValueError:
                        pass
            elif cmd == "s":
                try:
                    dy = int(message[1:])
                    if dy != 0:
                        mouse_wheel(-dy)  # doigts vers le bas = contenu vers le bas
                except ValueError:
                    pass
            elif cmd == "f":
                try:
                    dy = max(-960, min(960, int(message[1:])))
                    if dy != 0:
                        mouse_wheel_fine(-dy)  # même convention que 's', en unités WHEEL_DELTA (120 = 1 cran)
                except ValueError:
                    pass
            elif cmd == "h":
                try:
                    dx = int(message[1:])
                    if dx != 0:
                        mouse_wheel_h(dx)
                except ValueError:
                    pass
            elif cmd == "v":
                direction = message[1:]
                # srv-v15.0 : fonction logique par plateforme (Windows :
                # APPCOMMAND puis VK — un VK_VOLUME_* synthétique seul
                # n'était pas traité par tous les mixers/shell).
                if direction == "1":
                    volume_up()
                elif direction == "-1":
                    volume_down()
                elif direction == "0":
                    volume_mute()
            elif cmd == "p":
                media_play_pause()   # srv-v15.0 : APPCOMMAND en priorité (correctif WMP) — un SendInput de VK_MEDIA_* n'est qu'un WM_KEYDOWN que le Lecteur Windows Media IGNORE
            elif cmd == "n":
                media_next_track()   # srv-v15.0 : idem
            elif cmd == "r":
                media_prev_track()   # srv-v15.0 : idem
            elif cmd == "t":
                type_text(message[1:])
            elif cmd == "k":
                try:
                    key_press(int(message[1:]))
                except ValueError:
                    pass
            elif cmd == "c":
                # Raccourcis : ccopy / cpaste / ccut / cundo / credo / call
                do_shortcut(message[1:])
            elif cmd == "g":
                # Rate-limit (srv-v14.4, audit P3) : une capture est coûteuse
                # (mss + Pillow + JPEG base64) — 1 s minimum entre deux
                # aperçus, les requêtes trop rapprochées sont ignorées.
                now = time.time()
                if now - capture_state["last"] < CAPTURE_MIN_INTERVAL:
                    continue
                capture_state["last"] = now
                # Aperçu écran : capture → JPEG base64 → 'i<data>' (sur demande).
                # Échec → 'i!' : le client affiche l'erreur (jamais d'échec silencieux).
                if not SCREEN_PREVIEW_OK:
                    await websocket.send("i!")
                else:
                    asyncio.create_task(send_preview(websocket))   # srv-v14.7 : hors du fil — le ping/pong ne patiente plus derrière la capture
            elif cmd == "x":
                # Extinction / redémarrage / veille — confirmées côté client avant envoi.
                # shutdown : délai 5 s (annulable sur le PC via `shutdown /a`).
                # Identifiants alignés sur le client v14 : off / reboot / sleep.
                # (les anciens shutdown / restart restent acceptés par robustesse)
                action = message[1:]
                print(f"[RemotePad] Demande système : {action}")
                # srv-v15.0 : fonction logique par plateforme (Linux :
                # systemctl — nécessite les droits ; macOS : osascript)
                if action in ("off", "shutdown"):
                    power_off()
                elif action in ("reboot", "restart"):
                    power_reboot()
                elif action == "sleep":
                    power_sleep()   # srv-v15.0 : veille multiplateforme
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        was_auth = websocket in authorized
        authorized.discard(websocket)
        release_all_buttons(websocket)   # srv-v14.4 : SES boutons relâchés — les autres connexions ne sont pas perturbées
        print(f"[RemotePad] Client {ip} déconnecté")
        if was_auth:   # srv-v14.6 : le décompte affiché ne change qu'à la perte d'un appareil authentifié
            await broadcast_device_count()


def inject_ws_port(html, ws_port):
    """Injecte le port WebSocket réel dans le client servi (transparent au repli de port)."""
    marker = "<script>window.WS_PORT ="
    if marker not in html and "</head>" in html:
        return html.replace("</head>", f"{marker} {ws_port};</script></head>", 1)
    return html


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        # srv-v17.0 : fichiers PWA (manifest, icônes, service worker).
        # Accessibles AUSSI depuis le LAN : Chrome les demande depuis le
        # téléphone au moment de « Ajouter à l'écran d'accueil ». sw.js est
        # servi no-cache (les versions se déploient ensemble, jamais depuis
        # le cache d'un ancien SW) ; icônes cachables 1 h.
        if path in PWA_FILES:
            ctype, fname = PWA_FILES[path]
            fpath = os.path.join(WORKSPACE, fname)
            if not os.path.isfile(fpath):
                body = b"404"
                self.send_response(404)
                self.send_header("Content-type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            with open(fpath, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-type", ctype)
            if path == "/sw.js":
                self.send_header("Cache-Control", "no-cache")
            elif path == "/manifest.webmanifest":
                self.send_header("Cache-Control", "no-cache")
            else:
                self.send_header("Cache-Control", "max-age=3600")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # Le QR CONTIENT le code d'appairage : page d'accueil et image ne
        # sont servies QUE depuis le PC (localhost). Un appareil du LAN qui
        # ouvre http://IP:8766/ ne voit plus le code — seul /client reste
        # accessible depuis le réseau (srv-v14, audit P1 : le QR était
        # lisible par tout le LAN, ce qui court-circuitait l'appairage).
        is_local = self.client_address[0] in ("127.0.0.1", "::1")
        if not is_local and path in ("/", "/qr", "/remotepad_qr.png"):
            body = "RemotePad : scannez le QR affiché sur le PC.".encode("utf-8")
            self.send_response(404)
            self.send_header("Content-type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))   # réponse cadrée (audit P3)
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/qr" or path == "/remotepad_qr.png":
            with open(QR_PATH, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-type", "image/png")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))   # réponse cadrée (audit P3)
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/client"):
            with open(CLIENT_PATH, "r", encoding="utf-8") as f:
                html = f.read()
            html = inject_ws_port(html, WS_PORT)
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))   # réponse cadrée (audit P3)
            self.end_headers()
            self.wfile.write(body)
            return
        if not is_local:
            # Tout autre chemin depuis le LAN (favicon, etc.) : 404 net,
            # pas de page d'accueil qui divulgue le QR.
            body = "404 — scannez le QR affiché sur le PC.".encode("utf-8")
            self.send_response(404)
            self.send_header("Content-type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))   # réponse cadrée (audit P3)
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")   # v15.1 : page d'accueil jamais servie depuis le cache
        html = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>RemotePad — Appairage</title>
<style>
:root {{ --bg:#0d0d10; --fg:#f2f2f7; --accent:#7ee787; --muted:#8e8e93; }}
* {{ box-sizing:border-box; margin:0; padding:0; }}
body {{ font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--fg); min-height:100vh; display:flex; flex-direction:column; align-items:center; justify-content:center; padding:40px 20px; }}
.container {{ max-width:420px; width:100%; text-align:center; }}
h1 {{ font-weight:600; letter-spacing:-0.03em; font-size:2.2rem; margin-bottom:6px; }}
.subtitle {{ color:var(--muted); font-size:0.95rem; margin-bottom:28px; }}
.qr-img {{ border-radius:16px; overflow:hidden; box-shadow:0 20px 40px rgba(0,0,0,0.35); display:inline-block; line-height:0; }}
.qr-img img {{ width:240px; height:240px; display:block; }}
.note {{ margin-top:16px; color:var(--muted); font-size:0.85rem; }}
</style></head><body>
<div class="container">
  <h1>RemotePad</h1>
  <p class="subtitle">Contrôlez votre ordinateur depuis votre téléphone</p>
  <div class="qr-img"><img src="/qr" alt="QR Code"></div>
  <p class="note">Scannez le QR avec votre téléphone pour ouvrir RemotePad.</p>
</div>
</body></html>"""
        body = html.encode("utf-8")
        self.send_header("Content-Length", str(len(body)))   # réponse cadrée (audit P3)
        self.end_headers()
        self.wfile.write(body)


# srv-v14.6 : ThreadingHTTPServer — l'ancien HTTPServer ne servait qu'UNE
# requête à la fois : un second appareil (téléphone + tablette) se retrouvait
# sérialisé derrière le premier, et une connexion figée en bloquait d'autres.
# srv-v16.0 : allow_reuse_address = False — sous Windows, SO_REUSEADDR permet
# à deux processus d'écouter le même port (c'est ce qui laissait une autre
# application servir localhost:8766 à notre place). On refuse ce scénario.
class RemotePadHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False   # jamais de port partagé/co-détenu


class LocalHTTPServer(RemotePadHTTPServer):
    """srv-v16.1 : écoute STRICTEMENT locale (127.0.0.1). Sous Windows, une
    écoute précise gagne contre une écoute 0.0.0.0 : « localhost » /
    127.0.0.1 arrive toujours chez nous, même si un voisin écoute aussi en
    0.0.0.0 sur le même port. (SO_REUSEADDR requis pour cohabiter avec
    notre propre écoute 0.0.0.0 dans le même process.)"""
    allow_reuse_address = True


class LocalV6HTTPServer(RemotePadHTTPServer):
    """srv-v16.1 : écoute STRICTEMENT locale IPv6 (::1) — les navigateurs
    résolvent « localhost » en ::1 EN PREMIER sous Windows."""
    address_family = socket.AF_INET6
    allow_reuse_address = True

    def server_bind(self):
        try:   # ::1 seul : ne doit pas empiéter sur l'écoute IPv4
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError:
            pass
        super().server_bind()


def start_runtime():
    """Résout les ports, génère le QR, démarre l'HTTP et ouvre le navigateur."""
    global host_ip
    resolve_ports()
    host_ip = get_lan_ip()
    qr_url = f"http://{host_ip}:{HTTP_PORT}/client#{CODE}"
    img = qrcode.make(qr_url)
    img.save(QR_PATH)
    print(f"[RemotePad] QR généré : {QR_PATH}")
    print(f"[RemotePad] Version serveur : {SERVER_VERSION}")
    print(f"[RemotePad] URL : {qr_url}")
    print(f"[RemotePad] Code d'appairage : {CODE}")

    try:
        httpd = RemotePadHTTPServer((HOST, HTTP_PORT), Handler)
    except OSError as e:
        print(f"[RemotePad] ERREUR : impossible d'ouvrir le port HTTP {HTTP_PORT} ({e}).")
        print("[RemotePad] Une autre application l'occupe ; fermez-la puis relancez RemotePad.")
        raise SystemExit(1)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    _aux = []
    try:
        _aux.append(LocalHTTPServer(("127.0.0.1", HTTP_PORT), Handler))
    except OSError as e:
        print(f"[RemotePad] Avertissement : écoute 127.0.0.1 indisponible ({e}).")
    if IPV6_OK:
        try:
            _aux.append(LocalV6HTTPServer(("::1", HTTP_PORT), Handler))
        except OSError as e:
            print(f"[RemotePad] Avertissement : écoute ::1 indisponible ({e}).")
    for _s in _aux:
        threading.Thread(target=_s.serve_forever, daemon=True).start()

    print(f"[RemotePad] HTTP démarré sur http://{host_ip}:{HTTP_PORT}/  (QR, /client)")

    _browser_url = f"http://127.0.0.1:{HTTP_PORT}/"
    _body = _http_probe(HTTP_PORT)
    if not _body or RC_MARKER not in _body:
        print(f"[RemotePad] ERREUR : {_browser_url} ne sert pas la page RemotePad.")
        print("[RemotePad] Une autre application occupe probablement le port HTTP.")
        print(f"[RemotePad] Le téléphone reste connectable via le QR / l'URL : "
              f"http://{host_ip}:{HTTP_PORT}/client")
        try:
            httpd.shutdown()
            for _s in _aux:
                _s.shutdown()
        except Exception:
            pass
        raise SystemExit(1)

    try:
        webbrowser.open(_browser_url)
    except Exception:
        pass


async def watch_active_window():
    """Diffuse le titre de la fenêtre active aux clients quand il change."""
    last = None
    while True:
        await asyncio.sleep(1.0)
        cleanup_security_state()          # bans/failures expirés → mémoire propre
        title = get_active_window_title()
        if title != last:
            last = title
            for client in list(authorized):
                try:
                    await client.send("w" + title)
                except Exception:
                    authorized.discard(client)


async def main():
    start_runtime()
    print(f"[RemotePad] Serveur prêt. Code d'appairage : {CODE}")
    asyncio.create_task(watch_active_window())
    # srv-v16.1 : le WS est servi AUSSI sur ::1 — un client ouvert sur le PC
    # via http://localhost:… cherche son WebSocket en IPv6 D'ABORD. Best
    # effort : si le port ou l'IPv6 ne suit pas, l'écoute principale IPv4
    # (téléphone, QR) reste la voie normale.
    ws6 = None
    if IPV6_OK:
        try:
            ws6 = await websockets.serve(handler, "::1", WS_PORT)
            print(f"[RemotePad] WebSocket démarré aussi sur ws://[::1]:{WS_PORT}/")
        except Exception:
            ws6 = None
    async with websockets.serve(handler, HOST, WS_PORT) as server:
        print(f"[RemotePad] WebSocket démarré sur ws://{host_ip}:{WS_PORT}/")
        await server.serve_forever()


if __name__ == "__main__":  # srv-v14.5 : indispensable pour importer server.py dans les tests (pytest) sans lancer le serveur
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[RemotePad] Arrêt.")
    except OSError as e:
        # srv-v16.0 : bind WebSocket refusé (port repris entre-temps ?) —
        # message clair au lieu d'une traceback brute.
        print(f"\n[RemotePad] ERREUR réseau : {e}")
        print(f"[RemotePad] Le port WebSocket {WS_PORT} est peut-être repris ; "
              f"relancez RemotePad.")