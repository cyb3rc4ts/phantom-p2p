# PHANTOM 0.1 (MVP terminal)

Messagerie P2P chiffrée de bout en bout, sans compte ni historique. Base : iroh (QUIC/TLS 1.3, clés Ed25519).

## Compilation (Rust 1.91+)
Linux : `sudo apt install build-essential`, installer Rust via rustup, puis `cargo run --release`.
Windows : installer rustup et les Build Tools Visual Studio (C++), puis `cargo run --release`.
Tests : `cargo test`.

## Utilisation
Lancer sur les deux machines, échanger les identifiants par un canal de confiance, les coller.

## Modèle de menaces (résumé)
- Couvert : écoute réseau, altération, MITM (si les identifiants sont échangés sans falsification).
  Les relais ne voient que du chiffré.
- Visible : adresses IP (dont par le correspondant), horaires, volumes. Les identifiants et adresses
  sont publiés sur le service de découverte d'iroh (n0), et ses relais publics sont utilisés.
- Non couvert : appareil compromis, captures d'écran, swap, hibernation, historique du terminal.
- Mémoire : les tampons de messages de l'application sont effacés ; ceux du terminal, de stdin et de
  QUIC ne le sont pas. Core dumps bloqués sous Linux seulement.
- Pas de Double Ratchet : la forward secrecy vient de TLS, par session.
- Aucun audit indépendant.

## Pas encore fait
Interface Tauri/React, contacts, QR code, avatar, messages éphémères,
reconnexion après coupure, groupes (MLS), révocation, fuzzing, analyse des dépendances.

## Codes
Au premier lancement : un code d'ouverture et un code de destruction. Ce dernier, saisi à l'invite « Code », écrase puis supprime `.phantom/identity`.
Limites : sur SSD ou avec sauvegardes et instantanés, une ancienne copie peut survivre ; une copie faite avant
la destruction reste attaquable en essayant des codes. Choisissez des codes longs.

## Architecture

### Zones de confiance

```mermaid
flowchart LR
  U((Toi)) -->|codes, identifiant du correspondant, messages| CLI
  subgraph trusted["Zone de confiance : ta machine, pendant l'exécution"]
    CLI["CLI (main.rs)"] --> VAULT["vault.rs<br/>identité chiffrée, codes"]
    CLI --> PROTO["protocol.rs<br/>trames, filtrage"]
    CLI --> IROH["iroh<br/>QUIC/TLS 1.3, clés Ed25519"]
  end
  subgraph untrusted["Zone non fiable : hors du programme"]
    DISQUE[/"Disque<br/>.phantom/identity (chiffré)"/]
    RESEAU[/"Internet et relais n0<br/>voient des métadonnées, pas le contenu"/]
    ANNUAIRE[/"Annuaire n0<br/>informations de connexion publiées"/]
    PAIR[/"Correspondant<br/>données reçues NON fiables"/]
  end
  VAULT <-->|Argon2id + ChaCha20-Poly1305| DISQUE
  IROH <-->|chiffré de bout en bout| RESEAU
  IROH --> ANNUAIRE
  RESEAU <--> PAIR
```

Points de conception à retenir :
- seul l'identifiant que tu as collé est accepté, et il est authentifié par TLS ;
- les données reçues sont limitées à 16 Kio par trame et les caractères de contrôle sont filtrés avant affichage ;
- l'application n'écrit jamais les messages sur le disque (le swap et l'hibernation du système restent possibles) ;
- projet expérimental, sans audit indépendant.

## Licence

MIT, voir `LICENSE`.
