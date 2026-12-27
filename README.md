# 🔑 ECDH Crypto — Échange de clés & chiffrement en temps réel

Mini-projet de cryptographie appliquée : **échange de clés ECDH** (Elliptic Curve Diffie-Hellman) suivi d'un **chiffrement symétrique AES-256-GCM**, avec deux interfaces graphiques (client / serveur) qui communiquant en temps réel.

> 🔐 La clé de session n'est **jamais transmise en clair** : chaque partie dérive la même clé à partir de sa clé privée et de la clé publique de l'autre.

## 🎯 Principe

```
Alice (client)                          Bob (serveur)
──────────────                          ─────────────
génère clé privée (SECP256R1)           génère clé privée (SECP256R1)
        │                                       │
        ├────── clé publique PEM ──────────────►│
        │◄────── clé publique PEM ─────────────┤
        │                                       │
   clé partagée = ECDH(privA, pubB)      clé partagée = ECDH(privB, pubA)
        │                                       │
   HKDF → clé AES-256                  HKDF → clé AES-256
        │                                       │
        ├────── messages chiffrés (AES-GCM) ───►│
        │◄───── messages chiffrés (AES-GCM) ────┤
```

## 🛠️ Technologies

| Élément | Détail |
|---|---|
| Courbe elliptique | **P-256 / SECP256R1** (`cryptography`) |
| Dérivation de clé | **HKDF** (SHA-256) |
| Chiffrement | **AES-256-GCM** (chiffrement + authentification) |
| Échange | Serialisation **PEM** des clés publiques, sockets TCP |
| Interfaces | **Tkinter** — Alice (client) et Bob (serveur) |

## 📦 Installation

Prérequis : Python 3.10+ avec [`cryptography`](https://cryptography.io) :

```bash
pip install cryptography
```

## 🚀 Lancement

```bash
# Terminal 1 — serveur (Bob)
python gui_server_bob.py

# Terminal 2 — client (Alice)
python gui_client_alice.py
```

1. Dans **Bob** : cliquer sur *Démarrer le serveur* (port `65432` par défaut).
2. Dans **Alice** : entrer l'IP du serveur (`127.0.0.1` en local) puis *Connecter*.
3. L'échange ECDH a lieu automatiquement à la connexion — les deux GUI affichent la clé de session dérivée.
4. Saisir un message dans l'une des fenêtres → il arrive **chiffré** et est déchiffré de l'autre côté.

## 📁 Structure

```
mini_project_ECDH_crypto/
├── common.py             # crypto commune : ECDH, HKDF, AES-GCM, (de)serialisation PEM
├── gui_client_alice.py   # interface client (Alice) + socket + threads
└── gui_server_bob.py     # interface serveur (Bob) + socket + threads
```

## 🔐 Sécurité

- **Forward secrecy** : la clé de session dépend de clés éphémères générées à chaque session.
- **AAD** (`SessionID-001`) intégré au GCM pour lier le ciphertext à sa session.
- AES-GCM fournit à la fois **confidentialité et intégrité** (détection de falsification).

---

**Auteur :** Mohamed Benlfakih — [github.com/mohamed200356](https://github.com/mohamed200356) · ENIAD Berkane
