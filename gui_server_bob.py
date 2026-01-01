import socket
import json
import threading
import queue
import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Tuple

import common

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 65432


class BobGUI:
    

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Bob (Serveur) - ECDH + AES-GCM")
        self.root.geometry("900x560")

        # --- Etat réseau ---
        self.server_sock: Optional[socket.socket] = None
        self.conn: Optional[socket.socket] = None
        self.addr = None
        self.session_key: Optional[bytes] = None

        self.server_thread: Optional[threading.Thread] = None
        self.recv_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()

        self.ui_queue: "queue.Queue[Tuple[str, str]]" = queue.Queue()

        self._build_ui()
        self._poll_queue()

    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        frm_top = ttk.LabelFrame(self.root, text="Serveur")
        frm_top.pack(fill="x", **pad)

        ttk.Label(frm_top, text="Host:").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.host_var = tk.StringVar(value=DEFAULT_HOST)
        ttk.Entry(frm_top, textvariable=self.host_var, width=20).grid(row=0, column=1, sticky="w", padx=6, pady=6)

        ttk.Label(frm_top, text="Port:").grid(row=0, column=2, sticky="w", padx=6, pady=6)
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(frm_top, textvariable=self.port_var, width=10).grid(row=0, column=3, sticky="w", padx=6, pady=6)

        self.btn_start = ttk.Button(frm_top, text="Démarrer", command=self.start_server)
        self.btn_start.grid(row=0, column=4, sticky="w", padx=6, pady=6)

        self.btn_stop = ttk.Button(frm_top, text="Arrêter", command=self.stop_server, state="disabled")
        self.btn_stop.grid(row=0, column=5, sticky="w", padx=6, pady=6)

        self.status_var = tk.StringVar(value="Serveur arrêté.")
        ttk.Label(frm_top, textvariable=self.status_var).grid(row=1, column=0, columnspan=6, sticky="w", padx=6, pady=6)

        # Notebook: Réception / Manuel
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, **pad)

        self.tab_recv = ttk.Frame(nb)
        self.tab_manual = ttk.Frame(nb)
        nb.add(self.tab_recv, text="Réception (Socket)")
        nb.add(self.tab_manual, text="Déchiffrement manuel")

        # Tab réception
        self.txt_log = tk.Text(self.tab_recv, height=22, wrap="word", state="disabled")
        self.txt_log.pack(fill="both", expand=True, padx=8, pady=8)

        # Tab manuel
        frm_m = ttk.LabelFrame(self.tab_manual, text="Entrer IV / Ciphertext (Hex)")
        frm_m.pack(fill="x", padx=10, pady=10)

        ttk.Label(frm_m, text="IV (nonce) :").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.iv_var = tk.StringVar()
        ttk.Entry(frm_m, textvariable=self.iv_var, width=80).grid(row=0, column=1, sticky="w", padx=6, pady=6)

        ttk.Label(frm_m, text="Ciphertext :").grid(row=1, column=0, sticky="w", padx=6, pady=6)
        self.cipher_var = tk.StringVar()
        ttk.Entry(frm_m, textvariable=self.cipher_var, width=80).grid(row=1, column=1, sticky="w", padx=6, pady=6)

        self.btn_manual = ttk.Button(frm_m, text="Déchiffrer", command=self.manual_decrypt, state="disabled")
        self.btn_manual.grid(row=2, column=1, sticky="e", padx=6, pady=10)

        self.txt_manual_out = tk.Text(self.tab_manual, height=10, wrap="word", state="disabled")
        self.txt_manual_out.pack(fill="both", expand=True, padx=10, pady=10)

    def log(self, msg: str):
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", msg + "\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def manual_out(self, msg: str):
        self.txt_manual_out.configure(state="normal")
        self.txt_manual_out.insert("end", msg + "\n")
        self.txt_manual_out.see("end")
        self.txt_manual_out.configure(state="disabled")

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.ui_queue.get_nowait()
                if kind == "log":
                    self.log(payload)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "manual":
                    self.manual_out(payload)
                elif kind == "error":
                    messagebox.showerror("Erreur", payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def start_server(self):
        if self.server_thread and self.server_thread.is_alive():
            return

        host = self.host_var.get().strip()
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("Erreur", "Port invalide.")
            return

        self.stop_event.clear()
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_manual.configure(state="disabled")
        self.session_key = None
        self.iv_var.set("")
        self.cipher_var.set("")

        self.ui_queue.put(("status", f"Serveur en démarrage sur {host}:{port}..."))
        self.server_thread = threading.Thread(target=self._server_worker, args=(host, port), daemon=True)
        self.server_thread.start()

    def _server_worker(self, host: str, port: int):
        try:
            # Générer clés Bob (comme start_server CLI)
            bob_priv, bob_pub = common.generate_ecdh_keypair()

            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            s.listen(1)
            self.server_sock = s

            self.ui_queue.put(("status", f"Listening on {host}:{port} (en attente d'Alice)..."))

            conn, addr = s.accept()
            self.conn = conn
            self.addr = addr

            self.ui_queue.put(("log", f"[Bob] Connexion établie avec {addr}"))
            self.ui_queue.put(("log", "[Bob] Démarrage échange de clés..."))

            # Handshake identique au CLI:
            # A) Recevoir pub Alice
            alice_pub_pem = conn.recv(1024)
            alice_pub = common.load_public_key(alice_pub_pem)
            self.ui_queue.put(("log", "[Bob] Clé publique d'Alice reçue."))

            # B) Envoyer pub Bob
            conn.sendall(common.serialize_public_key(bob_pub))
            self.ui_queue.put(("log", "[Bob] Clé publique de Bob envoyée."))

            # C) Dériver clé de session
            session_key = common.derive_shared_key(bob_priv, alice_pub)
            self.session_key = session_key

            self.ui_queue.put(("log", f"[Bob] Clé de session établie : {session_key.hex()[:10]}..."))
            self.ui_queue.put(("status", f"Connecté à {addr}. Réception active."))
            self.ui_queue.put(("log", ""))

            # Activer déchiffrement manuel
            self.root.after(0, lambda: self.btn_manual.configure(state="normal"))

            # Thread réception
            self.recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
            self.recv_thread.start()

        except Exception as e:
            self.ui_queue.put(("error", f"Erreur serveur : {e}"))
            self.ui_queue.put(("status", "Serveur arrêté."))
            self.root.after(0, self._reset_buttons)
            self._cleanup_all()

    def _recv_loop(self):
        try:
            if not self.conn or not self.session_key:
                return

            while not self.stop_event.is_set():
                data = self.conn.recv(4096)
                if not data:
                    self.ui_queue.put(("log", "[Bob] Alice a fermé la connexion."))
                    break

                # Affichage du paquet reçu (si JSON)
                try:
                    json_data = data.decode("utf-8")
                    received_packet = json.loads(json_data)
                    self.ui_queue.put(("log", "--- 📦 PAQUET CHIFFRÉ REÇU ---"))
                    self.ui_queue.put(("log", f"  - NONCE (IV) : {received_packet.get('iv')}"))
                    self.ui_queue.put(("log", f"  - CIPHERTEXT : {received_packet.get('ciphertext')}"))
                    self.ui_queue.put(("log", "----------------------------"))
                except Exception:
                    self.ui_queue.put(("log", "[Bob] Données reçues non valides (JSON attendu)."))
                    continue

                msg = common.decrypt_message(self.session_key, data)
                self.ui_queue.put(("log", f"✅ MESSAGE DÉCHIFFRÉ : {msg}"))
                self.ui_queue.put(("log", ""))

                if msg == "EXIT":
                    self.ui_queue.put(("log", "[Bob] Fermeture demandée (EXIT)."))
                    break

        except Exception as e:
            self.ui_queue.put(("error", f"Erreur réception : {e}"))
        finally:
            self.stop_server()

    def manual_decrypt(self):
        if not self.session_key:
            messagebox.showwarning("Info", "Aucune clé de session. Connectez d'abord Alice.")
            return

        iv_hex = self.iv_var.get().strip()
        ct_hex = self.cipher_var.get().strip()
        if not iv_hex or not ct_hex:
            messagebox.showerror("Erreur", "IV et Ciphertext sont requis.")
            return

        try:
            manual_data = json.dumps({"iv": iv_hex, "ciphertext": ct_hex}).encode("utf-8")
            result = common.decrypt_message(self.session_key, manual_data)
            self.ui_queue.put(("manual", f"Résultat : {result}"))
        except Exception as e:
            self.ui_queue.put(("manual", f"Erreur : {e}"))

    def stop_server(self):
        self.stop_event.set()
        self._cleanup_all()
        self.root.after(0, self._reset_buttons)
        self.ui_queue.put(("status", "Serveur arrêté."))

    def _reset_buttons(self):
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.btn_manual.configure(state="disabled")

    def _cleanup_all(self):
        # Fermer conn
        try:
            if self.conn:
                try:
                    self.conn.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                self.conn.close()
        finally:
            self.conn = None

        # Fermer serveur
        try:
            if self.server_sock:
                try:
                    self.server_sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                self.server_sock.close()
        finally:
            self.server_sock = None

        self.session_key = None
        self.addr = None


def main():
    root = tk.Tk()
    app = BobGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.stop_server)
    root.mainloop()


if __name__ == "__main__":
    main()
