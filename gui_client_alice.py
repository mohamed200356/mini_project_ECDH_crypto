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


class AliceGUI:
   

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Alice (Client) - ECDH + AES-GCM")
        self.root.geometry("760x520")

        # --- Etat réseau ---
        self.sock: Optional[socket.socket] = None
        self.session_key: Optional[bytes] = None
        self.connected: bool = False

        self.net_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.ui_queue: "queue.Queue[Tuple[str, str]]" = queue.Queue()

        self._build_ui()
        self._poll_queue()

    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        frm_top = ttk.LabelFrame(self.root, text="Connexion")
        frm_top.pack(fill="x", **pad)

        ttk.Label(frm_top, text="Host:").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.host_var = tk.StringVar(value=DEFAULT_HOST)
        ttk.Entry(frm_top, textvariable=self.host_var, width=20).grid(row=0, column=1, sticky="w", padx=6, pady=6)

        ttk.Label(frm_top, text="Port:").grid(row=0, column=2, sticky="w", padx=6, pady=6)
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(frm_top, textvariable=self.port_var, width=10).grid(row=0, column=3, sticky="w", padx=6, pady=6)

        self.btn_connect = ttk.Button(frm_top, text="Connecter", command=self.connect)
        self.btn_connect.grid(row=0, column=4, sticky="w", padx=6, pady=6)

        self.btn_disconnect = ttk.Button(frm_top, text="Déconnecter", command=self.disconnect, state="disabled")
        self.btn_disconnect.grid(row=0, column=5, sticky="w", padx=6, pady=6)

        self.status_var = tk.StringVar(value="Déconnecté.")
        ttk.Label(frm_top, textvariable=self.status_var).grid(row=1, column=0, columnspan=6, sticky="w", padx=6, pady=6)

        frm_mid = ttk.LabelFrame(self.root, text="Journal")
        frm_mid.pack(fill="both", expand=True, **pad)

        self.txt_log = tk.Text(frm_mid, height=18, wrap="word", state="disabled")
        self.txt_log.pack(fill="both", expand=True, padx=8, pady=8)

        frm_bottom = ttk.LabelFrame(self.root, text="Envoi de message")
        frm_bottom.pack(fill="x", **pad)

        self.msg_var = tk.StringVar()
        self.ent_msg = ttk.Entry(frm_bottom, textvariable=self.msg_var)
        self.ent_msg.pack(side="left", fill="x", expand=True, padx=8, pady=8)
        self.ent_msg.bind("<Return>", lambda _e: self.send_message())

        self.btn_send = ttk.Button(frm_bottom, text="Envoyer", command=self.send_message, state="disabled")
        self.btn_send.pack(side="left", padx=8, pady=8)

        self.btn_send_exit = ttk.Button(
            frm_bottom, text="Envoyer EXIT", command=lambda: self.send_message(force="EXIT"), state="disabled"
        )
        self.btn_send_exit.pack(side="left", padx=8, pady=8)

        self.ent_msg.configure(state="disabled")

    def log(self, msg: str):
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", msg + "\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.ui_queue.get_nowait()
                if kind == "log":
                    self.log(payload)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "error":
                    messagebox.showerror("Erreur", payload)
                elif kind == "connected":
                    self._set_connected_ui(True)
                elif kind == "disconnected":
                    self._set_connected_ui(False)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _set_connected_ui(self, is_connected: bool):
        self.connected = is_connected
        if is_connected:
            self.btn_connect.configure(state="disabled")
            self.btn_disconnect.configure(state="normal")
            self.btn_send.configure(state="normal")
            self.btn_send_exit.configure(state="normal")
            self.ent_msg.configure(state="normal")
            self.ent_msg.focus_set()
        else:
            self.btn_connect.configure(state="normal")
            self.btn_disconnect.configure(state="disabled")
            self.btn_send.configure(state="disabled")
            self.btn_send_exit.configure(state="disabled")
            self.ent_msg.configure(state="disabled")

    def connect(self):
        if self.connected:
            return

        host = self.host_var.get().strip()
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("Erreur", "Port invalide.")
            return

        self.stop_event.clear()
        self.ui_queue.put(("status", "Connexion en cours..."))
        self.net_thread = threading.Thread(target=self._connect_worker, args=(host, port), daemon=True)
        self.net_thread.start()

    def _connect_worker(self, host: str, port: int):
        try:
            # 1) Générer clés (identique à start_client CLI)
            alice_priv, alice_pub = common.generate_ecdh_keypair()

            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((host, port))

            self.ui_queue.put(("log", f"[Alice] Connectée à {host}:{port}"))
            self.ui_queue.put(("log", "[Alice] Envoi de la clé publique..."))

            # 2) Envoyer pub Alice
            s.sendall(common.serialize_public_key(alice_pub))

            # 3) Recevoir pub Bob
            bob_pub_pem = s.recv(1024)
            bob_pub_key = common.load_public_key(bob_pub_pem)
            self.ui_queue.put(("log", "[Alice] Clé publique de Bob reçue."))

            # 4) Dériver clé de session
            session_key = common.derive_shared_key(alice_priv, bob_pub_key)
            self.session_key = session_key
            self.sock = s

            self.ui_queue.put(("log", f"[Alice] Clé de session établie : {session_key.hex()[:10]}..."))
            self.ui_queue.put(("status", "Connecté. Vous pouvez envoyer des messages."))
            self.ui_queue.put(("connected", ""))

            # Pas de boucle de réception côté Alice dans votre code CLI.
            while not self.stop_event.is_set():
                self.stop_event.wait(0.2)

        except Exception as e:
            self.ui_queue.put(("error", f"Connexion/handshake échoué : {e}"))
            self.ui_queue.put(("status", "Déconnecté."))
            self._cleanup_socket()
            self.ui_queue.put(("disconnected", ""))

    def send_message(self, force: Optional[str] = None):
        if not self.connected or not self.sock or not self.session_key:
            return

        msg = force if force is not None else self.msg_var.get().strip()
        if not msg:
            return

        try:
            encrypted_packet = common.encrypt_message(self.session_key, msg)
            self.sock.sendall(encrypted_packet)

            # Affichage local (optionnel) des champs IV/Cipher si JSON valide
            try:
                pkt = json.loads(encrypted_packet.decode("utf-8"))
                self.log(f"[Alice -> Bob] {msg}")
                self.log(f"  - iv={pkt.get('iv')}")
                self.log(f"  - ciphertext={pkt.get('ciphertext')}\n")
            except Exception:
                self.log(f"[Alice -> Bob] {msg} (paquet envoyé)")

            self.msg_var.set("")

            if msg == "EXIT":
                self.disconnect()
        except Exception as e:
            messagebox.showerror("Erreur d'envoi", str(e))
            self.disconnect()

    def disconnect(self):
        if not self.connected:
            return
        self.stop_event.set()
        self._cleanup_socket()
        self.session_key = None
        self.ui_queue.put(("status", "Déconnecté."))
        self.ui_queue.put(("log", "[Alice] Déconnectée."))
        self.ui_queue.put(("disconnected", ""))

    def _cleanup_socket(self):
        try:
            if self.sock:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                self.sock.close()
        finally:
            self.sock = None


def main():
    root = tk.Tk()
    app = AliceGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.disconnect)
    root.mainloop()


if __name__ == "__main__":
    main()
