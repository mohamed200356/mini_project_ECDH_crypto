import os
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

# --- CONSTANTES ---
AAD = b'SessionID-001'

def generate_ecdh_keypair():
    """Génère une paire de clés privée/publique pour un utilisateur."""
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    public_key = private_key.public_key()
    return private_key, public_key

def serialize_public_key(public_key):
    """Convertit la clé publique en format PEM (bytes) pour l'envoi."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def load_public_key(pem_bytes):
    """Charge une clé publique depuis des bytes PEM."""
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())

def derive_shared_key(private_key, peer_public_key):
    """Effectue l'échange ECDH et dérive la clé AES."""
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake-protocol',
        backend=default_backend()
    ).derive(shared_secret)
    
    return derived_key

def encrypt_message(key, plaintext):
    """Chiffre et retourne un JSON contenant l'IV et le Ciphertext."""
    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext.encode('utf-8'), AAD)
    
    # Correction de la syntaxe du dictionnaire
    message_dict = {
        'iv': iv.hex(),
        'ciphertext': ciphertext.hex()
    }
    return json.dumps(message_dict).encode('utf-8')

def decrypt_message(key, json_bytes):
    """Reçoit du JSON, extrait IV/Cipher et déchiffre."""
    try:
        # Correction : json.loads et non json_bytes.loads
        data = json.loads(json_bytes.decode('utf-8'))
        iv = bytes.fromhex(data['iv'])
        ciphertext = bytes.fromhex(data['ciphertext'])
        
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(iv, ciphertext, AAD)
        return plaintext.decode('utf-8')
    except Exception as e:
        return f"[ERREUR DE DECHIFFREMENT] : {e}"
