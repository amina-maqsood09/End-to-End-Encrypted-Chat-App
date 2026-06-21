"""
E2E Encrypted Chat Application — CLIENT
Concepts: AES-256, RSA-2048, SHA-256, Digital Signature, Authentication
"""

import socket
import threading
import json
import base64
import hashlib
import os
import time
import queue


pubkey_queue = queue.Queue()

from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad, unpad



# SHA-256 HASHING

def sha256_hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()



# AES-256 ENCRYPT / DECRYPT  (CBC mode)

def aes_encrypt(key: bytes, plaintext: str) -> tuple:
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    return base64.b64encode(iv).decode(), base64.b64encode(ct).decode()

def aes_decrypt(key: bytes, iv_b64: str, ct_b64: str) -> str:
    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(ct_b64)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode()



# RSA KEY GENERATION

def generate_rsa_keys():
    key = RSA.generate(2048)
    return key, key.publickey()

# RSA ENCRYPT / DECRYPT AES SESSION KEY

def rsa_encrypt_key(aes_key: bytes, receiver_pub_pem: str) -> str:
    pub = RSA.import_key(receiver_pub_pem)
    cipher = PKCS1_OAEP.new(pub)
    return base64.b64encode(cipher.encrypt(aes_key)).decode()

def rsa_decrypt_key(enc_b64: str, private_key) -> bytes:
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(base64.b64decode(enc_b64))



# RSA DIGITAL SIGNATURE

def sign_message(message: str, private_key) -> str:
    h = SHA256.new(message.encode())
    return base64.b64encode(pkcs1_15.new(private_key).sign(h)).decode()

def verify_signature(message: str, sig_b64: str, sender_pub_pem: str) -> bool:
    try:
        pub = RSA.import_key(sender_pub_pem)
        h = SHA256.new(message.encode())
        pkcs1_15.new(pub).verify(h, base64.b64decode(sig_b64))
        return True
    except:
        return False



# SEND / RECEIVE HELPERS

def send_msg(conn, data: dict):
    msg = json.dumps(data).encode()
    conn.sendall(len(msg).to_bytes(4, 'big') + msg)

def recv_msg(conn) -> dict:
    try:
        raw_len = conn.recv(4)
        if not raw_len:
            return {}
        length = int.from_bytes(raw_len, 'big')
        data = b""
        while len(data) < length:
            chunk = conn.recv(length - len(data))
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode())
    except:
        return {}



# SECURITY LOG PRINTER

def sec_log(label: str, value: str, note: str = ""):
    val = (value[:52] + "...") if len(value) > 52 else value
    print(f"  [{label:<12}] {val}  {note}")



# RECEIVE THREAD

def receive_thread(conn, private_key, known_pubkeys: dict):
    while True:
        data = recv_msg(conn)
        if not data:
            break

        if data.get("type") == "pubkey_response":
            pubkey_queue.put(data)
            continue

        if data.get("type") == "message":
            sender       = data.get("from")
            enc_aes_key  = data.get("encrypted_aes_key")
            iv           = data.get("iv")
            ciphertext   = data.get("ciphertext")
            msg_hash     = data.get("hash")
            signature    = data.get("signature")
            timestamp    = data.get("timestamp")

            print(f"\n{'═'*62}")
            print(f"  ★  MESSAGE FROM: {sender}")
            print(f"{'─'*62}  SECURITY LOG (RECEIVE)")

            try:
                # Show what arrived over the network
                sec_log("CIPHERTEXT",  ciphertext,  "← encrypted on wire (unreadable)")
                sec_log("ENC AES KEY", enc_aes_key, "← AES key locked by RSA")

                # Decrypt AES key using my RSA private key
                aes_key = rsa_decrypt_key(enc_aes_key, private_key)
                sec_log("AES KEY",     aes_key.hex(), "← unlocked via my RSA private key")

                # Decrypt message with AES
                plaintext = aes_decrypt(aes_key, iv, ciphertext)
                sec_log("PLAINTEXT",   plaintext,   "← after AES-256 decryption")

                # Verify SHA-256 integrity
                computed_hash = sha256_hash(plaintext)
                integrity_ok  = (computed_hash == msg_hash)
                sec_log("HASH (recv)", msg_hash,      "← hash received with message")
                sec_log("HASH (calc)", computed_hash,
                        f"← {' MATCH — not tampered' if integrity_ok else ' MISMATCH — TAMPERED!'}")

                # Verify digital signature
                sig_ok = False
                if sender in known_pubkeys:
                    sig_ok = verify_signature(plaintext, signature, known_pubkeys[sender])
                sec_log("SIGNATURE",   signature,
                        f"← {' VERIFIED (RSA)' if sig_ok else ' sender pubkey not cached yet'}")

                print(f"{'─'*62}")
                print(f"  FROM     : {sender}")
                print(f"  TIME     : {timestamp}")
                print(f"  MESSAGE  : {plaintext}")
                print(f"  INTEGRITY: {' OK' if integrity_ok else ' TAMPERED'}")
                print(f"  SIGNATURE: {' Verified' if sig_ok else ' Unverified'}")
                print(f"{'═'*62}\n")

            except Exception as e:
                print(f"[!] Decryption error: {e}")

        elif data.get("type") == "error":
            print(f"\n[ERROR] {data.get('msg')}")


# SEND ENCRYPTED MESSAGE

def send_encrypted_message(conn, private_key, receiver: str, plaintext: str, known_pubkeys: dict):
    
    if receiver not in known_pubkeys:
        send_msg(conn, {"action": "get_pubkey", "target": receiver})
        try:
            resp = pubkey_queue.get(timeout=5)
        except queue.Empty:
            print("[!] Timeout: could not get receiver public key.")
            return
        if resp.get("status") != "ok":
            print(f"[!] {resp.get('msg')}")
            return
        known_pubkeys[receiver] = resp["public_key"]

    print(f"\n{'═'*62}")
    print(f"    SEND  →  TO: {receiver}")
    print(f"{'─'*62}  SECURITY LOG (SEND)")

    # Fresh AES-256 session key
    aes_key = os.urandom(32)
    sec_log("AES KEY",     aes_key.hex(),  "← 256-bit random session key")

    # AES encrypt
    iv, ciphertext = aes_encrypt(aes_key, plaintext)
    sec_log("PLAINTEXT",   plaintext,      "← original message")
    sec_log("IV",          iv,             "← random IV for CBC mode")
    sec_log("CIPHERTEXT",  ciphertext,     "← after AES-256 CBC encrypt")

    # SHA-256 integrity hash
    msg_hash = sha256_hash(plaintext)
    sec_log("SHA-256",     msg_hash,       "← integrity hash attached to message")

    # RSA digital signature
    signature = sign_message(plaintext, private_key)
    sec_log("SIGNATURE",   signature,      "← signed with my RSA private key")

    # RSA encrypt AES key
    enc_aes_key = rsa_encrypt_key(aes_key, known_pubkeys[receiver])
    sec_log("ENC AES KEY", enc_aes_key,    "← AES key locked with receiver RSA pubkey")

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

    print(f"{'─'*62}")
    print(f"   Sending encrypted packet to server → {receiver}")
    print(f"{'═'*62}\n")

    send_msg(conn, {
        "action":            "send",
        "to":                receiver,
        "encrypted_aes_key": enc_aes_key,
        "iv":                iv,
        "ciphertext":        ciphertext,
        "hash":              msg_hash,
        "signature":         signature,
        "timestamp":         timestamp,
    })



# MAIN

def main():
    HOST, PORT = "127.0.0.1", 9999

    print("═" * 62)
    print("   END-TO-END ENCRYPTED CHAT APPLICATION")
    print("   Concepts: AES-256 | RSA-2048 | SHA-256 | Digital Sig")
    print("═" * 62)

    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        conn.connect((HOST, PORT))
    except:
        print("[!] Cannot connect. Run server.py first.")
        return

    # RSA key generation
    print(f"\n{'═'*62}")
    print("    RSA KEY GENERATION")
    print(f"{'─'*62}")
    print("  [*] Generating RSA-2048 key pair (this takes a moment)...")
    private_key, public_key = generate_rsa_keys()
    public_key_pem  = public_key.export_key().decode()
    private_key_pem = private_key.export_key().decode()
    sec_log("RSA PUBKEY",  public_key_pem.replace("\n",""),  "← shared with server")
    sec_log("RSA PRIVKEY", private_key_pem.replace("\n",""), "← kept secret, never shared")
    print(f"{'═'*62}\n")

    # Auth
    username = None
    while not username:
        print("1. Register\n2. Login")
        choice = input("Choice: ").strip()
        uname  = input("Username: ").strip()
        passwd = input("Password: ").strip()

        if choice == "1":
            send_msg(conn, {"action": "register", "username": uname, "password": passwd})
            resp = recv_msg(conn)
            print(f"[SERVER] {resp.get('msg')}\n")

        elif choice == "2":
            send_msg(conn, {"action": "login", "username": uname,
                            "password": passwd, "public_key": public_key_pem})
            resp = recv_msg(conn)
            if resp.get("status") == "ok":
                username = uname
                passwd_hash = sha256_hash(passwd)
                print(f"\n{'═'*62}")
                print("    LOGIN SECURITY LOG")
                print(f"{'─'*62}")
                sec_log("PASSWORD",  passwd,       "← plain input (never stored)")
                sec_log("SHA-256",   passwd_hash,  "← hashed version stored on server")
                sec_log("STATUS",    "LOGIN OK",   f"← Welcome {username}!")
                print(f"{'═'*62}\n")
            else:
                print(f"[SERVER] {resp.get('msg')}\n")

    known_pubkeys = {}
    threading.Thread(target=receive_thread,
                     args=(conn, private_key, known_pubkeys), daemon=True).start()

    print(f"Logged in as '{username}'")
    print("Commands:  send <username>  |  exit\n")

    while True:
        try:
            cmd = input().strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not cmd:
            continue
        if cmd.lower() == "exit":
            send_msg(conn, {"action": "logout"})
            print("[*] Logged out. Goodbye!")
            break
        elif cmd.lower().startswith("send "):
            receiver = cmd.split(" ", 1)[1].strip()
            message  = input(f"Message to {receiver}: ").strip()
            if message:
                send_encrypted_message(conn, private_key, receiver, message, known_pubkeys)
        else:
            print("Commands: send <username>  |  exit")

    conn.close()


if __name__ == "__main__":
    main()
