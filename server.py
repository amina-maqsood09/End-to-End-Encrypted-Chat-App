"""
E2E Encrypted Chat Application - SERVER
Concepts: AES, RSA, RC4, OTP-inspired keys, Digital Signature, SHA-256, Auth
"""

import socket
import threading
import json
import base64
import hashlib
import os
import time

# ─── USER DATABASE (in-memory) ─
# Stores: { username: { "password_hash": ..., "failed": 0, "locked_until": 0 } }
users = {}
users_lock = threading.Lock()

# ─── CONNECTED CLIENTS 
# Stores: { username: { "conn": ..., "public_key": ... } }
clients = {}
clients_lock = threading.Lock()



# HASHING UTILITY

def sha256_hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()



# RC4 STREAM CIPHER  (for session token encryption)

def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    result = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        result.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(result)



# SESSION TOKEN GENERATOR (RC4 encrypted)

def generate_session_token(username: str) -> str:
    raw = f"{username}:{os.urandom(8).hex()}:{time.time()}"
    key = os.urandom(16)
    encrypted = rc4(key, raw.encode())
    token = base64.b64encode(key + encrypted).decode()
    return token



# SEND / RECEIVE HELPERS

def send_msg(conn, data: dict):
    try:
        msg = json.dumps(data).encode()
        conn.sendall(len(msg).to_bytes(4, 'big') + msg)
    except:
        pass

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


# HANDLE REGISTRATION


def handle_register(conn, data: dict) -> dict:
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return {"status": "error", "msg": "Username/password cannot be empty."}

    with users_lock:
        if username in users:
            return {"status": "error", "msg": "Username already exists."}
        users[username] = {
            "password_hash": sha256_hash(password),
            "failed": 0,
            "locked_until": 0
        }
    print(f"[SERVER] New user registered: {username}")
    return {"status": "ok", "msg": "Registration successful. Please login."}



# HANDLE LOGIN  (with brute-force lockout)

def handle_login(conn, data: dict) -> dict:
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    public_key = data.get("public_key", "")

    with users_lock:
        if username not in users:
            return {"status": "error", "msg": "User not found. Please register first."}

        user = users[username]

        # Brute force check
        if time.time() < user["locked_until"]:
            remaining = int(user["locked_until"] - time.time())
            return {"status": "error", "msg": f"Account locked. Try again in {remaining}s."}

        if sha256_hash(password) != user["password_hash"]:
            user["failed"] += 1
            remaining = 3 - user["failed"]
            if user["failed"] >= 3:
                user["locked_until"] = time.time() + 30  # lock 30 seconds
                user["failed"] = 0
                return {"status": "error", "msg": "Too many failed attempts. Account locked for 30 seconds."}
            return {"status": "error", "msg": f"Wrong password. {remaining} attempt(s) left."}

        # Success — reset failed count
        user["failed"] = 0

    # Store client public key
    with clients_lock:
        clients[username] = {"conn": conn, "public_key": public_key}

    token = generate_session_token(username)
    print(f"[SERVER] {username} logged in.")
    return {"status": "ok", "msg": f"Welcome {username}!", "token": token}



# FORWARD ENCRYPTED MESSAGE TO RECEIVER

def handle_send(sender: str, data: dict):
    receiver = data.get("to", "")
    with clients_lock:
        if receiver not in clients:
            send_msg(clients[sender]["conn"], {
                "type": "error", "msg": f"User '{receiver}' is not online."
            })
            return

        # Get receiver's public key (so sender encrypts AES key with it)
        recv_conn = clients[receiver]["conn"]

    # Forward the full encrypted packet to receiver
    packet = {
        "type": "message",
        "from": sender,
        "encrypted_aes_key": data.get("encrypted_aes_key"),
        "iv": data.get("iv"),
        "ciphertext": data.get("ciphertext"),
        "hash": data.get("hash"),
        "signature": data.get("signature"),
        "timestamp": data.get("timestamp"),
    }
    send_msg(recv_conn, packet)



# GET RECEIVER PUBLIC KEY (so sender can encrypt AES key)

def handle_get_pubkey(data: dict) -> dict:
    target = data.get("target", "")
    with clients_lock:
        if target not in clients:
            return {"type": "pubkey_response", "status": "error", "msg": f"User '{target}' is not online."}
        return {"type": "pubkey_response", "status": "ok", "public_key": clients[target]["public_key"]}



# CLIENT THREAD

def client_thread(conn, addr):
    print(f"[SERVER] Connection from {addr}")
    username = None

    try:
        while True:
            data = recv_msg(conn)
            if not data:
                break

            action = data.get("action", "")

            if action == "register":
                resp = handle_register(conn, data)
                send_msg(conn, resp)

            elif action == "login":
                resp = handle_login(conn, data)
                send_msg(conn, resp)
                if resp["status"] == "ok":
                    username = data.get("username")

            elif action == "get_pubkey":
                resp = handle_get_pubkey(data)
                send_msg(conn, resp)

            elif action == "send":
                if username:
                    handle_send(username, data)

            elif action == "logout":
                break

    except Exception as e:
        print(f"[SERVER] Error: {e}")
    finally:
        if username:
            with clients_lock:
                clients.pop(username, None)
            print(f"[SERVER] {username} disconnected.")
        conn.close()


# MAIN

def main():
    HOST = "127.0.0.1"
    PORT = 9999
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(10)
    print(f"[SERVER] Running on {HOST}:{PORT}")
    print("[SERVER] Waiting for connections...\n")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=client_thread, args=(conn, addr), daemon=True)
        t.start()

if __name__ == "__main__":
    main()
