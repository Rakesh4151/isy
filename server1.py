import socket
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

HOST = '127.0.0.1'
PORT = 5000

def recv_exact(conn, size):
    data = b''
    while len(data) < size:
        packet = conn.recv(size - len(data))
        if not packet:
            return None
        data += packet
    return data

password = input("Enter shared password: ")
KEY = hashlib.sha256(password.encode()).digest()[:16]

server = socket.socket()
server.bind((HOST, PORT))
server.listen(1)

print("\nServer started. Waiting for connection...\n")
conn, addr = server.accept()
print("Connected from:", addr)

# Receive filename
filename_size = int.from_bytes(recv_exact(conn, 4), 'big')
filename = recv_exact(conn, filename_size).decode()

# Receive IV
iv = recv_exact(conn, 16)

# Receive original hash
original_hash = recv_exact(conn, 32)

# Receive encrypted file size
file_size = int.from_bytes(recv_exact(conn, 8), 'big')
encrypted_data = recv_exact(conn, file_size)

print(f"\nReceiving file: {filename}")
print("Decrypting...\n")

cipher = AES.new(KEY, AES.MODE_CBC, iv)
decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)

# Verify integrity
received_hash = hashlib.sha256(decrypted_data).digest()

if received_hash == original_hash:
    print("Integrity Verified ✅")
else:
    print("Integrity Check Failed ❌")

# Save in same folder
save_name = "received_" + filename
with open(save_name, "wb") as f:
    f.write(decrypted_data)

print("File saved as:", save_name)
print("\nSecure File Transfer Completed Successfully!")

conn.close()
server.close()