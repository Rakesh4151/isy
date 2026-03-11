import socket
import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

HOST = '127.0.0.1'
PORT = 5000

password = input("Enter shared password: ")
KEY = hashlib.sha256(password.encode()).digest()[:16]

client = socket.socket()
client.connect((HOST, PORT))

while True:
    file_path = input("Enter file path to send: ")
    if os.path.exists(file_path):
        break
    else:
        print("File not found! Try again.")

filename = os.path.basename(file_path)

with open(file_path, "rb") as f:
    file_data = f.read()

file_hash = hashlib.sha256(file_data).digest()

iv = get_random_bytes(16)
cipher = AES.new(KEY, AES.MODE_CBC, iv)
encrypted_data = cipher.encrypt(pad(file_data, AES.block_size))

print(f"\nSending file: {filename}")
print(f"File size: {len(file_data)} bytes")
print("Encrypting and sending securely...\n")

client.send(len(filename).to_bytes(4, 'big'))
client.send(filename.encode())
client.send(iv)
client.send(file_hash)
client.send(len(encrypted_data).to_bytes(8, 'big'))
client.sendall(encrypted_data)

print("File sent securely!")

client.close()